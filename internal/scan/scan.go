// Package scan reads which packages are installed on this machine, from
// local files only. It never runs programs (rpm users pipe "rpm -qa" in).
package scan

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// RPMQuery is the command whose output ReadRPMList reads.
const RPMQuery = `rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE} %{SOURCERPM}\n'`

// Installed maps a package name to its version. When several installed
// packages share a name (e.g. the binaries of one source package, or old
// kernels), the lowest version is kept: a patched copy next to an unpatched
// one still needs attention.
type Installed map[string]string

func (in Installed) add(f Format, name, version string) {
	if name == "" || version == "" {
		return
	}
	if old, ok := in[name]; !ok || Compare(f, version, old) < 0 {
		in[name] = version
	}
}

// Names returns the package names, sorted.
func (in Installed) Names() []string {
	out := make([]string, 0, len(in))
	for n := range in {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// OSRelease reads <root>/etc/os-release (or <root>/usr/lib/os-release).
func OSRelease(root string) (map[string]string, string, error) {
	var lastErr error
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		path := filepath.Join(root, p)
		b, err := os.ReadFile(path)
		if err != nil {
			lastErr = err
			continue
		}
		kv := map[string]string{}
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok || strings.HasPrefix(k, "#") {
				continue
			}
			kv[k] = strings.Trim(v, `"'`)
		}
		return kv, path, nil
	}
	return nil, "", fmt.Errorf("cannot read os-release: %w", lastErr)
}

// System turns os-release fields into a profile system like "ubuntu:24.04",
// "debian:12", "sles:15-sp6" or "opensuse-leap:15.6".
func System(osr map[string]string) (string, error) {
	id, ver := strings.ToLower(osr["ID"]), strings.ToLower(osr["VERSION_ID"])
	if id == "" || ver == "" {
		return "", errors.New("os-release has no ID or VERSION_ID (a rolling or testing release?); pass --system, e.g. --system debian:13")
	}
	switch id {
	case "sles", "sled", "sles_sap", "sle-micro":
		// SUSE names service packs: 15.6 -> 15-sp6. From 16 on, releases are 16.0, 16.1.
		major, minor, _ := strings.Cut(ver, ".")
		if major == "15" || major == "12" {
			if minor == "" || minor == "0" {
				return "sles:" + major, nil
			}
			return "sles:" + major + "-sp" + minor, nil
		}
		return "sles:" + ver, nil
	}
	return id + ":" + ver, nil
}

// ReadDpkgStatus reads a dpkg status file and returns installed source
// packages (Debian and Ubuntu advisories name source packages) and their
// versions.
func ReadDpkgStatus(r io.Reader) (Installed, error) {
	out := Installed{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	fields := map[string]string{}
	flush := func() {
		st := strings.Fields(fields["Status"])
		if len(st) == 3 && st[2] == "installed" {
			name, version := fields["Package"], fields["Version"]
			if src := fields["Source"]; src != "" {
				n, v, ok := strings.Cut(src, " (")
				name = strings.TrimSpace(n)
				if ok {
					version = strings.TrimSuffix(strings.TrimSpace(v), ")")
				}
			}
			out.add(Deb, name, version)
		}
		clear(fields)
	}
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // continuation of a long field
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			switch k {
			case "Package", "Status", "Source", "Version":
				fields[k] = strings.TrimSpace(v)
			}
		}
	}
	flush()
	return out, sc.Err()
}

// ReadRPMList reads the output of RPMQuery: "name version-release [source
// rpm]" per line. Both the package and its source package are recorded,
// because SUSE advisories name either.
func ReadRPMList(r io.Reader) (Installed, error) {
	out := Installed{}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		if len(f) < 2 || !strings.Contains(f[1], "-") {
			return nil, fmt.Errorf("rpm list line %d: want \"name version-release\", got %q; make the list with: %s", n, sc.Text(), RPMQuery)
		}
		if f[0] == "gpg-pubkey" {
			continue
		}
		out.add(RPM, f[0], f[1])
		if len(f) >= 3 {
			out.add(RPM, sourceName(f[2]), f[1])
		}
	}
	return out, sc.Err()
}

// sourceName turns "python-aiohttp-3.9.1-150600.1.1.src.rpm" into "python-aiohttp".
func sourceName(srpm string) string {
	s := strings.TrimSuffix(strings.TrimSuffix(srpm, ".src.rpm"), ".nosrc.rpm")
	if s == srpm {
		return ""
	}
	for range 2 { // drop -release, then -version
		i := strings.LastIndexByte(s, '-')
		if i <= 0 {
			return ""
		}
		s = s[:i]
	}
	return s
}
