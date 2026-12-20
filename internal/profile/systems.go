package profile

import (
	"fmt"
	"strings"
)

// System is a distro release, written "<distro>:<release>".
type System struct {
	Distro  string // ubuntu, debian, sles, opensuse-leap, or any OSV ecosystem name
	Release string // 24.04, 12, 15-sp6, 15.6, ...
}

// KnownDistros lists the distro names with special matching, for help text.
var KnownDistros = []string{"ubuntu", "debian", "sles", "opensuse-leap"}

// ParseSystem parses "ubuntu:24.04".
func ParseSystem(s string) (System, error) {
	d, r, ok := strings.Cut(strings.ToLower(strings.TrimSpace(s)), ":")
	if !ok || d == "" || r == "" {
		return System{}, fmt.Errorf("system %q: write it as <distro>:<release>, e.g. ubuntu:24.04, debian:12, sles:15-sp6, opensuse-leap:15.6", s)
	}
	return System{Distro: d, Release: r}, nil
}

func (s System) String() string { return s.Distro + ":" + s.Release }

// distroEcosystems are OSV ecosystem name prefixes that mean "a distro
// release". Advisories for those only match releases in your profile.
var distroEcosystems = []string{"ubuntu", "debian", "suse", "opensuse", "alpine", "almalinux", "rocky linux",
	"red hat", "mageia", "openeuler", "azure linux", "chainguard", "wolfi", "minimos", "echo", "alpaquita", "bellsoft"}

// IsDistroEcosystem reports whether an OSV ecosystem names a distro release.
func IsDistroEcosystem(eco string) bool {
	e := strings.ToLower(eco)
	for _, p := range distroEcosystems {
		if strings.HasPrefix(e, p) {
			return true
		}
	}
	return false
}

// Matches reports whether an OSV ecosystem string (like "Ubuntu:Pro:24.04:LTS",
// "Debian:12" or "SUSE:Linux Enterprise Server 15 SP6-LTSS") is this release.
func (s System) Matches(eco string) bool {
	e := strings.ToLower(eco)
	switch s.Distro {
	case "ubuntu":
		if !strings.HasPrefix(e, "ubuntu:") {
			return false
		}
		for _, part := range strings.Split(e, ":") {
			if part == s.Release {
				return true
			}
		}
		return false
	case "debian":
		return e == "debian:"+s.Release
	case "sles", "suse":
		// "15-sp6" -> "15 sp6"; "16.1" stays.
		rel := strings.ReplaceAll(s.Release, "-", " ")
		return strings.HasPrefix(e, "suse:") && containsRelease(e, rel)
	case "opensuse-leap", "opensuse":
		return strings.HasPrefix(e, "opensuse:") && containsRelease(e, s.Release)
	}
	// Any other OSV ecosystem: "alpine:v3.20" matches "Alpine:v3.20".
	return e == s.Distro+":"+s.Release || strings.HasPrefix(e, s.Distro+":"+s.Release+":")
}

// containsRelease finds rel in e as a whole token ("15 sp6" but not "15 sp60").
func containsRelease(e, rel string) bool {
	for i := 0; ; {
		j := strings.Index(e[i:], rel)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(rel)
		before := start == 0 || !isAlnum(e[start-1])
		after := end == len(e) || !isAlnum(e[end]) && e[end] != '.'
		if before && after {
			return true
		}
		i = start + 1
	}
}

func isAlnum(b byte) bool { return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' }
