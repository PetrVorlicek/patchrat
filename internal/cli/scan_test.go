package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PetrVorlicek/patchrat/internal/profile"
	"github.com/PetrVorlicek/patchrat/internal/source"
	"github.com/PetrVorlicek/patchrat/internal/store"
)

// fakeRoot writes a Debian 12 machine with expat (unpatched) and openssl
// (already patched) installed.
func fakeRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"etc/os-release": "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n",
		"var/lib/dpkg/status": `Package: libexpat1
Status: install ok installed
Source: expat
Version: 2.5.0-1+deb12u5

Package: libssl3
Status: install ok installed
Source: openssl
Version: 3.0.15-1~deb12u1

Package: openssh-server
Status: install ok installed
Source: openssh
Version: 1:9.2p1-2+deb12u3
`,
	}
	for p, body := range files {
		path := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestScanAndCheck(t *testing.T) {
	home := offlineHome(t, kevJSON())
	root := fakeRoot(t)

	// Without --apply, scan changes nothing.
	out, err := run(t, home, "scan", "--root", root, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res scanResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if res.System != "debian:12" || res.Count != 3 || res.Applied || res.Packages["openssh"] != "1:9.2p1-2+deb12u3" {
		t.Fatalf("scan: %s", out)
	}
	if !strings.Contains(strings.Join(res.Products, " "), "openssh") {
		t.Errorf("products %v should include openssh", res.Products)
	}
	if _, err := os.Stat(filepath.Join(home, "profile.toml")); err == nil {
		t.Fatal("scan without --apply wrote the profile")
	}

	if out, err := run(t, home, "scan", "--root", root, "--apply"); err != nil || !strings.Contains(out, "Recorded in") {
		t.Fatalf("scan --apply: %v\n%s", err, out)
	}
	p, err := profile.Load(filepath.Join(home, "profile.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Systems, ",") != "debian:12" || len(p.Packages) != 3 {
		t.Fatalf("profile after apply: %+v", p)
	}

	// Cached Debian advisories: one for an unpatched package, one already
	// patched, one for a package that is not installed.
	if _, err := run(t, home, "source", "enable", "debian"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	adv := func(id, pkg, fixed string) source.Item {
		return source.Item{Source: "debian", ID: id, Title: pkg + " update", Published: now, Modified: now,
			Affected: []source.Affected{{Ecosystem: "Debian:12", Package: pkg, Fixed: []string{fixed}}}}
	}
	if err := store.SaveCache(home, store.Cache{Version: 3, Source: "debian", SyncedAt: now, Items: []source.Item{
		adv("DLA-1-1", "expat", "2.5.0-1+deb12u6"),
		adv("DSA-2-1", "openssl", "3.0.14-1~deb12u1"),
		adv("DSA-3-1", "zlib", "1:1.2.13.dfsg-1+deb12u1"),
	}}); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, home, "check", "--no-sync", "--dry-run", "--json")
	var rep struct {
		Groups []struct {
			Name     string
			Findings []struct{ ID string }
		}
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var ids []string
	for _, g := range rep.Groups {
		for _, f := range g.Findings {
			ids = append(ids, f.ID)
		}
	}
	if strings.Join(ids, ",") != "DLA-1-1" {
		t.Fatalf("want only the unpatched expat advisory, got %v\n%s", ids, out)
	}

	// Removing the system drops its recorded packages too.
	if _, err := run(t, home, "profile", "rm", "debian:12"); err != nil {
		t.Fatal(err)
	}
	if p, _ := profile.Load(filepath.Join(home, "profile.toml")); len(p.Packages) != 0 {
		t.Fatalf("packages left after rm: %v", p.Packages)
	}
}

func TestScanRPMNeedsList(t *testing.T) {
	home := t.TempDir()
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("ID=\"sles\"\nVERSION_ID=\"15.6\"\n"), 0o644)
	if _, err := run(t, home, "scan", "--root", root); err == nil || !strings.Contains(err.Error(), "rpm -qa") {
		t.Fatalf("want a hint to pipe rpm -qa, got %v", err)
	}
	list := filepath.Join(t.TempDir(), "rpms.txt")
	os.WriteFile(list, []byte("libopenssl3 3.1.4-150600.5.15.1 openssl-3-3.1.4-150600.5.15.1.src.rpm\n"), 0o644)
	out, err := run(t, home, "scan", "--root", root, "--rpm-list", list, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res scanResult
	json.Unmarshal([]byte(out), &res)
	if res.System != "sles:15-sp6" || res.Packages["openssl-3"] != "3.1.4-150600.5.15.1" {
		t.Fatalf("scan: %s", out)
	}
}
