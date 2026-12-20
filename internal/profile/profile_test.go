package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemMatches(t *testing.T) {
	cases := []struct {
		sys, eco string
		want     bool
	}{
		{"ubuntu:24.04", "Ubuntu:24.04:LTS", true},
		{"ubuntu:24.04", "Ubuntu:Pro:24.04:LTS", true},
		{"ubuntu:24.04", "Ubuntu:22.04:LTS", false},
		{"debian:12", "Debian:12", true},
		{"debian:12", "Debian:13", false},
		{"sles:15-sp6", "SUSE:Linux Enterprise Server 15 SP6-LTSS", true},
		{"sles:15-sp6", "SUSE:Linux Enterprise Server 15 SP7", false},
		{"sles:15-sp6", "SUSE:Linux Enterprise Server 15 SP60", false},
		{"opensuse-leap:15.6", "openSUSE:Leap 15.6", true},
		{"opensuse-leap:15.6", "openSUSE:Leap 15.60", false},
		{"alpine:v3.20", "Alpine:v3.20", true},
	}
	for _, c := range cases {
		s, err := ParseSystem(c.sys)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Matches(c.eco); got != c.want {
			t.Errorf("%s matches %q = %v, want %v", c.sys, c.eco, got, c.want)
		}
	}
	if _, err := ParseSystem("ubuntu"); err == nil {
		t.Error("system without release accepted")
	}
}

func TestAliases(t *testing.T) {
	as, err := LoadAliases(filepath.Join(t.TempDir(), "aliases.toml"))
	if err != nil {
		t.Fatal(err)
	}
	k := as.Get("linux-kernel")
	if !k.Collapse || !k.MatchesPackage("linux-aws") || !k.MatchesPackage("kernel-default") || k.MatchesPackage("linuxdoc") {
		t.Errorf("kernel alias: %+v", k)
	}
	if !as.Get("openssh").MatchesText("OpenBSD OpenSSH Remote Code Execution") {
		t.Error("openssh keyword")
	}
	if as.Get("git").MatchesText("GitLab CE") || !as.Get("git").MatchesText("Git: credential leak") {
		t.Error("keywords must match whole words only")
	}
	custom := as.Get("acme-portal")
	if !custom.MatchesPackage("acme-portal") || !custom.MatchesText("acme-portal 2.0 released") {
		t.Errorf("unknown products match by own name: %+v", custom)
	}
}

func TestProfileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.toml")
	p := Profile{Systems: []string{"debian:12", "ubuntu:24.04", "debian:12"}, Products: []string{"nginx", " redis "}}
	p.Filters.MinSeverity = "high"
	if err := Save(path, p); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.Systems, ",") != "debian:12,ubuntu:24.04" || strings.Join(got.Products, ",") != "nginx,redis" || got.Filters.MinSeverity != "high" {
		t.Errorf("round trip: %+v", got)
	}
	os.WriteFile(path, []byte("products = [\"x\"]\n[filters]\nmin_severity = \"urgent\"\n"), 0o644)
	if _, err := Load(path); err == nil {
		t.Error("bad severity accepted")
	}
	if p, err := Load(filepath.Join(t.TempDir(), "missing.toml")); err != nil || !p.Empty() {
		t.Errorf("missing profile: %+v %v", p, err)
	}
}
