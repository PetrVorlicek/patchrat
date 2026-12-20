package match

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PetrVorlicek/patchrat/internal/profile"
	"github.com/PetrVorlicek/patchrat/internal/source"
)

var day = time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

func items() []source.Item {
	return []source.Item{
		{Source: "ubuntu", ID: "USN-1-1", Title: "nginx vulnerabilities", Published: day, Aliases: []string{"CVE-2026-1"}, Severity: []string{"medium"},
			Affected: []source.Affected{{Ecosystem: "Ubuntu:24.04:LTS", Package: "nginx", Fixed: []string{"1.24.0-2ubuntu7.3"}}}},
		{Source: "ubuntu", ID: "USN-2-1", Title: "nginx on 20.04", Published: day,
			Affected: []source.Affected{{Ecosystem: "Ubuntu:20.04:LTS", Package: "nginx"}}},
		{Source: "ubuntu", ID: "USN-3-1", Title: "linux-aws", Published: day, Severity: []string{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
			Affected: []source.Affected{{Ecosystem: "Ubuntu:24.04:LTS", Package: "linux-aws"}}},
		{Source: "ubuntu", ID: "USN-4-1", Title: "vim", Published: day, Severity: []string{"low"},
			Affected: []source.Affected{{Ecosystem: "Ubuntu:24.04:LTS", Package: "vim"}}},
		{Source: "debian", ID: "DSA-5-1", Title: "openssh", Published: day, Aliases: []string{"CVE-2026-9"},
			Affected: []source.Affected{{Ecosystem: "Debian:12", Package: "openssh"}}},
		{Source: "kev", ID: "CVE-2026-7", Title: "ADOdb SQL Injection", Summary: "when connected to a PostgreSQL database", Exploited: true, Published: day,
			Affected: []source.Affected{{Vendor: "ADOdb", Package: "ADOdb"}}},
		{Source: "kev", ID: "CVE-2026-8", Title: "Grafana XSS", Exploited: true, Published: day,
			Affected: []source.Affected{{Vendor: "Grafana Labs", Package: "Grafana"}}},
		{Source: "blog", ID: "https://x/1", Title: "Acme Portal 3.1 fixes auth bypass", Published: day},
		{Source: "pypi", ID: "PYSEC-1", Title: "django", Published: day, Affected: []source.Affected{{Ecosystem: "PyPI", Package: "django"}}},
	}
}

func run(t *testing.T, p profile.Profile) map[string]Finding {
	t.Helper()
	as, err := profile.LoadAliases(filepath.Join(t.TempDir(), "a.toml"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Finding{}
	for _, f := range All(Input{Profile: p, Aliases: as, Items: items(), Exploited: map[string]bool{"CVE-2026-9": true}}) {
		out[f.ID] = f
	}
	return out
}

func ids(m map[string]Finding) string {
	var s []string
	for _, id := range []string{"USN-1-1", "USN-2-1", "USN-3-1", "USN-4-1", "DSA-5-1", "CVE-2026-7", "CVE-2026-8", "https://x/1", "PYSEC-1"} {
		if _, ok := m[id]; ok {
			s = append(s, id)
		}
	}
	return strings.Join(s, " ")
}

func TestMatch(t *testing.T) {
	p := profile.Profile{
		Systems:  []string{"ubuntu:24.04", "debian:12"},
		Products: []string{"nginx", "linux-kernel", "openssh", "postgresql", "grafana", "django"},
		Keywords: []string{"acme portal"},
	}
	got := run(t, p)
	if s := ids(got); s != "USN-1-1 USN-3-1 DSA-5-1 CVE-2026-8 https://x/1 PYSEC-1" {
		t.Fatalf("matched %q", s)
	}
	if f := got["USN-1-1"]; f.Product != "nginx" || f.Fixes[0] != "ubuntu:24.04 nginx 1.24.0-2ubuntu7.3" || f.Severity != "medium" {
		t.Errorf("nginx finding: %+v", f)
	}
	if f := got["USN-3-1"]; f.Product != "linux-kernel" || f.Severity != "high" {
		t.Errorf("kernel finding: %+v", f)
	}
	if !got["DSA-5-1"].Exploited {
		t.Error("advisory fixing a KEV CVE must be exploited")
	}
	if got["https://x/1"].Product != "keyword: acme portal" {
		t.Errorf("keyword: %+v", got["https://x/1"])
	}

	p.Filters.AllPackages = true
	if _, ok := run(t, p)["USN-4-1"]; !ok {
		t.Error("all_packages should include vim")
	}
	p.Filters = profile.Filters{MinSeverity: "high", Mute: []string{"cve-2026-1"}}
	if s := ids(run(t, p)); s != "USN-3-1 DSA-5-1 CVE-2026-8 https://x/1 PYSEC-1" {
		t.Errorf("min_severity high + mute: %q (unknown severity and exploited stay)", s)
	}
	p.Filters = profile.Filters{ExploitedOnly: true}
	if s := ids(run(t, p)); s != "DSA-5-1 CVE-2026-8" {
		t.Errorf("exploited_only: %q", s)
	}
}

func TestPatchedInstallIsHidden(t *testing.T) {
	as, _ := profile.LoadAliases(filepath.Join(t.TempDir(), "a.toml"))
	p := profile.Profile{Systems: []string{"ubuntu:24.04"}, Products: []string{"nginx"}}
	patched := func(system, pkg, fixed string) (bool, bool) { return true, true }
	if fs := All(Input{Profile: p, Aliases: as, Items: items()[:1], Installed: patched}); len(fs) != 0 {
		t.Errorf("already patched package reported: %+v", fs)
	}
	unpatched := func(system, pkg, fixed string) (bool, bool) { return true, false }
	if fs := All(Input{Profile: p, Aliases: as, Items: items()[:1], Installed: unpatched}); len(fs) != 1 {
		t.Errorf("unpatched package not reported")
	}
}

func TestCVSS3(t *testing.T) {
	for vec, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H": 5.9,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	} {
		if got, ok := cvss3(vec); !ok || got != want {
			t.Errorf("%s = %v, want %v", vec, got, want)
		}
	}
	if _, ok := cvss3("CVSS:3.1/AV:X"); ok {
		t.Error("broken vector accepted")
	}
	if Level([]string{"low", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:N"}) != Critical {
		t.Error("level should be the highest")
	}
}

func TestUbuntuProFixIsLabelled(t *testing.T) {
	as, _ := profile.LoadAliases(filepath.Join(t.TempDir(), "a.toml"))
	it := source.Item{Source: "ubuntu", ID: "USN-9-1", Published: day,
		Affected: []source.Affected{{Ecosystem: "Ubuntu:Pro:24.04:LTS", Package: "redis", Fixed: []string{"5:7.0.15-1ubuntu0.24.04.6+esm1"}}}}
	p := profile.Profile{Systems: []string{"ubuntu:24.04"}, Products: []string{"redis"}}
	fs := All(Input{Profile: p, Aliases: as, Items: []source.Item{it}})
	if len(fs) != 1 || fs[0].Fixes[0] != "ubuntu:24.04 redis 5:7.0.15-1ubuntu0.24.04.6+esm1 (Ubuntu Pro)" {
		t.Fatalf("%+v", fs)
	}
}
