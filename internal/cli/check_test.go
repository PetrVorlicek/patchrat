package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// offlineHome sets up a home whose only source is a local KEV-style server.
func offlineHome(t *testing.T, kev string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, kev) }))
	t.Cleanup(srv.Close)
	home := t.TempDir()
	run(t, home, "source", "list")
	for _, n := range []string{"debian", "kev", "suse", "ubuntu"} {
		run(t, home, "source", "disable", n)
	}
	if _, err := run(t, home, "source", "add", "testkev", "--format", "kev", "--url", srv.URL); err != nil {
		t.Fatal(err)
	}
	return home
}

func kevJSON(entries ...string) string {
	today := time.Now().UTC().Format("2006-01-02")
	var parts []string
	for _, e := range entries {
		vendor, product, _ := strings.Cut(e, "/")
		parts = append(parts, fmt.Sprintf(`{"cveID":"CVE-2026-%d","vendorProject":%q,"product":%q,"vulnerabilityName":"%s bug","dateAdded":%q}`, len(parts)+1, vendor, product, product, today))
	}
	return `{"vulnerabilities":[` + strings.Join(parts, ",") + `]}`
}

func TestCheck(t *testing.T) {
	home := offlineHome(t, kevJSON("OpenBSD/OpenSSH", "Acme/Widget"))

	if _, err := run(t, home, "check"); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty profile: %v", err)
	}
	if _, err := run(t, home, "profile", "add", "openssh", "redis", "debian:12"); err != nil {
		t.Fatal(err)
	}

	out, err := run(t, home, "check", "--json")
	var code exitCode
	if !errors.As(err, &code) || code != ExitFindings {
		t.Fatalf("want exit %d, got %v\n%s", ExitFindings, err, out)
	}
	var rep struct {
		New    int
		Groups []struct {
			Name      string
			Exploited bool
		}
		Quiet []string
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.New != 1 || rep.Groups[0].Name != "openssh" || !rep.Groups[0].Exploited || strings.Join(rep.Quiet, ",") != "redis" {
		t.Fatalf("report: %s", out)
	}

	// Already reported: nothing new, exit 0.
	if out, err := run(t, home, "check"); err != nil || !strings.Contains(out, "0 new findings") {
		t.Fatalf("second check: %v %s", err, out)
	}
	// --all shows it again without changing state.
	if _, err := run(t, home, "check", "--all", "--no-sync"); !errors.As(err, &code) {
		t.Fatalf("--all: %v", err)
	}
	if _, err := run(t, home, "check", "--no-sync"); err != nil {
		t.Fatalf("--all must not change state: %v", err)
	}
	// Mute hides it.
	run(t, home, "profile", "mute", "CVE-2026-1")
	if out, _ := run(t, home, "check", "--all", "--no-sync"); !strings.Contains(out, "0 new") {
		t.Errorf("muted: %s", out)
	}
}

func TestCheckUsesProjectProfile(t *testing.T) {
	home := offlineHome(t, kevJSON("Acme/Widget"))
	dir := t.TempDir()
	wd, _ := os.Getwd()
	t.Cleanup(func() { os.Chdir(wd) })
	os.Chdir(dir)
	os.WriteFile(filepath.Join(dir, "patchrat.toml"), []byte("products = [\"widget\"]\n"), 0o644)
	out, err := run(t, home, "check")
	var code exitCode
	if !errors.As(err, &code) || !strings.Contains(out, "patchrat.toml") || !strings.Contains(out, "widget") {
		t.Fatalf("project profile not used: %v\n%s", err, out)
	}
}

func TestParseSince(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	for in, want := range map[string]time.Time{
		"3d":         now.AddDate(0, 0, -3),
		"12h":        now.Add(-12 * time.Hour),
		"2026-12-18": time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
	} {
		if got, err := parseSince(in, now); err != nil || !got.Equal(want) {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	if _, err := parseSince("yesterday", now); err == nil {
		t.Error("bad --since accepted")
	}
}

func TestCheckWritesRSSFileAndNotifyTest(t *testing.T) {
	home := offlineHome(t, kevJSON("OpenBSD/OpenSSH"))
	feed := filepath.Join(t.TempDir(), "feed.xml")
	run(t, home, "profile", "add", "openssh")
	if _, err := run(t, home, "profile", "set", "notify.rss_file", feed); err != nil {
		t.Fatal(err)
	}
	run(t, home, "check")
	b, err := os.ReadFile(feed)
	if err != nil || !strings.Contains(string(b), "[EXPLOITED] openssh") {
		t.Fatalf("rss file: %v\n%s", err, b)
	}
	out, err := run(t, home, "notify", "test", "--json")
	if err != nil || !strings.Contains(out, `"rss_file": "ok"`) {
		t.Fatalf("notify test: %v %s", err, out)
	}
	// --all is a review: it must not try to notify (Slack has no webhook here).
	t.Setenv("PATCHRAT_SLACK_WEBHOOK", "")
	run(t, home, "profile", "set", "notify.slack", "true")
	run(t, home, "profile", "unmute", "x")
	out, _ = run(t, home, "check", "--all", "--no-sync")
	if strings.Contains(out, "warning") {
		t.Errorf("--all must not notify: %s", out)
	}
}
