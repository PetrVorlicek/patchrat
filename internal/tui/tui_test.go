package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PetrVorlicek/patchrat/internal/profile"
	"github.com/PetrVorlicek/patchrat/internal/source"
)

func press(t *testing.T, m Model, keys ...string) Model {
	t.Helper()
	for _, k := range keys {
		m.Key(k)
	}
	return m
}

func TestParseKeys(t *testing.T) {
	got := strings.Join(parseKeys([]byte("a\x1b[A\x1b[B\t\x1b[Z\r \x7f\x03é\x1b[1;5C")), ",")
	if got != "a,up,down,tab,shift+tab,enter,space,backspace,ctrl+c,é" {
		t.Errorf("keys = %s", got)
	}
	if strings.Join(parseKeys([]byte("\x1b")), ",") != "esc" {
		t.Error("lone escape")
	}
}

func setup(t *testing.T) (Model, Options) {
	t.Helper()
	dir := t.TempDir()
	aliases, err := profile.LoadAliases(filepath.Join(dir, "aliases.toml"))
	if err != nil {
		t.Fatal(err)
	}
	srcDir := filepath.Join(dir, "sources")
	if err := source.WriteDefaults(srcDir); err != nil {
		t.Fatal(err)
	}
	srcs, _ := source.Load(srcDir)
	items := []source.Item{{Source: "ubuntu", ID: "USN-1-1", Published: time.Now(),
		Affected: []source.Affected{{Ecosystem: "Ubuntu:24.04:LTS", Package: "nginx"}}}}
	opt := Options{ProfilePath: filepath.Join(dir, "profile.toml"), Aliases: aliases, Sources: srcs, SourcesDir: srcDir, Items: items}
	return New(opt), opt
}

func TestPickAndSave(t *testing.T) {
	m, opt := setup(t)
	if !strings.Contains(m.View(), "0 findings") {
		t.Fatalf("empty preview:\n%s", m.View())
	}

	// Systems: search and pick ubuntu:24.04.
	m = press(t, m, "/", "2", "4", ".", "0", "4", "enter")
	// Products: search nginx, pick it; add a custom product.
	m = press(t, m, "tab", "/", "n", "g", "i", "n", "x", "enter")
	m = press(t, m, "/", "a", "c", "m", "e", "-", "p", "o", "r", "t", "a", "l", "enter")
	p := m.Profile()
	if strings.Join(p.Systems, ",") != "ubuntu:24.04" || strings.Join(p.Products, ",") != "nginx,acme-portal" {
		t.Fatalf("picked %+v", p)
	}
	if !strings.Contains(m.View(), "1 findings") || !strings.Contains(m.View(), "[unsaved]") {
		t.Fatalf("preview not updated:\n%s", m.View())
	}

	// Sources: switch off the first (debian). Filters: cycle min severity to low.
	m = press(t, m, "tab", "space", "tab", "space")
	if m.Profile().Filters.MinSeverity != "low" {
		t.Errorf("min severity: %q", m.Profile().Filters.MinSeverity)
	}

	// q with unsaved changes asks first.
	m = press(t, m, "q")
	if !strings.Contains(m.View(), "Unsaved changes") {
		t.Fatalf("no unsaved warning:\n%s", m.View())
	}
	m = press(t, m, "s")
	if !strings.Contains(m.View(), "Saved") {
		t.Fatalf("not saved:\n%s", m.View())
	}

	saved, err := profile.Load(opt.ProfilePath)
	if err != nil || strings.Join(saved.Products, ",") != "acme-portal,nginx" || saved.Filters.MinSeverity != "low" {
		t.Fatalf("saved profile: %+v %v", saved, err)
	}
	b, _ := os.ReadFile(filepath.Join(opt.SourcesDir, "debian.toml"))
	if !strings.Contains(string(b), "enabled = false") || !strings.Contains(string(b), "# Debian") {
		t.Errorf("debian source not switched off cleanly:\n%s", b)
	}
}

func TestEscClearsSearch(t *testing.T) {
	m, _ := setup(t)
	m = press(t, m, "tab", "/", "z", "z", "z")
	if !strings.Contains(m.View(), "+ add zzz") {
		t.Fatalf("no add row:\n%s", m.View())
	}
	m = press(t, m, "esc")
	if strings.Contains(m.View(), "zzz") || len(m.Profile().Products) != 0 {
		t.Fatalf("esc did not clear:\n%s", m.View())
	}
}
