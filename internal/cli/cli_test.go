package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func run(t *testing.T, home string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	root := New(&out)
	root.SetArgs(append([]string{"--home", home}, args...))
	err := root.Execute()
	return out.String(), err
}

func TestSourceLifecycleAndSync(t *testing.T) {
	today := time.Now().UTC().Format(time.RFC1123Z)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<rss><channel><item><title>k3s v1.31.4 security fix</title><guid>r1</guid><pubDate>%s</pubDate></item></channel></rss>`, today)
	}))
	defer srv.Close()
	home := t.TempDir()

	// Built-in sources appear on first use.
	out, err := run(t, home, "source", "list", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var list struct{ Sources []struct{ Name string } }
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list.Sources) != 4 {
		t.Fatalf("list: %v %s", err, out)
	}

	// Switch the built-ins off so the test stays offline; comments survive.
	for _, n := range []string{"debian", "kev", "suse", "ubuntu"} {
		if _, err := run(t, home, "source", "disable", n); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(home, "sources", "kev.toml"))
	if !strings.Contains(string(b), "# CISA") || !strings.Contains(string(b), "enabled = false") {
		t.Errorf("disable rewrote the file badly:\n%s", b)
	}

	if _, err := run(t, home, "source", "add", "k3s", "--format", "rss", "--url", srv.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, home, "source", "add", "k3s", "--format", "rss", "--url", srv.URL); err == nil {
		t.Error("adding a duplicate should fail without --force")
	}
	if _, err := run(t, home, "source", "add", "bad", "--format", "xml", "--url", srv.URL); err == nil {
		t.Error("bad format accepted")
	}

	out, err = run(t, home, "source", "test", "k3s")
	if err != nil || !strings.Contains(out, "k3s v1.31.4") {
		t.Fatalf("test: %v %s", err, out)
	}

	out, err = run(t, home, "sync", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Sources []syncResult
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Sources) != 1 || !res.Sources[0].OK || res.Sources[0].New != 1 || res.Sources[0].Cached != 1 {
		t.Fatalf("sync: %s", out)
	}
	if out, _ := run(t, home, "sync"); !strings.Contains(out, "0 new or changed") {
		t.Errorf("second sync: %s", out)
	}

	if _, err := run(t, home, "source", "rm", "k3s"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, "cache", "k3s.json")); !os.IsNotExist(err) {
		t.Error("cache not removed with source")
	}
}

func TestSyncReportsFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "nope", 500) }))
	defer srv.Close()
	home := t.TempDir()
	run(t, home, "source", "list")
	for _, n := range []string{"debian", "kev", "suse", "ubuntu"} {
		run(t, home, "source", "disable", n)
	}
	run(t, home, "source", "add", "broken", "--format", "kev", "--url", srv.URL)
	out, err := run(t, home, "sync")
	if err == nil || !strings.Contains(out, "FAILED") {
		t.Fatalf("want failure, got %v %s", err, out)
	}
}

func TestHomeDoesNotCreateFiles(t *testing.T) {
	home := filepath.Join(t.TempDir(), "h")
	if out, err := run(t, home, "home"); err != nil || strings.TrimSpace(out) != home {
		t.Fatalf("%v %q", err, out)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Error("home command created the folder")
	}
}
