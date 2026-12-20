package source

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
var since = now.Add(-MaxLookback)

func osvJSON(id, published string) string {
	return fmt.Sprintf(`{"id":%q,"summary":"fix in %s","published":%q,"modified":"2026-12-19T00:00:00Z",
	"aliases":["CVE-2026-1"],"affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"nginx"},
	"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.26.3-1"}]}]}]}`, id, id, published)
}

// osvServer serves an index and records; it counts record downloads.
func osvServer(t *testing.T, index string, records map[string]string, hits *int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/modified_id.csv" {
			fmt.Fprint(w, index)
			return
		}
		atomic.AddInt32(hits, 1)
		body, ok := records[strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), ".json")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestOSVSkipsRestampedOldAdvisories(t *testing.T) {
	// One new advisory, one new follow-up of an old number, and many old
	// advisories re-stamped by a bulk update. Only the two new ones count.
	records := map[string]string{
		"USN-9000-1":        osvJSON("USN-9000-1", "2026-12-18T00:00:00Z"),
		"USN-8000-2":        osvJSON("USN-8000-2", "2026-12-17T00:00:00Z"),
		"UBUNTU-CVE-2026-1": osvJSON("UBUNTU-CVE-2026-1", "2026-12-18T00:00:00Z"),
	}
	var index strings.Builder
	index.WriteString("2026-12-19T10:00:00Z,USN-9000-1\n2026-12-19T10:00:00Z,UBUNTU-CVE-2026-1\n2026-12-19T09:00:00Z,USN-8000-2\n")
	for i := 8999; i > 8900; i-- {
		id := fmt.Sprintf("USN-%d-1", i)
		records[id] = osvJSON(id, "2026-01-01T00:00:00Z")
		fmt.Fprintf(&index, "2026-12-15T00:00:00Z,%s\n", id)
	}
	index.WriteString("2026-11-01T00:00:00Z,USN-1-1\n") // older than the window: never read

	var hits int32
	srv := osvServer(t, index.String(), records, &hits)
	s := Source{Name: "ubuntu", Format: FormatOSV, URL: srv.URL, IDPrefixes: []string{"USN-"}, Enabled: true}

	res, err := Fetch(context.Background(), srv.Client(), s, Options{Since: since})
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(res.Items); got != "USN-9000-1 USN-8000-2" {
		t.Fatalf("items = %q", got)
	}
	if res.Changed != 101 {
		t.Errorf("changed = %d, want 101", res.Changed)
	}
	// 2 new + osvOldStop old (rounded up to a whole chunk), not all 99 old ones.
	if hits > 2+osvOldStop+osvWorkers {
		t.Errorf("downloaded %d records, early stop did not work", hits)
	}
	it := res.Items[0]
	if it.Source != "ubuntu" || it.Affected[0].Package != "nginx" || it.Affected[0].Fixed[0] != "1.26.3-1" || it.Aliases[0] != "CVE-2026-1" {
		t.Errorf("bad item: %+v", it)
	}

	// Second run: everything known, nothing downloaded.
	known := map[string]time.Time{}
	for _, it := range res.Items {
		known[it.ID] = it.Modified
	}
	hits = 0
	if _, err := Fetch(context.Background(), srv.Client(), s, Options{Since: since, Known: known, Old: res.Old}); err != nil {
		t.Fatal(err)
	}
	if hits > 99-int32(len(res.Old)) {
		t.Errorf("second run downloaded %d records", hits)
	}
}

func TestKEV(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"vulnerabilities":[
		 {"cveID":"CVE-2026-2","vendorProject":"OpenBSD","product":"OpenSSH","vulnerabilityName":"OpenSSH bug","dateAdded":"2026-12-18"},
		 {"cveID":"CVE-2020-1","vendorProject":"Old","product":"Thing","vulnerabilityName":"old","dateAdded":"2021-11-03"}]}`)
	}))
	defer srv.Close()
	res, err := Fetch(context.Background(), srv.Client(), Source{Name: "kev", Format: FormatKEV, URL: srv.URL}, Options{Since: since})
	if err != nil {
		t.Fatal(err)
	}
	if ids(res.Items) != "CVE-2026-2" || !res.Items[0].Exploited || res.Items[0].Affected[0].Vendor != "OpenBSD" {
		t.Fatalf("got %+v", res.Items)
	}
}

func TestRSSAndAtom(t *testing.T) {
	feeds := map[string]string{
		"/rss": `<rss><channel>
		  <item><title>New &amp; shiny</title><link>https://x/1</link><guid>g1</guid><pubDate>Fri, 18 Dec 2026 10:00:00 +0000</pubDate><description>&lt;p&gt;hi&lt;/p&gt;</description></item>
		  <item><title>Old</title><link>https://x/2</link><pubDate>Mon, 01 Jan 2024 10:00:00 +0000</pubDate></item>
		</channel></rss>`,
		"/atom": `<feed xmlns="http://www.w3.org/2005/Atom">
		  <entry><id>tag:1</id><title>Release v1.2</title><link rel="alternate" href="https://x/r"/><updated>2026-12-19T08:00:00Z</updated></entry>
		</feed>`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, feeds[r.URL.Path]) }))
	defer srv.Close()

	res, err := Fetch(context.Background(), srv.Client(), Source{Name: "r", Format: FormatRSS, URL: srv.URL + "/rss"}, Options{Since: since})
	if err != nil {
		t.Fatal(err)
	}
	if ids(res.Items) != "g1" || res.Items[0].Title != "New & shiny" || res.Items[0].Summary != "hi" {
		t.Fatalf("rss: %+v", res.Items)
	}
	res, err = Fetch(context.Background(), srv.Client(), Source{Name: "a", Format: FormatRSS, URL: srv.URL + "/atom"}, Options{Since: since})
	if err != nil {
		t.Fatal(err)
	}
	if ids(res.Items) != "tag:1" || res.Items[0].URL != "https://x/r" {
		t.Fatalf("atom: %+v", res.Items)
	}
}

func TestSourceFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sources")
	if err := WriteDefaults(dir); err != nil {
		t.Fatal(err)
	}
	all, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range all {
		names = append(names, s.Name)
	}
	if got := strings.Join(names, " "); got != "debian kev suse ubuntu" {
		t.Fatalf("defaults = %q", got)
	}

	// Defaults are not written again once the folder exists.
	os.Remove(filepath.Join(dir, "kev.toml"))
	WriteDefaults(dir)
	if _, err := os.Stat(filepath.Join(dir, "kev.toml")); err == nil {
		t.Error("removed default came back")
	}

	// Round trip and validation.
	s := Source{Name: "my-feed", Format: FormatRSS, URL: "https://example.com/feed.xml", Enabled: true}
	if err := Save(dir, s); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadFile(filepath.Join(dir, "my-feed.toml")); err != nil || got.URL != s.URL || !got.Enabled {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	for _, bad := range []Source{
		{Name: "Bad Name", Format: FormatRSS, URL: "https://x"},
		{Name: "x", Format: "json", URL: "https://x"},
		{Name: "x", Format: FormatRSS, URL: "ftp://x"},
		{Name: "x", Format: FormatRSS, URL: "https://x", IDPrefixes: []string{"A"}},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	os.WriteFile(filepath.Join(dir, "typo.toml"), []byte("format = \"rss\"\nurl = \"https://x\"\nenabeld = true\n"), 0o644)
	if _, err := LoadFile(filepath.Join(dir, "typo.toml")); err == nil || !strings.Contains(err.Error(), "enabeld") {
		t.Errorf("unknown key not reported: %v", err)
	}
}

func TestSeriesOrder(t *testing.T) {
	var cands []osvCandidate
	for _, id := range []string{"USN-99-1", "USN-100-1", "USN-100-2", "SUSE-SU-2026:12-1", "SUSE-SU-2026:3-1", "SUSE-SU-2025:900-1"} {
		cands = append(cands, osvCandidate{id: id})
	}
	var got []string
	for _, g := range osvSeries(cands) {
		var ids []string
		for _, c := range g.cands {
			ids = append(ids, c.id)
		}
		got = append(got, fmt.Sprintf("%v:%s", g.followUps, strings.Join(ids, ",")))
	}
	want := "false:SUSE-SU-2026:12-1,SUSE-SU-2026:3-1,SUSE-SU-2025:900-1 false:USN-100-1,USN-99-1 true:USN-100-2"
	if strings.Join(got, " ") != want {
		t.Fatalf("series\n got %s\nwant %s", strings.Join(got, " "), want)
	}
}

func ids(items []Item) string {
	var s []string
	for _, it := range items {
		s = append(s, it.ID)
	}
	return strings.Join(s, " ")
}
