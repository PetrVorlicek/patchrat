package notify

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PetrVorlicek/patchrat/internal/match"
	"github.com/PetrVorlicek/patchrat/internal/report"
)

var rep = report.Report{Profile: "/p.toml", New: 2, Groups: []report.Group{
	{Name: "openssh", Exploited: true, Findings: []match.Finding{{ID: "USN-1-1", Title: "openssh <bug>", URL: "https://u/1", Exploited: true, Fixes: []string{"ubuntu:24.04 openssh 1:9.6"}}}},
	{Name: "linux-kernel", Collapsed: true, Findings: []match.Finding{{ID: "DLA-1-1"}}},
}}

func TestSlack(t *testing.T) {
	var got string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		got = body["text"]
	}))
	defer srv.Close()

	t.Setenv(EnvSlack, "")
	if err := Slack(context.Background(), srv.Client(), rep); err == nil {
		t.Fatal("missing webhook not reported")
	}
	t.Setenv(EnvSlack, srv.URL)
	if err := Slack(context.Background(), srv.Client(), rep); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 new findings (1 exploited)", ":rotating_light: *openssh* EXPLOITED", "<https://u/1|USN-1-1> openssh &lt;bug&gt; → ubuntu:24.04 openssh 1:9.6", "*linux-kernel*: 1 new advisory"} {
		if !strings.Contains(got, want) {
			t.Errorf("slack text lacks %q:\n%s", want, got)
		}
	}
}

func TestSlackDoesNotLeakWebhook(t *testing.T) {
	secret := "https://127.0.0.1:1/services/SECRET"
	t.Setenv(EnvSlack, secret)
	err := Slack(context.Background(), &http.Client{Timeout: time.Second}, rep)
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("error must not contain the webhook: %v", err)
	}
}

// fakeSMTP accepts one message and returns it.
func fakeSMTP(t *testing.T) (addr string, msg chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	msg = make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		say := func(s string) { io.WriteString(c, s+"\r\n") }
		say("220 fake")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					msg <- data.String()
					say("250 ok")
					continue
				}
				data.WriteString(line)
				continue
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				say("250 fake")
			case cmd == "DATA":
				inData = true
				say("354 go")
			case cmd == "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	return ln.Addr().String(), msg
}

func TestEmail(t *testing.T) {
	addr, msg := fakeSMTP(t)
	host, port, _ := net.SplitHostPort(addr)
	t.Setenv(EnvSMTPHost, host)
	t.Setenv(EnvSMTPPort, port)
	t.Setenv(EnvSMTPUser, "")
	t.Setenv(EnvSMTPFrom, "patchrat@example.com")
	if err := Email([]string{"me@example.com", "Ops <ops@example.com>"}, rep); err != nil {
		t.Fatal(err)
	}
	got := <-msg
	for _, want := range []string{"Subject: patchrat: 2 new findings (1 exploited)", "To: me@example.com, ops@example.com", "!! openssh  EXPLOITED"} {
		if !strings.Contains(got, want) {
			t.Errorf("mail lacks %q:\n%s", want, got)
		}
	}
	if err := Email([]string{"not an address"}, rep); err == nil {
		t.Error("bad recipient accepted")
	}
}

func TestAtom(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out", "feed.xml")
	fs := []match.Finding{{Key: "ubuntu/USN-1-1", ID: "USN-1-1", Title: "openssh", Product: "openssh", URL: "https://u/1", Exploited: true, Date: time.Now()}}
	if err := Atom(path, "/p.toml", fs, time.Now()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	var f atomFeed
	if err := xml.Unmarshal(b, &f); err != nil || len(f.Entries) != 1 || f.Entries[0].Title != "[EXPLOITED] openssh: openssh" {
		t.Fatalf("atom: %v\n%s", err, b)
	}
}
