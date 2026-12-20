// Package notify sends reports to Slack and email and writes Atom files.
// Secrets come only from environment variables, never from the profile.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/PetrVorlicek/patchrat/internal/match"
	"github.com/PetrVorlicek/patchrat/internal/report"
)

// Environment variables.
const (
	EnvSlack    = "PATCHRAT_SLACK_WEBHOOK"
	EnvSMTPHost = "PATCHRAT_SMTP_HOST"
	EnvSMTPPort = "PATCHRAT_SMTP_PORT" // default 587; 465 means TLS from the start
	EnvSMTPUser = "PATCHRAT_SMTP_USER"
	EnvSMTPPass = "PATCHRAT_SMTP_PASSWORD"
	EnvSMTPFrom = "PATCHRAT_SMTP_FROM" // default: the user
)

// Slack posts the report to the incoming webhook in $PATCHRAT_SLACK_WEBHOOK.
func Slack(ctx context.Context, c *http.Client, r report.Report) error {
	url := os.Getenv(EnvSlack)
	if url == "" {
		return fmt.Errorf("slack: set %s to an incoming webhook URL", EnvSlack)
	}
	if !strings.HasPrefix(url, "https://") {
		return fmt.Errorf("slack: %s must be an https:// URL", EnvSlack)
	}
	body, _ := json.Marshal(map[string]string{"text": r.Slack(3900)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		// The error text can contain the webhook URL, which is a secret.
		return errors.New("slack: request failed: " + strings.ReplaceAll(err.Error(), url, "$"+EnvSlack))
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("slack: webhook answered %s", resp.Status)
	}
	return nil
}

// Email sends the report as plain text to the given addresses over SMTP,
// configured by the PATCHRAT_SMTP_* environment variables.
func Email(to []string, r report.Report) error {
	host := os.Getenv(EnvSMTPHost)
	if host == "" {
		return fmt.Errorf("email: set %s (and %s, %s, %s, %s as needed)", EnvSMTPHost, EnvSMTPPort, EnvSMTPUser, EnvSMTPPass, EnvSMTPFrom)
	}
	port := os.Getenv(EnvSMTPPort)
	if port == "" {
		port = "587"
	}
	user, pass := os.Getenv(EnvSMTPUser), os.Getenv(EnvSMTPPass)
	from := os.Getenv(EnvSMTPFrom)
	if from == "" {
		from = user
	}
	fromAddr, err := mail.ParseAddress(from)
	if err != nil {
		return fmt.Errorf("email: %s %q: %w", EnvSMTPFrom, from, err)
	}
	var rcpt []string
	for _, t := range to {
		a, err := mail.ParseAddress(t)
		if err != nil {
			return fmt.Errorf("email: recipient %q: %w", t, err)
		}
		rcpt = append(rcpt, a.Address)
	}
	if len(rcpt) == 0 {
		return errors.New("email: no recipients")
	}

	var body bytes.Buffer
	fmt.Fprintf(&body, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
		fromAddr.String(), strings.Join(rcpt, ", "), r.Subject(), time.Now().Format(time.RFC1123Z))
	var text bytes.Buffer
	r.Text(&text)
	body.WriteString(strings.ReplaceAll(text.String(), "\n", "\r\n"))

	var auth smtp.Auth
	if user != "" {
		auth = smtp.PlainAuth("", user, pass, host)
	}
	addr := net.JoinHostPort(host, port)
	if port != "465" {
		// STARTTLS is used when the server offers it; PlainAuth refuses to
		// send a password unencrypted except to localhost.
		return smtp.SendMail(addr, auth, fromAddr.Address, rcpt, body.Bytes())
	}
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: host})
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(fromAddr.Address); err != nil {
		return err
	}
	for _, a := range rcpt {
		if err := c.Rcpt(a); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(body.Bytes()); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

type atomFeed struct {
	XMLName xml.Name    `xml:"http://www.w3.org/2005/Atom feed"`
	ID      string      `xml:"id"`
	Title   string      `xml:"title"`
	Updated string      `xml:"updated"`
	Entries []atomEntry `xml:"entry"`
}

type atomEntry struct {
	ID      string `xml:"id"`
	Title   string `xml:"title"`
	Updated string `xml:"updated"`
	Link    *struct {
		Href string `xml:"href,attr"`
	} `xml:"link,omitempty"`
	Summary string `xml:"summary"`
}

// Atom writes every finding of the last 7 days to an Atom file, so any feed
// reader can follow it. The file is replaced atomically.
func Atom(path string, profilePath string, findings []match.Finding, now time.Time) error {
	f := atomFeed{ID: "patchrat:" + profilePath, Title: "patchrat: " + profilePath, Updated: now.UTC().Format(time.RFC3339)}
	for _, fd := range findings {
		title := fd.Product + ": " + fd.Title
		if fd.Exploited {
			title = "[EXPLOITED] " + title
		}
		e := atomEntry{ID: "patchrat:" + fd.Key, Title: title, Updated: fd.Date.UTC().Format(time.RFC3339),
			Summary: strings.TrimSpace(report.Line(fd) + "\n" + fd.Why)}
		if fd.URL != "" {
			e.Link = &struct {
				Href string `xml:"href,attr"`
			}{fd.URL}
		}
		f.Entries = append(f.Entries, e)
	}
	b, err := xml.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append([]byte(xml.Header), b...), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
