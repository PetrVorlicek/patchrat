package source

import (
	"context"
	"encoding/xml"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// feed covers RSS 2.0 (<rss><channel><item>) and Atom (<feed><entry>).
type feed struct {
	Items []struct {
		Title       string `xml:"title"`
		Link        string `xml:"link"`
		GUID        string `xml:"guid"`
		Description string `xml:"description"`
		PubDate     string `xml:"pubDate"`
		Date        string `xml:"date"` // dc:date
	} `xml:"channel>item"`
	Entries []struct {
		Title string `xml:"title"`
		ID    string `xml:"id"`
		Links []struct {
			Href string `xml:"href,attr"`
			Rel  string `xml:"rel,attr"`
		} `xml:"link"`
		Summary   string `xml:"summary"`
		Content   string `xml:"content"`
		Published string `xml:"published"`
		Updated   string `xml:"updated"`
	} `xml:"entry"`
}

var timeLayouts = []string{time.RFC1123Z, time.RFC1123, time.RFC3339Nano, time.RFC3339,
	"Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST", "2006-01-02"}

func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, l := range timeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

var tagRx = regexp.MustCompile(`<[^>]*>`)

func plain(s string) string { return html.UnescapeString(tagRx.ReplaceAllString(s, " ")) }

func fetchRSS(ctx context.Context, c *http.Client, s Source, since time.Time) ([]Item, error) {
	body, err := get(ctx, c, s.URL)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	var f feed
	if err := xml.NewDecoder(body).Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: not an RSS or Atom feed: %w", s.URL, err)
	}
	return f.items(since), nil
}

// items returns entries dated at or after since. Undated entries are kept:
// without a date there is no way to tell they are old.
func (f feed) items(since time.Time) []Item {
	var out []Item
	add := func(id, title, link, summary string, published, updated time.Time) {
		if id == "" {
			id = link
		}
		if id == "" {
			return
		}
		it := Item{ID: id, Title: strings.TrimSpace(plain(title)), URL: strings.TrimSpace(link),
			Summary: firstLine(plain(summary), 300), Published: published, Modified: updated}
		if it.Modified.IsZero() {
			it.Modified = it.Published
		}
		if !it.Date().IsZero() && it.Date().Before(since) {
			return
		}
		out = append(out, it)
	}
	for _, i := range f.Items {
		pub := parseTime(i.PubDate)
		if pub.IsZero() {
			pub = parseTime(i.Date)
		}
		add(strings.TrimSpace(i.GUID), i.Title, i.Link, i.Description, pub, time.Time{})
	}
	for _, e := range f.Entries {
		link := ""
		for _, l := range e.Links {
			if l.Rel == "" || l.Rel == "alternate" {
				link = l.Href
				break
			}
		}
		summary := e.Summary
		if summary == "" {
			summary = e.Content
		}
		add(strings.TrimSpace(e.ID), e.Title, link, summary, parseTime(e.Published), parseTime(e.Updated))
	}
	return out
}
