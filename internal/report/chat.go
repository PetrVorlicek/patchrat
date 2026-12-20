package report

import (
	"fmt"
	"strings"
)

// Subject is a one-line summary, for email subjects.
func (r Report) Subject() string {
	exploited := 0
	for _, g := range r.Groups {
		for _, f := range g.Findings {
			if f.Exploited {
				exploited++
			}
		}
	}
	s := "patchrat: " + plural(r.New, "new finding", "new findings")
	if exploited > 0 {
		s += fmt.Sprintf(" (%d exploited)", exploited)
	}
	return s
}

// Slack renders the report as Slack mrkdwn, at most max characters.
func (r Report) Slack(max int) string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace
	var lines []string
	lines = append(lines, fmt.Sprintf("*%s* · `%s`", esc(r.Subject()), esc(r.Profile)))
	for _, g := range r.Groups {
		switch {
		case g.Collapsed:
			lines = append(lines, fmt.Sprintf("*%s*: %s", esc(g.Name), esc(g.Summary())))
			continue
		case g.Exploited:
			lines = append(lines, fmt.Sprintf(":rotating_light: *%s* EXPLOITED", esc(g.Name)))
		case g.Severity != "unknown":
			lines = append(lines, fmt.Sprintf("*%s* %s", esc(g.Name), g.Severity))
		default:
			lines = append(lines, fmt.Sprintf("*%s*", esc(g.Name)))
		}
		for _, f := range g.Findings {
			l := "• "
			if f.URL != "" {
				l += fmt.Sprintf("<%s|%s>", f.URL, esc(nonURL(f.ID, f.Title)))
			} else {
				l += esc(f.ID)
			}
			l += " " + esc(trim(f.Title, 80))
			if len(f.Fixes) > 0 {
				l += " → " + esc(f.Fixes[0])
			}
			lines = append(lines, l)
		}
	}
	var b strings.Builder
	for i, l := range lines {
		if b.Len()+len(l) > max-60 {
			fmt.Fprintf(&b, "… and %d more lines: run `patchrat check --all`", len(lines)-i)
			break
		}
		b.WriteString(l + "\n")
	}
	return b.String()
}

func nonURL(id, title string) string {
	if strings.Contains(id, "://") {
		return trim(title, 40)
	}
	return id
}
