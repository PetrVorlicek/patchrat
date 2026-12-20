// Package report groups findings by what to update and renders them.
package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/PetrVorlicek/patchrat/internal/match"
	"github.com/PetrVorlicek/patchrat/internal/profile"
)

// Report is what check shows: the new findings, grouped.
type Report struct {
	Profile  string    `json:"profile"`
	Checked  time.Time `json:"checked"`
	Since    time.Time `json:"since"`    // findings dated before this were not considered
	LastRun  time.Time `json:"last_run"` // previous check, zero if none
	New      int       `json:"new"`      // number of new findings
	Groups   []Group   `json:"groups"`   // what to update, most urgent first
	Quiet    []string  `json:"quiet"`    // products in the profile with nothing new
	Warnings []string  `json:"warnings"` // e.g. sources that failed to sync
}

// Group is the new findings for one product or package.
type Group struct {
	Name      string          `json:"name"`
	Exploited bool            `json:"exploited"`
	Severity  string          `json:"severity"`
	Collapsed bool            `json:"collapsed"` // shown as one line (see aliases "collapse")
	Findings  []match.Finding `json:"findings"`
	level     int
}

// Build groups findings. Collapsing applies to aliases marked collapse,
// unless something in the group is exploited.
func Build(findings []match.Finding, p profile.Profile, as profile.Aliases) ([]Group, []string) {
	byName := map[string]*Group{}
	var order []string
	for _, f := range findings {
		g, ok := byName[f.Product]
		if !ok {
			g = &Group{Name: f.Product}
			byName[f.Product] = g
			order = append(order, f.Product)
		}
		g.Findings = append(g.Findings, f)
		g.Exploited = g.Exploited || f.Exploited
		if f.Level() > g.level {
			g.level = f.Level()
		}
	}
	groups := make([]Group, 0, len(order))
	for _, n := range order {
		g := byName[n]
		g.Severity = match.LevelName(g.level)
		if a, ok := as[n]; ok && a.Collapse && !g.Exploited {
			g.Collapsed = true
		}
		groups = append(groups, *g)
	}
	sort.SliceStable(groups, func(i, j int) bool {
		a, b := groups[i], groups[j]
		if a.Exploited != b.Exploited {
			return a.Exploited
		}
		if a.Collapsed != b.Collapsed {
			return !a.Collapsed
		}
		if a.level != b.level {
			return a.level > b.level
		}
		return a.Name < b.Name
	})
	var quiet []string
	for _, prod := range p.Products {
		if _, ok := byName[prod]; !ok {
			quiet = append(quiet, prod)
		}
	}
	return groups, quiet
}

// Marker is "!!" for exploited, " !" for high or critical, else blank.
func (g Group) Marker() string {
	switch {
	case g.Exploited:
		return "!!"
	case g.level >= match.High:
		return " !"
	}
	return "  "
}

// Summary is a one-line description of a group, used for collapsed groups
// and in chat messages.
func (g Group) Summary() string {
	ids := make([]string, 0, 3)
	for i, f := range g.Findings {
		if i == 3 {
			ids = append(ids, "…")
			break
		}
		ids = append(ids, f.ID)
	}
	return fmt.Sprintf("%s (%s)", plural(len(g.Findings), "new advisory", "new advisories"), strings.Join(ids, ", "))
}

// Text writes the report for a terminal or a plain-text email.
func (r Report) Text(w io.Writer) {
	since := "in the last 7 days"
	if !r.LastRun.IsZero() {
		since = "since " + r.LastRun.Local().Format("2006-01-02 15:04")
	}
	fmt.Fprintf(w, "patchrat · %s %s · %s\n", plural(r.New, "new finding", "new findings"), since, r.Profile)
	for _, wn := range r.Warnings {
		fmt.Fprintf(w, "warning: %s\n", wn)
	}
	for _, g := range r.Groups {
		fmt.Fprintln(w)
		if g.Collapsed {
			fmt.Fprintf(w, "%s %s: %s; update when convenient\n", g.Marker(), g.Name, g.Summary())
			continue
		}
		label := g.Name
		if g.Exploited {
			label += "  EXPLOITED"
		} else if g.Severity != "unknown" {
			label += "  " + g.Severity
		}
		fmt.Fprintf(w, "%s %s\n", g.Marker(), label)
		for _, f := range g.Findings {
			fmt.Fprintf(w, "   %s\n", Line(f))
		}
	}
	if len(r.Quiet) > 0 {
		fmt.Fprintf(w, "\nNothing new: %s\n", strings.Join(r.Quiet, ", "))
	}
}

// Line is one finding on one line: ID, date, title and the fix, or the link
// for feed items.
func Line(f match.Finding) string {
	id := f.ID
	if strings.Contains(id, "://") {
		id = ""
	}
	parts := []string{fmt.Sprintf("%-20s %s  %s", id, f.Date.Format("2006-01-02"), trim(f.Title, 60))}
	if f.Exploited {
		parts = append(parts, "[exploited]")
	}
	if len(f.Fixes) > 0 {
		fix := "→ " + f.Fixes[0]
		if len(f.Fixes) > 1 {
			fix += fmt.Sprintf(" (+%d)", len(f.Fixes)-1)
		}
		parts = append(parts, fix)
	} else if f.URL != "" && id == "" {
		parts = append(parts, f.URL)
	}
	return strings.Join(parts, "  ")
}

func trim(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
