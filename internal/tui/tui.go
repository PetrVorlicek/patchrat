// Package tui is a small terminal UI for choosing what you run. It edits the
// same files as the CLI: the profile and the source files.
package tui

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/PetrVorlicek/patchrat/internal/match"
	"github.com/PetrVorlicek/patchrat/internal/profile"
	"github.com/PetrVorlicek/patchrat/internal/source"
)

// Options is what the TUI shows and edits.
type Options struct {
	ProfilePath string
	Profile     profile.Profile
	Aliases     profile.Aliases
	Sources     []source.Source
	SourcesDir  string
	Items       []source.Item   // cached items, for the preview
	Exploited   map[string]bool // for the preview
	Systems     []string        // system candidates, e.g. from the cache
}

const (
	tabSystems = iota
	tabProducts
	tabSources
	tabFilters
	tabCount
)

var tabNames = []string{"Systems", "Products", "Sources", "Filters"}

var commonSystems = []string{"ubuntu:22.04", "ubuntu:24.04", "ubuntu:26.04", "debian:12", "debian:13",
	"sles:15-sp6", "sles:15-sp7", "sles:16.0", "opensuse-leap:15.6", "opensuse-leap:16.0"}

type row struct {
	key, label, detail string
	on                 bool
	add                bool // "+ add <filter>" row
}

// Model is the Bubble Tea model.
type Model struct {
	opt       Options
	prof      profile.Profile
	srcOn     map[string]bool
	tab       int
	cursor    [tabCount]int
	filter    string
	typing    bool
	dirty     bool
	quitArmed bool
	msg       string
	preview   string
	height    int
	saveErr   error
}

// New makes a model; exported for tests.
func New(opt Options) Model {
	m := Model{opt: opt, prof: opt.Profile, srcOn: map[string]bool{}, height: 24}
	m.prof.Systems = slices.Clone(opt.Profile.Systems)
	m.prof.Products = slices.Clone(opt.Profile.Products)
	for _, s := range opt.Sources {
		m.srcOn[s.Name] = s.Enabled
	}
	m.updatePreview()
	return m
}

// SetHeight tells the model how many lines the terminal has.
func (m *Model) SetHeight(h int) { m.height = h }

// Profile returns the profile as edited so far.
func (m Model) Profile() profile.Profile { return m.prof }

func (m *Model) rows() []row {
	f := strings.ToLower(strings.TrimSpace(m.filter))
	keep := func(s ...string) bool { return f == "" || strings.Contains(strings.ToLower(strings.Join(s, " ")), f) }
	var rows []row
	switch m.tab {
	case tabSystems:
		all := map[string]bool{}
		for _, s := range append(append(slices.Clone(commonSystems), m.opt.Systems...), m.prof.Systems...) {
			all[s] = true
		}
		names := keys(all)
		for _, s := range names {
			if keep(s) {
				rows = append(rows, row{key: s, label: s, on: slices.Contains(m.prof.Systems, s)})
			}
		}
		if f != "" && strings.Contains(f, ":") && !all[f] {
			if sys, err := profile.ParseSystem(f); err == nil {
				rows = append(rows, row{key: sys.String(), label: "+ add " + sys.String(), add: true})
			}
		}
	case tabProducts:
		all := map[string]bool{}
		for _, n := range m.opt.Aliases.Names() {
			all[n] = true
		}
		for _, p := range m.prof.Products {
			all[p] = true
		}
		for _, n := range keys(all) {
			a := m.opt.Aliases.Get(n)
			detail := strings.Join(a.Keywords, ", ")
			if keep(n, detail) {
				rows = append(rows, row{key: n, label: n, detail: detail, on: slices.Contains(m.prof.Products, n)})
			}
		}
		if f != "" && !all[f] && !strings.Contains(f, ":") {
			rows = append(rows, row{key: f, label: "+ add " + f, detail: "matched by its own name", add: true})
		}
	case tabSources:
		for _, s := range m.opt.Sources {
			if keep(s.Name, s.Description) {
				rows = append(rows, row{key: s.Name, label: s.Name, detail: s.Format + "  " + s.Description, on: m.srcOn[s.Name]})
			}
		}
	case tabFilters:
		fl := m.prof.Filters
		sev := fl.MinSeverity
		if sev == "" {
			sev = "any"
		}
		rows = []row{
			{key: "min_severity", label: "Minimum severity: " + sev, detail: "space cycles; unknown and exploited are never hidden", on: fl.MinSeverity != ""},
			{key: "exploited_only", label: "Exploited only", detail: "report only vulnerabilities in CISA KEV", on: fl.ExploitedOnly},
			{key: "all_packages", label: "All packages", detail: "every advisory for your systems, not only your products", on: fl.AllPackages},
			{key: "notify.slack", label: "Notify Slack", detail: "needs $PATCHRAT_SLACK_WEBHOOK", on: m.prof.Notify.Slack},
		}
	}
	return rows
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func toggle(list []string, s string) []string {
	if i := slices.Index(list, s); i >= 0 {
		return slices.Delete(slices.Clone(list), i, i+1)
	}
	return append(slices.Clone(list), s)
}

func (m *Model) toggle(r row) {
	switch m.tab {
	case tabSystems:
		m.prof.Systems = toggle(m.prof.Systems, r.key)
	case tabProducts:
		m.prof.Products = toggle(m.prof.Products, r.key)
	case tabSources:
		m.srcOn[r.key] = !m.srcOn[r.key]
	case tabFilters:
		switch r.key {
		case "min_severity":
			levels := append([]string{""}, profile.Severities...)
			i := slices.Index(levels, m.prof.Filters.MinSeverity)
			m.prof.Filters.MinSeverity = levels[(i+1)%len(levels)]
		case "exploited_only":
			m.prof.Filters.ExploitedOnly = !m.prof.Filters.ExploitedOnly
		case "all_packages":
			m.prof.Filters.AllPackages = !m.prof.Filters.AllPackages
		case "notify.slack":
			m.prof.Notify.Slack = !m.prof.Notify.Slack
		}
	}
	if r.add {
		m.filter, m.typing = "", false
	}
	m.dirty, m.quitArmed, m.msg = true, false, ""
	m.updatePreview()
}

func (m *Model) updatePreview() {
	if len(m.opt.Items) == 0 {
		m.preview = "Preview: no cached data yet (run: patchrat sync)"
		return
	}
	var items []source.Item
	for _, it := range m.opt.Items {
		if m.srcOn[it.Source] {
			items = append(items, it)
		}
	}
	fs := match.All(match.Input{Profile: m.prof, Aliases: m.opt.Aliases, Items: items, Exploited: m.opt.Exploited})
	exploited := 0
	for _, f := range fs {
		if f.Exploited {
			exploited++
		}
	}
	m.preview = fmt.Sprintf("Preview: %d findings in the last 7 days, %d exploited", len(fs), exploited)
}

func (m *Model) save() error {
	if err := profile.Save(m.opt.ProfilePath, m.prof); err != nil {
		return err
	}
	for _, s := range m.opt.Sources {
		if on := m.srcOn[s.Name]; on != s.Enabled {
			if err := source.SetEnabled(m.opt.SourcesDir, s.Name, on); err != nil {
				return err
			}
		}
	}
	for i := range m.opt.Sources {
		m.opt.Sources[i].Enabled = m.srcOn[m.opt.Sources[i].Name]
	}
	m.dirty = false
	return nil
}

// Key handles one key press. Keys are named "up", "down", "left", "right",
// "tab", "shift+tab", "enter", "esc", "backspace", "space", "ctrl+c", or are
// the typed text. It returns false when the TUI should quit.
func (m *Model) Key(k string) bool {
	if k == "ctrl+c" {
		return false
	}
	rows := m.rows()
	cur := &m.cursor[m.tab]
	if m.typing {
		switch k {
		case "esc":
			m.filter, m.typing = "", false
		case "enter": // pick the highlighted row and start over
			m.typing = false
			if *cur < len(rows) {
				m.toggle(rows[*cur])
			}
			m.filter = ""
		case "backspace":
			if r := []rune(m.filter); len(r) > 0 {
				m.filter = string(r[:len(r)-1])
			}
		case "up":
			if *cur > 0 {
				*cur--
			}
			return true
		case "down":
			if *cur < len(rows)-1 {
				*cur++
			}
			return true
		case "space":
			m.filter += " "
		case "left", "right", "tab", "shift+tab":
			return true
		default:
			m.filter += k
		}
		*cur = 0
		return true
	}
	switch k {
	case "q", "esc":
		if m.filter != "" && k == "esc" {
			m.filter = ""
			return true
		}
		if m.dirty && !m.quitArmed {
			m.quitArmed, m.msg = true, "Unsaved changes: s to save, q again to quit without saving"
			return true
		}
		return false
	case "s":
		if err := m.save(); err != nil {
			m.msg = "Save failed: " + err.Error()
		} else {
			m.msg = "Saved " + m.opt.ProfilePath
		}
	case "/":
		m.typing, m.quitArmed = true, false
	case "tab", "right", "l":
		m.tab, m.filter = (m.tab+1)%tabCount, ""
	case "shift+tab", "left", "h":
		m.tab, m.filter = (m.tab+tabCount-1)%tabCount, ""
	case "up", "k":
		if *cur > 0 {
			*cur--
		}
	case "down", "j":
		if *cur < len(rows)-1 {
			*cur++
		}
	case "space", "enter", "x":
		if *cur < len(rows) {
			m.toggle(rows[*cur])
		}
	}
	return true
}

type style string

func (s style) Render(text string) string { return string(s) + text + "\x1b[0m" }

const (
	bold  style = "\x1b[1m"
	faint style = "\x1b[2m"
	sel   style = "\x1b[7m"
)

func (m Model) View() string {
	var b strings.Builder
	title := "patchrat · " + m.opt.ProfilePath
	if m.dirty {
		title += "  [unsaved]"
	}
	b.WriteString(bold.Render(title) + "\n\n")
	for i, n := range tabNames {
		label := fmt.Sprintf(" %s ", n)
		switch i {
		case tabSystems:
			label = fmt.Sprintf(" %s (%d) ", n, len(m.prof.Systems))
		case tabProducts:
			label = fmt.Sprintf(" %s (%d) ", n, len(m.prof.Products))
		}
		if i == m.tab {
			label = sel.Render(label)
		}
		b.WriteString(label + " ")
	}
	b.WriteString("\n\n")
	switch {
	case m.typing:
		b.WriteString(" / " + m.filter + "▌\n")
	case m.filter != "":
		b.WriteString(faint.Render(" filter: "+m.filter+" (esc clears)") + "\n")
	default:
		b.WriteString(faint.Render(" / to search") + "\n")
	}

	rows := m.rows()
	cur := m.cursor[m.tab]
	if cur >= len(rows) {
		cur = max(0, len(rows)-1)
	}
	window := max(5, m.height-11)
	off := 0
	if cur >= off+window {
		off = cur - window + 1
	}
	if len(rows) == 0 {
		b.WriteString(faint.Render("   nothing matches") + "\n")
	}
	for i := off; i < len(rows) && i < off+window; i++ {
		r := rows[i]
		box := "[ ]"
		if r.on {
			box = "[x]"
		}
		if r.add {
			box = "   "
		}
		line := fmt.Sprintf("%s %-24s %s", box, r.label, faint.Render(r.detail))
		if i == cur {
			line = "> " + line
		} else {
			line = "  " + line
		}
		b.WriteString(line + "\n")
	}
	if len(rows) > off+window {
		b.WriteString(faint.Render(fmt.Sprintf("   … %d more", len(rows)-off-window)) + "\n")
	}
	b.WriteString("\n" + m.preview + "\n")
	if m.msg != "" {
		b.WriteString(bold.Render(m.msg) + "\n")
	}
	help := "↑↓ move · space toggle · / search · tab next section · s save · q quit"
	if m.typing {
		help = "type to search · ↑↓ move · enter pick · esc cancel"
	}
	b.WriteString(faint.Render(help) + "\n")
	return b.String()
}
