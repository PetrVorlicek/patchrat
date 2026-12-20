// Package match decides which cached items concern a profile.
package match

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/PetrVorlicek/patchrat/internal/profile"
	"github.com/PetrVorlicek/patchrat/internal/source"
)

// Finding is an item that concerns the profile, and why.
type Finding struct {
	Key       string    `json:"key"` // source/id, stable across runs
	Source    string    `json:"source"`
	ID        string    `json:"id"`
	Title     string    `json:"title,omitempty"`
	URL       string    `json:"url,omitempty"`
	Date      time.Time `json:"date"`
	Severity  string    `json:"severity"`
	Exploited bool      `json:"exploited"`
	// Product is what the finding is grouped under: a product from the
	// profile, a package name, or "keyword: <word>".
	Product string `json:"product"`
	// Fixes lists "<system> <package> <fixed version>" for distro advisories.
	Fixes []string `json:"fixes,omitempty"`
	CVEs  []string `json:"cves,omitempty"`
	// Why says what in the profile matched.
	Why string `json:"why"`

	level int
}

// Level is the finding's severity level.
func (f Finding) Level() int { return f.level }

// Input is everything matching needs.
type Input struct {
	Profile   profile.Profile
	Aliases   profile.Aliases
	Items     []source.Item
	Exploited map[string]bool // CVE IDs known to be exploited
	// Installed reports whether an installed package is already at or above
	// fixed (only for packages recorded by scan). Nil means "unknown".
	Installed func(system, pkg, fixed string) (known, patched bool)
}

// All returns the findings for in, newest first, after filters.
func All(in Input) []Finding {
	p := in.Profile
	var systems []profile.System
	for _, s := range p.Systems {
		if sys, err := profile.ParseSystem(s); err == nil {
			systems = append(systems, sys)
		}
	}
	inventory := map[string]bool{} // "system|package"
	for _, pk := range p.Packages {
		if sys, err := profile.ParseSystem(pk.System); err == nil {
			inventory[sys.String()+"|"+pk.Name] = true
		}
	}
	minLevel := ParseLevel(p.Filters.MinSeverity)

	var out []Finding
	for _, it := range in.Items {
		if muted(it, p.Filters.Mute) {
			continue
		}
		f, ok := matchItem(it, in, systems, inventory)
		if !ok {
			continue
		}
		f.Exploited = it.Exploited || in.Exploited[it.ID]
		for _, c := range f.CVEs {
			f.Exploited = f.Exploited || in.Exploited[c]
		}
		f.level = Level(it.Severity)
		f.Severity = LevelName(f.level)
		if p.Filters.ExploitedOnly && !f.Exploited {
			continue
		}
		if !f.Exploited && f.level != Unknown && f.level < minLevel {
			continue
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].Date.Equal(out[j].Date) {
			return out[i].Date.After(out[j].Date)
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func muted(it source.Item, mute []string) bool {
	for _, m := range mute {
		if strings.EqualFold(m, it.ID) || slices.ContainsFunc(it.Aliases, func(a string) bool { return strings.EqualFold(a, m) }) {
			return true
		}
	}
	return false
}

func newFinding(it source.Item) Finding {
	f := Finding{Key: it.Source + "/" + it.ID, Source: it.Source, ID: it.ID, Title: it.Title, URL: it.URL, Date: it.Date()}
	if strings.HasPrefix(it.ID, "CVE-") {
		f.CVEs = append(f.CVEs, it.ID)
	}
	for _, a := range it.Aliases {
		if strings.HasPrefix(a, "CVE-") && !slices.Contains(f.CVEs, a) {
			f.CVEs = append(f.CVEs, a)
		}
	}
	return f
}

func matchItem(it source.Item, in Input, systems []profile.System, inventory map[string]bool) (Finding, bool) {
	p := in.Profile
	f := newFinding(it)

	// Package advisories (OSV): match by system and package name.
	if len(it.Affected) > 0 && it.Affected[0].Vendor == "" {
		for _, a := range it.Affected {
			var sysNames []string
			if profile.IsDistroEcosystem(a.Ecosystem) {
				for _, s := range systems {
					if s.Matches(a.Ecosystem) {
						sysNames = append(sysNames, s.String())
					}
				}
				if len(sysNames) == 0 {
					continue // a release you don't run
				}
			}
			product, why := "", ""
			for _, name := range p.Products {
				if in.Aliases.Get(name).MatchesPackage(a.Package) {
					product, why = name, "product "+name
					break
				}
			}
			for _, s := range sysNames {
				if inventory[s+"|"+a.Package] {
					if product == "" {
						product, why = groupName(in.Aliases, a.Package), "installed package "+a.Package+" on "+s
					}
				}
			}
			if product == "" && p.Filters.AllPackages && len(sysNames) > 0 {
				product, why = groupName(in.Aliases, a.Package), "all packages on "+strings.Join(sysNames, ", ")
			}
			if product == "" {
				continue
			}
			fixes, affected := fixLines(a, sysNames, in.Installed)
			if !affected {
				continue // every installed copy is already patched
			}
			if f.Product == "" {
				f.Product, f.Why = product, why
			}
			for _, l := range fixes {
				if !slices.Contains(f.Fixes, l) {
					f.Fixes = append(f.Fixes, l)
				}
			}
		}
		return f, f.Product != ""
	}

	// KEV entries match on vendor, product and title; their descriptions often
	// name other products ("... via the PostgreSQL driver"). Feed items have
	// only free text, so they match on title and summary.
	text := it.Title + " " + it.Summary
	if len(it.Affected) > 0 {
		text = it.Title
		for _, a := range it.Affected {
			text = a.Vendor + " " + a.Package + " " + text
		}
	}
	for _, name := range p.Products {
		if in.Aliases.Get(name).MatchesText(text) {
			f.Product, f.Why = name, "product "+name+" named in the text"
			return f, true
		}
	}
	for _, k := range p.Keywords {
		if profile.ContainsWords(text, []string{k}) {
			f.Product, f.Why = "keyword: "+k, "keyword "+k
			return f, true
		}
	}
	return f, false
}

// fixLines describes the fixed versions per system. affected is false when
// scan data shows every matching installed package is already patched.
func fixLines(a source.Affected, systems []string, installed func(system, pkg, fixed string) (bool, bool)) ([]string, bool) {
	if len(systems) == 0 {
		systems = []string{a.Ecosystem}
	}
	fixed := ""
	if len(a.Fixed) > 0 {
		fixed = a.Fixed[len(a.Fixed)-1]
	}
	var lines []string
	patchedAll := installed != nil && fixed != ""
	for _, s := range systems {
		if installed != nil && fixed != "" {
			known, patched := installed(s, a.Package, fixed)
			if !known || !patched {
				patchedAll = false
			}
		}
		l := s + " " + a.Package
		if fixed != "" {
			l += " " + fixed
		}
		if strings.Contains(a.Ecosystem, ":Pro:") {
			l += " (Ubuntu Pro)" // the fix comes only with a Pro subscription
		}
		lines = append(lines, l)
	}
	return lines, !patchedAll
}

// groupName maps a package to the alias it belongs to (so "linux-aws" groups
// under "linux-kernel"), or returns the package name.
func groupName(as profile.Aliases, pkg string) string {
	for _, n := range as.Names() {
		if as[n].MatchesPackage(pkg) {
			return n
		}
	}
	return pkg
}
