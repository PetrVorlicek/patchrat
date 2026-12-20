package cli

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/PetrVorlicek/patchrat/internal/match"
	"github.com/PetrVorlicek/patchrat/internal/profile"
	"github.com/PetrVorlicek/patchrat/internal/source"
)

// Candidate is something that can go into a profile.
type Candidate struct {
	Kind   string `json:"kind"` // product, system or package
	Name   string `json:"name"` // what to pass to "profile add"
	Detail string `json:"detail,omitempty"`
}

var ecoToSystem = []struct {
	rx     *regexp.Regexp
	format func([]string) string
}{
	{regexp.MustCompile(`^Ubuntu:(?:Pro:)?(\d\d\.\d\d)(?::LTS)?$`), func(m []string) string { return "ubuntu:" + m[1] }},
	{regexp.MustCompile(`^Debian:(\d+)$`), func(m []string) string { return "debian:" + m[1] }},
	{regexp.MustCompile(`^SUSE:Linux Enterprise Server (\d+)(?: (SP\d+))?`), func(m []string) string {
		if m[2] == "" {
			return "sles:" + m[1]
		}
		return "sles:" + m[1] + "-" + strings.ToLower(m[2])
	}},
	{regexp.MustCompile(`^openSUSE:Leap (\d+\.\d+)`), func(m []string) string { return "opensuse-leap:" + m[1] }},
}

// candidates lists everything a profile could name: aliases, systems and
// packages seen in the cache.
func candidates(aliases profile.Aliases, items []source.Item) []Candidate {
	var out []Candidate
	for _, n := range aliases.Names() {
		al := aliases[n]
		out = append(out, Candidate{"product", n, "packages " + strings.Join(al.Packages, " ") + "; keywords " + strings.Join(al.Keywords, ", ")})
	}
	packages := map[string]map[string]bool{}
	for _, it := range items {
		for _, a := range it.Affected {
			name := a.Package
			if a.Vendor != "" {
				name = a.Vendor + " " + a.Package
			}
			if packages[name] == nil {
				packages[name] = map[string]bool{}
			}
			packages[name][it.Source] = true
		}
	}
	for _, s := range systemCandidates(items) {
		out = append(out, Candidate{"system", s, "advisories cached for this release"})
	}
	for _, p := range sortedKeys(packages) {
		if _, isAlias := aliases[p]; isAlias {
			continue
		}
		out = append(out, Candidate{"package", strings.ToLower(p), "seen in " + strings.Join(sortedKeys(packages[p]), ", ")})
	}
	return out
}

// systemCandidates lists the distro releases that cached advisories are for.
func systemCandidates(items []source.Item) []string {
	systems := map[string]bool{}
	for _, it := range items {
		for _, a := range it.Affected {
			for _, e := range ecoToSystem {
				if m := e.rx.FindStringSubmatch(a.Ecosystem); m != nil {
					systems[e.format(m)] = true
				}
			}
		}
	}
	return sortedKeys(systems)
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

func searchCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "search [term]",
		Short: "Find product, system and package names to put in your profile",
		Long: `Search the product aliases, the systems and the package names seen in your
cached sources (run "patchrat sync" first for the latter). Without a term,
list everything.`,
		Example: "  patchrat search postgres\n  patchrat search ubuntu --json",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			aliases, err := a.aliases()
			if err != nil {
				return err
			}
			srcs, err := a.sources()
			if err != nil {
				return err
			}
			items, _, err := a.cached(srcs)
			if err != nil {
				return err
			}
			term := ""
			if len(args) == 1 {
				term = strings.ToLower(args[0])
			}
			results := []Candidate{}
			for _, c := range candidates(aliases, items) {
				if strings.Contains(strings.ToLower(c.Name+" "+c.Detail), term) {
					results = append(results, c)
				}
			}
			return a.emit(map[string]any{"term": term, "results": results}, func(w io.Writer) {
				if len(results) == 0 {
					fmt.Fprintf(w, "Nothing found for %q. You can still add it: patchrat profile add %s\n", term, term)
				}
				for _, c := range results {
					fmt.Fprintf(w, "%-8s %-28s %s\n", c.Kind, c.Name, trim(c.Detail, 80))
				}
			})
		},
	}
}

func explainCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:     "explain <ID|CVE>",
		Short:   "Show a cached item and whether and why it matches your profile",
		Example: "  patchrat explain USN-9886-1\n  patchrat explain CVE-2026-123158 --json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := strings.ToUpper(args[0])
			prof, err := profile.Load(a.profilePath())
			if err != nil {
				return err
			}
			aliases, err := a.aliases()
			if err != nil {
				return err
			}
			srcs, err := a.sources()
			if err != nil {
				return err
			}
			items, exploited, err := a.cached(srcs)
			if err != nil {
				return err
			}
			type explained struct {
				Item     source.Item    `json:"item"`
				Matches  bool           `json:"matches"`
				Hidden   string         `json:"hidden_by,omitempty"`
				Finding  *match.Finding `json:"finding,omitempty"`
				Exploits bool           `json:"exploited"`
			}
			var out []explained
			for _, it := range items {
				if !strings.EqualFold(it.ID, id) && !containsFold(it.Aliases, id) {
					continue
				}
				e := explained{Item: it}
				in := match.Input{Profile: prof, Aliases: aliases, Items: []source.Item{it}, Exploited: exploited, Installed: installedFunc(prof)}
				unfiltered := in
				unfiltered.Profile.Filters = profile.Filters{AllPackages: prof.Filters.AllPackages}
				if fs := match.All(unfiltered); len(fs) == 1 {
					e.Matches, e.Finding, e.Exploits = true, &fs[0], fs[0].Exploited
					if len(match.All(in)) == 0 {
						e.Hidden = "filters (mute, min_severity or exploited_only)"
					}
				}
				out = append(out, e)
			}
			if len(out) == 0 {
				return fmt.Errorf("%s is not in the cache (last 7 days of enabled sources); try: patchrat sync", id)
			}
			return a.emit(map[string]any{"id": id, "items": out}, func(w io.Writer) {
				for _, e := range out {
					it := e.Item
					fmt.Fprintf(w, "%s  (%s, %s)\n  %s\n", it.ID, it.Source, it.Date().Format("2006-01-02"), it.Title)
					if it.Summary != "" {
						fmt.Fprintf(w, "  %s\n", trim(it.Summary, 200))
					}
					if it.URL != "" {
						fmt.Fprintf(w, "  %s\n", it.URL)
					}
					switch {
					case !e.Matches:
						fmt.Fprintln(w, "  Does not match your profile.")
					case e.Hidden != "":
						fmt.Fprintf(w, "  Matches (%s) but is hidden by %s.\n", e.Finding.Why, e.Hidden)
					default:
						fmt.Fprintf(w, "  Matches: %s. Severity %s, exploited %t.\n", e.Finding.Why, e.Finding.Severity, e.Exploits)
						for _, f := range e.Finding.Fixes {
							fmt.Fprintf(w, "  Fix: %s\n", f)
						}
					}
					fmt.Fprintln(w)
				}
			})
		},
	}
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
