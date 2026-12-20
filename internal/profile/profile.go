// Package profile describes what you run (the profile) and how products are
// named in sources (the aliases).
package profile

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// Severity levels, lowest first.
var Severities = []string{"low", "medium", "high", "critical"}

// Profile is what one person (or one project) runs.
type Profile struct {
	// Systems are distro releases, like "ubuntu:24.04" or "debian:12".
	Systems []string `toml:"systems" json:"systems"`
	// Products are things you run, like "nginx" or "postgresql" (see aliases).
	Products []string `toml:"products" json:"products"`
	// Keywords are extra words to look for in KEV and RSS items.
	Keywords []string  `toml:"keywords,omitempty" json:"keywords,omitempty"`
	Filters  Filters   `toml:"filters" json:"filters"`
	Notify   Notify    `toml:"notify" json:"notify"`
	Packages []Package `toml:"package,omitempty" json:"packages,omitempty"`
}

// Filters narrow what check reports.
type Filters struct {
	// MinSeverity hides items whose known severity is lower. Items without a
	// known severity and exploited items are never hidden.
	MinSeverity string `toml:"min_severity,omitempty" json:"min_severity,omitempty"`
	// ExploitedOnly reports only exploited vulnerabilities.
	ExploitedOnly bool `toml:"exploited_only" json:"exploited_only"`
	// AllPackages reports every distro advisory for your systems, not only
	// those for your products.
	AllPackages bool `toml:"all_packages" json:"all_packages"`
	// Mute hides these IDs (advisory IDs or CVEs).
	Mute []string `toml:"mute,omitempty" json:"mute,omitempty"`
}

// Notify says where check sends new findings, besides the terminal.
// Secrets (webhook URL, SMTP password) come only from environment variables.
type Notify struct {
	Slack   bool     `toml:"slack" json:"slack"`
	Email   []string `toml:"email,omitempty" json:"email,omitempty"`
	RSSFile string   `toml:"rss_file,omitempty" json:"rss_file,omitempty"`
}

// Package is an installed package recorded by "patchrat scan --apply".
type Package struct {
	System  string `toml:"system" json:"system"`
	Name    string `toml:"name" json:"name"`
	Version string `toml:"version" json:"version"`
}

// Empty reports whether the profile names nothing to watch.
func (p Profile) Empty() bool {
	return len(p.Systems) == 0 && len(p.Products) == 0 && len(p.Keywords) == 0 && len(p.Packages) == 0
}

// Validate reports the first problem with p.
func (p Profile) Validate() error {
	if s := p.Filters.MinSeverity; s != "" && !slices.Contains(Severities, s) {
		return fmt.Errorf("filters.min_severity %q is not one of %s", s, strings.Join(Severities, ", "))
	}
	for _, s := range p.Systems {
		if _, err := ParseSystem(s); err != nil {
			return err
		}
	}
	return nil
}

const header = `# patchrat profile: what you run. See "patchrat profile --help".
# Commands like "patchrat profile add" rewrite this file; comments you add are not kept.
`

// Load reads a profile. A missing file is an empty profile.
func Load(path string) (Profile, error) {
	var p Profile
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	md, err := toml.Decode(string(b), &p)
	if err != nil {
		return p, fmt.Errorf("%s: %w", path, err)
	}
	if un := md.Undecoded(); len(un) > 0 {
		return p, fmt.Errorf("%s: unknown key %q", path, un[0].String())
	}
	if err := p.Validate(); err != nil {
		return p, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Save writes p to path, tidying lists first.
func Save(path string, p Profile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	p.Systems = tidy(p.Systems)
	p.Products = tidy(p.Products)
	p.Keywords = tidy(p.Keywords)
	p.Filters.Mute = tidy(p.Filters.Mute)
	p.Notify.Email = tidy(p.Notify.Email)
	sort.Slice(p.Packages, func(i, j int) bool {
		a, b := p.Packages[i], p.Packages[j]
		return a.System < b.System || (a.System == b.System && a.Name < b.Name)
	})
	var buf bytes.Buffer
	buf.WriteString(header)
	if err := toml.NewEncoder(&buf).Encode(p); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func tidy(list []string) []string {
	out := []string{}
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
