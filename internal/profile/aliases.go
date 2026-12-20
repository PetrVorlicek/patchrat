package profile

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
)

//go:embed aliases.toml
var defaultAliases []byte

// Alias says how a product is named in sources.
type Alias struct {
	Name     string   `toml:"-" json:"name"`
	Packages []string `toml:"packages" json:"packages"`
	Keywords []string `toml:"keywords" json:"keywords"`
	Collapse bool     `toml:"collapse" json:"collapse,omitempty"`
}

// Aliases maps product names to aliases.
type Aliases map[string]Alias

// LoadAliases reads the aliases file, writing the built-in one first if it is
// missing.
func LoadAliases(file string) (Aliases, error) {
	if _, err := os.Stat(file); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(path.Dir(file), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(file, defaultAliases, 0o644); err != nil {
			return nil, err
		}
	}
	raw := map[string]Alias{}
	md, err := toml.DecodeFile(file, &raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if un := md.Undecoded(); len(un) > 0 {
		return nil, fmt.Errorf("%s: unknown key %q", file, un[0].String())
	}
	out := Aliases{}
	for name, a := range raw {
		a.Name = name
		out[name] = a
	}
	return out, nil
}

// Get returns the alias for a product, or a default that uses the product's
// own name as package name and keyword.
func (as Aliases) Get(product string) Alias {
	if a, ok := as[product]; ok {
		return a
	}
	return Alias{Name: product, Packages: []string{product}, Keywords: []string{product}}
}

// Names returns all alias names, sorted.
func (as Aliases) Names() []string {
	n := make([]string, 0, len(as))
	for k := range as {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// MatchesPackage reports whether pkg is one of the alias's package names.
func (a Alias) MatchesPackage(pkg string) bool {
	for _, p := range a.Packages {
		if ok, _ := path.Match(p, pkg); ok {
			return true
		}
	}
	return false
}

// MatchesText reports whether any keyword appears in text as whole words.
func (a Alias) MatchesText(text string) bool { return ContainsWords(text, a.Keywords) }

var (
	wordMu    sync.Mutex
	wordCache = map[string]*regexp.Regexp{}
)

// ContainsWords reports whether any of words appears in text as whole words,
// ignoring case.
func ContainsWords(text string, words []string) bool {
	for _, w := range words {
		w = strings.TrimSpace(w)
		if w == "" {
			continue
		}
		wordMu.Lock()
		rx, ok := wordCache[w]
		if !ok {
			rx = regexp.MustCompile(`(?i)(^|[^\pL\pN])` + regexp.QuoteMeta(w) + `($|[^\pL\pN])`)
			wordCache[w] = rx
		}
		wordMu.Unlock()
		if rx.MatchString(text) {
			return true
		}
	}
	return false
}
