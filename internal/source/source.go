package source

import (
	"bytes"
	"context"
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Supported source formats.
const (
	FormatOSV = "osv" // an OSV bucket folder with modified_id.csv and <ID>.json files
	FormatKEV = "kev" // a CISA KEV-style JSON catalogue
	FormatRSS = "rss" // an RSS 2.0 or Atom feed
)

// Formats lists the supported formats, for help text and validation.
var Formats = []string{FormatOSV, FormatKEV, FormatRSS}

// Source is one sources/<name>.toml file. The name is the file name.
type Source struct {
	Name        string   `toml:"-" json:"name"`
	Description string   `toml:"description,omitempty" json:"description,omitempty"`
	Format      string   `toml:"format" json:"format"`
	URL         string   `toml:"url" json:"url"`
	IDPrefixes  []string `toml:"id_prefixes,omitempty" json:"id_prefixes,omitempty"`
	Enabled     bool     `toml:"enabled" json:"enabled"`
}

var nameRx = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Validate reports the first problem with s, if any.
func (s Source) Validate() error {
	if !nameRx.MatchString(s.Name) {
		return fmt.Errorf("source name %q: use lowercase letters, digits, '-' or '_'", s.Name)
	}
	switch s.Format {
	case FormatOSV, FormatKEV, FormatRSS:
	default:
		return fmt.Errorf("source %s: format %q is not one of %s", s.Name, s.Format, strings.Join(Formats, ", "))
	}
	if !strings.HasPrefix(s.URL, "https://") && !strings.HasPrefix(s.URL, "http://") {
		return fmt.Errorf("source %s: url must start with https:// or http://", s.Name)
	}
	if len(s.IDPrefixes) > 0 && s.Format != FormatOSV {
		return fmt.Errorf("source %s: id_prefixes only applies to format %q", s.Name, FormatOSV)
	}
	return nil
}

//go:embed defaults/*.toml
var defaults embed.FS

// WriteDefaults writes the built-in source files into dir. It does nothing if
// dir already exists, so deleted or edited sources are never brought back.
func WriteDefaults(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return fs.WalkDir(defaults, "defaults", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := defaults.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, d.Name()), b, 0o644)
	})
}

// Load reads every *.toml file in dir, sorted by name.
func Load(dir string) ([]Source, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.toml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	var out []Source
	for _, p := range paths {
		s, err := LoadFile(p)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// LoadFile reads one source file.
func LoadFile(path string) (Source, error) {
	s := Source{Enabled: true}
	md, err := toml.DecodeFile(path, &s)
	if err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	if un := md.Undecoded(); len(un) > 0 {
		return s, fmt.Errorf("%s: unknown key %q", path, un[0].String())
	}
	s.Name = strings.TrimSuffix(filepath.Base(path), ".toml")
	return s, s.Validate()
}

// Save writes s to dir/<name>.toml, replacing any existing file.
func Save(dir string, s Source) error {
	if err := s.Validate(); err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(s); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, s.Name+".toml"), buf.Bytes(), 0o644)
}

var enabledRx = regexp.MustCompile(`(?m)^enabled\s*=\s*(true|false)[ \t]*$`)

// SetEnabled switches a source file on or off, keeping its comments.
func SetEnabled(dir, name string, on bool) error {
	path := filepath.Join(dir, name+".toml")
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	line := fmt.Sprintf("enabled = %t", on)
	if enabledRx.Match(b) {
		b = enabledRx.ReplaceAll(b, []byte(line))
	} else {
		b = append(append(b, '\n'), line+"\n"...)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return err
	}
	_, err = LoadFile(path)
	return err
}

// Find returns the source called name.
func Find(sources []Source, name string) (Source, error) {
	for _, s := range sources {
		if s.Name == name {
			return s, nil
		}
	}
	return Source{}, fmt.Errorf("no source called %q (see: patchrat source list)", name)
}

// Options controls a fetch.
type Options struct {
	Since time.Time            // ignore anything older
	Known map[string]time.Time // cached item IDs and their modified time; unchanged ones are not downloaded again
	Old   map[string]time.Time // IDs known to be published before Since; never downloaded again
	Limit int                  // if > 0, return at most this many items (for "source test")
}

// Result is what a fetch found.
type Result struct {
	Items   []Item               // items published since Since that are new or changed, newest first
	Changed int                  // entries changed since Since, including re-stamped old ones (osv only)
	Old     map[string]time.Time // osv only: IDs found to be old, with their index time
	// Exploited lists every CVE in a kev catalogue, however old, so advisories
	// that fix one can be flagged.
	Exploited []string
}

// Fetch returns the items of s that are newer than opt.Since.
func Fetch(ctx context.Context, c *http.Client, s Source, opt Options) (Result, error) {
	var (
		r   Result
		err error
	)
	switch s.Format {
	case FormatOSV:
		r, err = fetchOSV(ctx, c, s, opt)
	case FormatKEV:
		r.Items, r.Exploited, err = fetchKEV(ctx, c, s, opt.Since)
		r.Changed = len(r.Items)
	case FormatRSS:
		r.Items, err = fetchRSS(ctx, c, s, opt.Since)
		r.Changed = len(r.Items)
	default:
		err = fmt.Errorf("unsupported format %q", s.Format)
	}
	sort.SliceStable(r.Items, func(i, j int) bool { return r.Items[i].Date().After(r.Items[j].Date()) })
	if opt.Limit > 0 && len(r.Items) > opt.Limit {
		r.Items = r.Items[:opt.Limit]
	}
	for i := range r.Items {
		r.Items[i].Source = s.Name
	}
	return r, err
}
