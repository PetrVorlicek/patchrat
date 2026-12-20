// Package store keeps everything patchrat writes in one folder (the "home"):
//
//	<home>/sources/*.toml   source definitions (built-ins are written on first use)
//	<home>/cache/<name>.json items fetched from each source, last 7 days only
//
// Deleting the folder removes every trace of patchrat.
package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/PetrVorlicek/patchrat/internal/source"
)

// EnvHome overrides the home folder.
const EnvHome = "PATCHRAT_HOME"

// Home returns the folder patchrat uses: flag, then $PATCHRAT_HOME, then
// $XDG_CONFIG_HOME/patchrat, then ~/.config/patchrat.
func Home(flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	if h := os.Getenv(EnvHome); h != "" {
		return h, nil
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "patchrat"), nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".config", "patchrat"), nil
}

// SourcesDir is where source files live.
func SourcesDir(home string) string { return filepath.Join(home, "sources") }

// cacheVersion changes when what is stored per item changes; older caches
// are dropped and fetched again.
const cacheVersion = 3

// Cache is the stored state of one source.
type Cache struct {
	Version  int           `json:"version"`
	Source   string        `json:"source"`
	SyncedAt time.Time     `json:"synced_at"`
	Items    []source.Item `json:"items"`
	// Old remembers IDs known to be published before the window (with the
	// time they were last seen changing), so they are not downloaded again.
	Old map[string]time.Time `json:"old,omitempty"`
	// Exploited is every CVE in a kev source's catalogue (kev sources only).
	Exploited []string `json:"exploited,omitempty"`
}

func cachePath(home, name string) string { return filepath.Join(home, "cache", name+".json") }

// LoadCache returns the cache for name, or an empty one if there is none yet.
func LoadCache(home, name string) (Cache, error) {
	empty := Cache{Version: cacheVersion, Source: name}
	b, err := os.ReadFile(cachePath(home, name))
	if errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return empty, err
	}
	var c Cache
	if err := json.Unmarshal(b, &c); err != nil || c.Version != cacheVersion {
		return empty, nil // unreadable or from another version: start over
	}
	return c, nil
}

// Known maps cached item IDs to their modified time.
func (c Cache) Known() map[string]time.Time {
	m := make(map[string]time.Time, len(c.Items))
	for _, it := range c.Items {
		m[it.ID] = it.Modified
	}
	return m
}

// Merge adds or replaces items by ID, remembers old IDs, drops anything older
// than cutoff and sorts newest first. It returns how many items were new or
// changed.
func (c *Cache) Merge(items []source.Item, old map[string]time.Time, cutoff time.Time) int {
	if c.Old == nil {
		c.Old = map[string]time.Time{}
	}
	for id, t := range old {
		c.Old[id] = t
	}
	for id, t := range c.Old {
		if t.Before(cutoff) { // cannot show up in a 7-day index any more
			delete(c.Old, id)
		}
	}
	byID := make(map[string]source.Item, len(c.Items)+len(items))
	for _, it := range c.Items {
		byID[it.ID] = it
	}
	changed := 0
	for _, it := range items {
		if old, ok := byID[it.ID]; !ok || it.Modified.After(old.Modified) {
			changed++
		}
		byID[it.ID] = it
	}
	c.Items = c.Items[:0]
	for _, it := range byID {
		if it.Date().IsZero() || !it.Date().Before(cutoff) {
			c.Items = append(c.Items, it)
		}
	}
	sort.Slice(c.Items, func(i, j int) bool {
		if !c.Items[i].Date().Equal(c.Items[j].Date()) {
			return c.Items[i].Date().After(c.Items[j].Date())
		}
		return c.Items[i].ID < c.Items[j].ID
	})
	return changed
}

// SaveCache writes c atomically.
func SaveCache(home string, c Cache) error {
	p := cachePath(home, c.Source)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// RemoveCache deletes the cache of a source, if any.
func RemoveCache(home, name string) error {
	err := os.Remove(cachePath(home, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
