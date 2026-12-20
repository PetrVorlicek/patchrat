// Package source defines vulnerability sources (plain TOML files the user can
// read, edit and add) and the fetchers for the formats they can use.
package source

import "time"

// MaxLookback is how far back patchrat ever looks. Nothing older is fetched
// or kept.
const MaxLookback = 7 * 24 * time.Hour

// Item is one advisory, vulnerability or feed entry, normalised across formats.
type Item struct {
	Source    string     `json:"source"`
	ID        string     `json:"id"`
	Aliases   []string   `json:"aliases,omitempty"`
	Title     string     `json:"title,omitempty"`
	Summary   string     `json:"summary,omitempty"`
	URL       string     `json:"url,omitempty"`
	Published time.Time  `json:"published"`
	Modified  time.Time  `json:"modified"`
	Severity  []string   `json:"severity,omitempty"`
	Exploited bool       `json:"exploited,omitempty"`
	Affected  []Affected `json:"affected,omitempty"`
}

// Affected names something an item applies to. OSV items carry an ecosystem
// (e.g. "Ubuntu:24.04:LTS") and a package; KEV items carry a vendor and product.
type Affected struct {
	Ecosystem string   `json:"ecosystem,omitempty"`
	Vendor    string   `json:"vendor,omitempty"`
	Package   string   `json:"package"`
	Fixed     []string `json:"fixed,omitempty"`
}

// Date is when the item appeared: Published, or Modified if it has no
// publish date. Re-stamping an old advisory does not make it new.
func (it Item) Date() time.Time {
	if it.Published.IsZero() {
		return it.Modified
	}
	return it.Published
}
