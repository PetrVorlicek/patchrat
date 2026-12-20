package source

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// kevCatalog is the CISA Known Exploited Vulnerabilities JSON layout.
type kevCatalog struct {
	Vulnerabilities []struct {
		CVE         string `json:"cveID"`
		Vendor      string `json:"vendorProject"`
		Product     string `json:"product"`
		Name        string `json:"vulnerabilityName"`
		DateAdded   string `json:"dateAdded"`
		Description string `json:"shortDescription"`
		Action      string `json:"requiredAction"`
	} `json:"vulnerabilities"`
}

func fetchKEV(ctx context.Context, c *http.Client, s Source, since time.Time) ([]Item, error) {
	body, err := get(ctx, c, s.URL)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	var cat kevCatalog
	if err := json.NewDecoder(body).Decode(&cat); err != nil {
		return nil, fmt.Errorf("%s: %w", s.URL, err)
	}
	var items []Item
	for _, v := range cat.Vulnerabilities {
		added, err := time.Parse("2006-01-02", v.DateAdded)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: bad dateAdded %q", s.URL, v.CVE, v.DateAdded)
		}
		if added.Before(since.Truncate(24 * time.Hour)) {
			continue
		}
		items = append(items, Item{
			ID:        v.CVE,
			Title:     v.Name,
			Summary:   firstLine(v.Description, 300),
			URL:       "https://nvd.nist.gov/vuln/detail/" + v.CVE,
			Published: added,
			Modified:  added,
			Exploited: true,
			Affected:  []Affected{{Vendor: v.Vendor, Package: v.Product}},
		})
	}
	return items, nil
}
