package store

import (
	"testing"
	"time"

	"github.com/PetrVorlicek/patchrat/internal/source"
)

func TestCacheMergeAndPrune(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	cutoff := now.Add(-source.MaxLookback)
	day := func(d int) time.Time { return now.AddDate(0, 0, -d) }

	c, err := LoadCache(home, "x")
	if err != nil || len(c.Items) != 0 {
		t.Fatalf("empty cache: %+v %v", c, err)
	}
	n := c.Merge([]source.Item{
		{ID: "a", Published: day(1), Modified: day(1)},
		{ID: "b", Published: day(3), Modified: day(3)},
		{ID: "old", Published: day(30), Modified: day(1)}, // re-stamped: still old
	}, map[string]time.Time{"o1": day(2), "o2": day(9)}, cutoff)
	if n != 3 || len(c.Items) != 2 || c.Items[0].ID != "a" {
		t.Fatalf("merge: n=%d items=%+v", n, c.Items)
	}
	if _, ok := c.Old["o2"]; ok || len(c.Old) != 1 {
		t.Errorf("old IDs not pruned: %v", c.Old)
	}
	if err := SaveCache(home, c); err != nil {
		t.Fatal(err)
	}

	c2, _ := LoadCache(home, "x")
	if n := c2.Merge([]source.Item{{ID: "a", Published: day(1), Modified: day(1)}, {ID: "b", Published: day(3), Modified: day(0)}}, nil, cutoff); n != 1 {
		t.Errorf("only b changed, got %d", n)
	}
	if err := RemoveCache(home, "x"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveCache(home, "x"); err != nil {
		t.Errorf("removing twice: %v", err)
	}
}

func TestHome(t *testing.T) {
	t.Setenv(EnvHome, "")
	t.Setenv("XDG_CONFIG_HOME", "/xdg")
	if h, _ := Home(""); h != "/xdg/patchrat" {
		t.Errorf("xdg: %s", h)
	}
	t.Setenv(EnvHome, "/env")
	if h, _ := Home(""); h != "/env" {
		t.Errorf("env: %s", h)
	}
	if h, _ := Home("/flag"); h != "/flag" {
		t.Errorf("flag: %s", h)
	}
}
