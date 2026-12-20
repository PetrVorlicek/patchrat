package cli

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/PetrVorlicek/patchrat/internal/source"
	"github.com/PetrVorlicek/patchrat/internal/store"
)

type syncResult struct {
	Name    string  `json:"name"`
	Format  string  `json:"format"`
	OK      bool    `json:"ok"`
	New     int     `json:"new"`
	Cached  int     `json:"cached"`
	Seconds float64 `json:"seconds"`
	Error   string  `json:"error,omitempty"`
}

func syncCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "sync [source...]",
		Short: "Download the last 7 days from your enabled sources into the local cache",
		Long: `Download new and changed items from every enabled source (or only the
named ones, even if disabled) and keep the last 7 days of them in the
local cache.

Unchanged items are not downloaded again, so running sync often is cheap.
A failing source does not stop the others; sync then exits with code 1.`,
		Example: `  patchrat sync
  patchrat sync ubuntu kev
  patchrat sync --json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			all, err := a.sources()
			if err != nil {
				return err
			}
			todo := all
			if len(args) > 0 {
				todo = nil
				for _, n := range args {
					s, err := source.Find(all, n)
					if err != nil {
						return err
					}
					todo = append(todo, s)
				}
			}

			now := a.now()
			cutoff := now.Add(-source.MaxLookback)
			var results []syncResult
			failed := 0
			for _, s := range todo {
				if !s.Enabled && len(args) == 0 {
					continue
				}
				r := a.syncOne(cmd, s, cutoff)
				if !r.OK {
					failed++
				}
				results = append(results, r)
			}

			err = a.emit(map[string]any{"synced_at": now, "sources": results}, func(w io.Writer) {
				if len(results) == 0 {
					fmt.Fprintln(w, "No enabled sources. See: patchrat source list")
				}
				for _, r := range results {
					if r.OK {
						fmt.Fprintf(w, "%-12s ok     %4d new or changed, %5d in cache (%.1fs)\n", r.Name, r.New, r.Cached, r.Seconds)
					} else {
						fmt.Fprintf(w, "%-12s FAILED %s\n", r.Name, r.Error)
					}
				}
			})
			if err != nil {
				return err
			}
			if failed > 0 {
				return errors.New(plural(failed, "source") + " failed")
			}
			return nil
		},
	}
}

func (a *app) syncOne(cmd *cobra.Command, s source.Source, cutoff time.Time) syncResult {
	start := time.Now()
	r := syncResult{Name: s.Name, Format: s.Format}
	c, err := store.LoadCache(a.home, s.Name)
	if err == nil {
		var res source.Result
		res, err = source.Fetch(cmd.Context(), a.client, s, source.Options{Since: cutoff, Known: c.Known(), Old: c.Old})
		// Keep whatever arrived, even if some downloads failed.
		r.New = c.Merge(res.Items, res.Old, cutoff)
		if err == nil && res.Exploited != nil {
			c.Exploited = res.Exploited
		}
		c.SyncedAt = a.now()
		if serr := store.SaveCache(a.home, c); err == nil {
			err = serr
		}
	}
	r.Cached = len(c.Items)
	r.Seconds = float64(time.Since(start).Milliseconds()) / 1000
	r.OK = err == nil
	if err != nil {
		r.Error = err.Error()
	}
	return r
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}
