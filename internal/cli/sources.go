package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"github.com/PetrVorlicek/patchrat/internal/source"
	"github.com/PetrVorlicek/patchrat/internal/store"
)

const sourceLong = `Sources are plain TOML files in <home>/sources/, one per source. The file
name is the source name. The built-in sources are written there on first use
as ordinary files: read them, edit them, disable or delete them.

A source file looks like this:

  description = "Ubuntu Security Notices (USN)"
  format = "osv"
  url = "https://osv-vulnerabilities.storage.googleapis.com/Ubuntu"
  id_prefixes = ["USN-"]     # optional, osv only: keep IDs starting with these
  enabled = true

Formats:
  osv  an OSV.dev-style folder: <url>/modified_id.csv plus <url>/<ID>.json
  kev  a CISA KEV-style JSON catalogue of exploited vulnerabilities
  rss  any RSS 2.0 or Atom feed (vendor blogs, advisories, mailing lists)`

func sourceCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "source",
		Short: "List, add, remove, enable, disable and test sources",
		Long:  sourceLong,
	}
	cmd.AddCommand(sourceListCmd(a), sourceAddCmd(a), sourceRmCmd(a),
		sourceToggleCmd(a, true), sourceToggleCmd(a, false), sourceTestCmd(a))
	return cmd
}

func sourceListCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List sources",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			all, err := a.sources()
			if err != nil {
				return err
			}
			if all == nil {
				all = []source.Source{}
			}
			return a.emit(map[string]any{"dir": store.SourcesDir(a.home), "sources": all}, func(w io.Writer) {
				for _, s := range all {
					state := "on "
					if !s.Enabled {
						state = "off"
					}
					fmt.Fprintf(w, "%s  %-12s %-4s %s\n", state, s.Name, s.Format, s.Description)
				}
				fmt.Fprintf(w, "\nFiles: %s\n", store.SourcesDir(a.home))
			})
		},
	}
}

func sourceAddCmd(a *app) *cobra.Command {
	var (
		s     source.Source
		off   bool
		force bool
	)
	cmd := &cobra.Command{
		Use:   "add <name> --format <osv|kev|rss> --url <url>",
		Short: "Add a source (writes <home>/sources/<name>.toml)",
		Example: `  patchrat source add k3s-releases --format rss --url https://github.com/k3s-io/k3s/releases.atom
  patchrat source add alpine --format osv --url https://osv-vulnerabilities.storage.googleapis.com/Alpine
  patchrat source add pypi --format osv --url https://osv-vulnerabilities.storage.googleapis.com/PyPI --prefix PYSEC- --disabled`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := a.sources(); err != nil {
				return err
			}
			s.Name, s.Enabled = args[0], !off
			path := filepath.Join(store.SourcesDir(a.home), s.Name+".toml")
			if _, err := os.Stat(path); err == nil && !force {
				return fmt.Errorf("source %q already exists (%s); use --force to replace it", s.Name, path)
			}
			if err := source.Save(store.SourcesDir(a.home), s); err != nil {
				return err
			}
			return a.emit(map[string]any{"added": s, "file": path}, func(w io.Writer) {
				fmt.Fprintf(w, "Added %s (%s).\nTry it: patchrat source test %s\n", s.Name, path, s.Name)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&s.Format, "format", "", "source format: "+strings.Join(source.Formats, ", ")+" (required)")
	f.StringVar(&s.URL, "url", "", "feed or data URL (required)")
	f.StringSliceVar(&s.IDPrefixes, "prefix", nil, "osv only: keep IDs starting with this (repeatable)")
	f.StringVar(&s.Description, "description", "", "one line describing the source")
	f.BoolVar(&off, "disabled", false, "add the source but leave it switched off")
	f.BoolVar(&force, "force", false, "replace an existing source with the same name")
	cmd.MarkFlagRequired("format")
	cmd.MarkFlagRequired("url")
	return cmd
}

func sourceRmCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "rm <name>",
		Short: "Remove a source file and its cached items",
		Long: `Remove a source file and its cached items. Built-in sources are not written
again once removed; use "source disable" to only switch one off.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			all, err := a.sources()
			if err != nil {
				return err
			}
			s, err := source.Find(all, args[0])
			if err != nil {
				return err
			}
			if err := os.Remove(filepath.Join(store.SourcesDir(a.home), s.Name+".toml")); err != nil {
				return err
			}
			if err := store.RemoveCache(a.home, s.Name); err != nil {
				return err
			}
			return a.emit(map[string]string{"removed": s.Name}, func(w io.Writer) {
				fmt.Fprintf(w, "Removed %s.\n", s.Name)
			})
		},
	}
}

var enabledRx = regexp.MustCompile(`(?m)^enabled\s*=\s*(true|false)[ \t]*$`)

func sourceToggleCmd(a *app, on bool) *cobra.Command {
	verb := "disable"
	if on {
		verb = "enable"
	}
	return &cobra.Command{
		Use:   verb + " <name>",
		Short: strings.ToUpper(verb[:1]) + verb[1:] + " a source (keeps the file and its comments)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			all, err := a.sources()
			if err != nil {
				return err
			}
			s, err := source.Find(all, args[0])
			if err != nil {
				return err
			}
			path := filepath.Join(store.SourcesDir(a.home), s.Name+".toml")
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
			if _, err := source.LoadFile(path); err != nil {
				return errors.Join(errors.New("file no longer valid after edit"), err)
			}
			return a.emit(map[string]any{"name": s.Name, "enabled": on}, func(w io.Writer) {
				fmt.Fprintf(w, "%s %sd.\n", s.Name, verb)
			})
		},
	}
}

func sourceTestCmd(a *app) *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "test <name>",
		Short: "Fetch a source once and show what it returns, without saving anything",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			all, err := a.sources()
			if err != nil {
				return err
			}
			s, err := source.Find(all, args[0])
			if err != nil {
				return err
			}
			res, err := source.Fetch(cmd.Context(), a.client, s, source.Options{Since: a.now().Add(-source.MaxLookback), Limit: limit})
			if err != nil {
				return err
			}
			if res.Items == nil {
				res.Items = []source.Item{}
			}
			out := map[string]any{"source": s, "changed_in_last_7_days": res.Changed, "sample": res.Items}
			return a.emit(out, func(w io.Writer) {
				fmt.Fprintf(w, "%s works: %d entries added or changed in the last 7 days. Newest:\n", s.Name, res.Changed)
				for _, it := range res.Items {
					id := it.ID
					if strings.Contains(id, "://") { // feeds often use the link as ID
						id = ""
					}
					fmt.Fprintf(w, "  %s  %-22s %s\n", it.Date().Format("2006-01-02"), id, trim(it.Title, 70))
				}
			})
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 5, "how many sample items to download and show")
	return cmd
}

func trim(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
