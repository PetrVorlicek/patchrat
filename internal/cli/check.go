package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/PetrVorlicek/patchrat/internal/match"
	"github.com/PetrVorlicek/patchrat/internal/profile"
	"github.com/PetrVorlicek/patchrat/internal/report"
	"github.com/PetrVorlicek/patchrat/internal/source"
	"github.com/PetrVorlicek/patchrat/internal/store"
)

// ExitFindings is the exit code of check when there are new findings.
const ExitFindings = 10

// exitCode is an error that only sets the exit code.
type exitCode int

func (e exitCode) Error() string { return "exit " + strconv.Itoa(int(e)) }

const envProfile = "PATCHRAT_PROFILE"

// profilePath picks the profile: --profile, $PATCHRAT_PROFILE, ./patchrat.toml
// if present, else <home>/profile.toml.
func (a *app) profilePath() string {
	if a.profileFlag != "" {
		return a.profileFlag
	}
	if p := os.Getenv(envProfile); p != "" {
		return p
	}
	if _, err := os.Stat("patchrat.toml"); err == nil {
		return "patchrat.toml"
	}
	return filepath.Join(a.home, "profile.toml")
}

func (a *app) aliases() (profile.Aliases, error) {
	return profile.LoadAliases(filepath.Join(a.home, "aliases.toml"))
}

// cached returns the cached items of enabled sources and every CVE known to
// be exploited.
func (a *app) cached(all []source.Source) ([]source.Item, map[string]bool, error) {
	return a.cachedFrom(all, false)
}

func (a *app) cachedFrom(all []source.Source, includeDisabled bool) ([]source.Item, map[string]bool, error) {
	var items []source.Item
	exploited := map[string]bool{}
	for _, s := range all {
		if !s.Enabled && !includeDisabled {
			continue
		}
		c, err := store.LoadCache(a.home, s.Name)
		if err != nil {
			return nil, nil, err
		}
		items = append(items, c.Items...)
		for _, id := range c.Exploited {
			exploited[id] = true
		}
	}
	return items, exploited, nil
}

// parseSince accepts "3d", "12h", "90m" or a date like 2026-12-18.
func parseSince(s string, now time.Time) (time.Time, error) {
	if strings.HasSuffix(s, "d") {
		if n, err := strconv.Atoi(strings.TrimSuffix(s, "d")); err == nil {
			return now.AddDate(0, 0, -n), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil {
		return now.Add(-d), nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("--since %q: use 3d, 12h or a date like 2026-12-18", s)
}

const checkLong = `Sync your sources, match the last 7 days against your profile and report
what is new since the last check, grouped by what to update. Exploited
vulnerabilities come first; noisy products (the Linux kernel) are one line.

The profile is --profile, else $PATCHRAT_PROFILE, else ./patchrat.toml if it
exists (handy in a repository), else <home>/profile.toml.

Exit codes: 0 nothing new, 10 new findings, 1 error. A source that fails to
sync is reported as a warning; the check still runs on what is cached.`

func checkCmd(a *app) *cobra.Command {
	var (
		noSync, all, dryRun, noNotify bool
		since                         string
	)
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Report what is new for your profile since the last check (syncs first)",
		Long:  checkLong,
		Example: `  patchrat check
  patchrat check --json            # for scripts and agents
  patchrat check --since 3d        # everything matching from the last 3 days
  patchrat check --profile ./patchrat.toml --no-sync`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			now := a.now()
			cutoff := now.Add(-source.MaxLookback)
			sinceT := time.Time{}
			if since != "" {
				t, err := parseSince(since, now)
				if err != nil {
					return err
				}
				sinceT = t
				if sinceT.Before(cutoff) {
					sinceT = cutoff // never more than 7 days
				}
			}
			review := all || since != "" // ad-hoc view: leave the state alone

			ppath := a.profilePath()
			prof, err := profile.Load(ppath)
			if err != nil {
				return err
			}
			if prof.Empty() {
				return fmt.Errorf("profile %s is empty. Add what you run, e.g.: patchrat profile add ubuntu:24.04 nginx postgresql (or use: patchrat tui)", ppath)
			}
			aliases, err := a.aliases()
			if err != nil {
				return err
			}
			srcs, err := a.sources()
			if err != nil {
				return err
			}

			rep := report.Report{Profile: ppath, Checked: now, Since: cutoff, Groups: []report.Group{}, Quiet: []string{}, Warnings: []string{}}
			if !noSync {
				for _, s := range srcs {
					if !s.Enabled {
						continue
					}
					if r := a.syncOne(cmd, s, cutoff); !r.OK {
						rep.Warnings = append(rep.Warnings, fmt.Sprintf("source %s failed to sync: %s", r.Name, r.Error))
					}
				}
			}
			items, exploited, err := a.cached(srcs)
			if err != nil {
				return err
			}
			findings := match.All(match.Input{Profile: prof, Aliases: aliases, Items: items, Exploited: exploited, Installed: installedFunc(prof)})

			st, err := store.LoadState(a.home, ppath)
			if err != nil {
				return err
			}
			rep.LastRun = st.LastCheck
			var fresh []match.Finding
			for _, f := range findings {
				switch {
				case all:
					fresh = append(fresh, f)
				case since != "":
					if !f.Date.Before(sinceT) {
						fresh = append(fresh, f)
					}
				case !st.Seen[f.Key]:
					fresh = append(fresh, f)
				}
			}
			if since != "" {
				rep.Since, rep.LastRun = sinceT, sinceT
			}
			if all {
				rep.LastRun = time.Time{}
			}
			rep.New = len(fresh)
			rep.Groups, rep.Quiet = report.Build(fresh, prof, aliases)
			if rep.Quiet == nil {
				rep.Quiet = []string{}
			}

			if rep.New > 0 && !dryRun && !review && !noNotify {
				rep.Warnings = append(rep.Warnings, a.notify(cmd, prof, rep, findings)...)
			}
			if err := a.emit(rep, rep.Text); err != nil {
				return err
			}
			if !dryRun && !review {
				st.LastCheck, st.Seen = now, map[string]bool{}
				for _, f := range findings {
					st.Seen[f.Key] = true
				}
				if err := store.SaveState(a.home, st); err != nil {
					return err
				}
			}
			if rep.New > 0 {
				return exitCode(ExitFindings)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&noSync, "no-sync", false, "use the cache as it is, do not download")
	f.StringVar(&since, "since", "", "show everything matching since 3d, 12h or a date (max 7 days); does not change what the next check reports")
	f.BoolVar(&all, "all", false, "show everything matching in the last 7 days; does not change what the next check reports")
	f.BoolVar(&dryRun, "dry-run", false, "report, but do not remember it as reported and do not notify")
	f.BoolVar(&noNotify, "no-notify", false, "do not send Slack, email or RSS notifications")
	return cmd
}
