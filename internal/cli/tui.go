package cli

import (
	"errors"

	"github.com/spf13/cobra"

	"github.com/PetrVorlicek/patchrat/internal/profile"
	"github.com/PetrVorlicek/patchrat/internal/store"
	"github.com/PetrVorlicek/patchrat/internal/tui"
)

func tuiCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "tui",
		Short: "Pick systems, products, sources and filters interactively",
		Long: `Pick what you run in a terminal UI: systems, products, sources and filters,
with a live preview of how many findings the last 7 days would give.

It edits the same files as the CLI (the profile and the source files) and
saves only when you press s. Run "patchrat sync" first for a useful preview.

Keys: ↑↓ move, space toggle, / search (↑↓ and enter pick; a name that is not
listed can be added), tab next section, s save, q quit.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if a.asJSON {
				return errors.New("tui is interactive; for scripts use the profile and source commands")
			}
			path := a.profilePath()
			p, err := profile.Load(path)
			if err != nil {
				return err
			}
			aliases, err := a.aliases()
			if err != nil {
				return err
			}
			srcs, err := a.sources()
			if err != nil {
				return err
			}
			// Preview over every cached source; the TUI applies on/off itself.
			items, exploited, err := a.cachedFrom(srcs, true)
			if err != nil {
				return err
			}
			return tui.Run(tui.Options{ProfilePath: path, Profile: p, Aliases: aliases, Sources: srcs,
				SourcesDir: store.SourcesDir(a.home), Items: items, Exploited: exploited, Systems: systemCandidates(items)})
		},
	}
}
