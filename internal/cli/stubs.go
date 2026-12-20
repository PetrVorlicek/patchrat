package cli

import (
	"github.com/PetrVorlicek/patchrat/internal/match"
	"github.com/PetrVorlicek/patchrat/internal/profile"
	"github.com/PetrVorlicek/patchrat/internal/report"
	"github.com/spf13/cobra"
)

// notify sends new findings to the profile's channels (Phase 5).
func (a *app) notify(cmd *cobra.Command, p profile.Profile, r report.Report, all []match.Finding) []string {
	return nil
}

// installedFunc compares scanned package versions (Phase 6).
func installedFunc(p profile.Profile) func(system, pkg, fixed string) (bool, bool) { return nil }
