package cli

import (
	"github.com/PetrVorlicek/patchrat/internal/profile"
)

// installedFunc compares scanned package versions (Phase 6).
func installedFunc(p profile.Profile) func(system, pkg, fixed string) (bool, bool) { return nil }
