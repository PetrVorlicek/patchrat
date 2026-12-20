package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNeverRunsInTheBackground enforces a project rule: patchrat only runs
// when the user starts it. It must not start other programs, install
// schedules or services, or keep itself running. If this test fails, the
// change breaks that promise; do not weaken the test.
func TestNeverRunsInTheBackground(t *testing.T) {
	forbidden := []string{
		`"os/exec"`, `"syscall"`, "os.StartProcess", "crontab", "systemctl", "launchctl",
		"schtasks", "LaunchAgents", "systemd/user", "Setsid", "time.NewTicker", "time.Tick(",
		"sevlyar/go-daemon", "kardianos/service", "takama/daemon",
	}
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, f := range forbidden {
			if strings.Contains(string(b), f) {
				t.Errorf("%s contains %q: patchrat must never run in the background", p, f)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
