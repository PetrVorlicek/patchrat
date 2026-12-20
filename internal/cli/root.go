// Package cli implements the patchrat command line.
package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/PetrVorlicek/patchrat/internal/source"
	"github.com/PetrVorlicek/patchrat/internal/store"
)

// Version is set at build time with -ldflags "-X .../cli.Version=v1.2.3".
var Version = "dev"

const rootLong = `patchrat tells you what you need to patch.

It reads vulnerability sources (CISA KEV, Ubuntu/Debian/SUSE advisories, and
any feeds you add), keeps the last 7 days of items in a local cache, matches
them against a profile of what you run, and reports what is new, grouped by
what to update.

Start:
  patchrat profile add ubuntu:24.04 nginx postgresql linux-kernel
  patchrat check

Or pick things interactively: patchrat tui
Or record what this machine has installed: patchrat scan (see its --help)

patchrat NEVER runs in the background. Every command does its job and exits.
There is no daemon, no service, no scheduled job, no auto-update and no
telemetry. Even scan, which reads installed packages, runs only when you run
it. patchrat uses the network only while a command you started downloads
from your sources. For a daily run, add a cron line yourself (see README).

All files live in one folder (see "patchrat home"). Delete it to remove every
trace of patchrat.

For scripts and agents: every command accepts --json and then prints exactly
one JSON document on stdout. Exit codes: 0 success, 1 error, and for check
10 when there are new findings.`

type app struct {
	home        string
	profileFlag string
	asJSON      bool
	out         io.Writer
	client      *http.Client
	nowFunc     func() time.Time
}

func (a *app) now() time.Time { return a.nowFunc().UTC() }

// emit prints v as JSON in --json mode, otherwise calls human.
func (a *app) emit(v any, human func(w io.Writer)) error {
	if a.asJSON {
		enc := json.NewEncoder(a.out)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	human(a.out)
	return nil
}

// sources makes sure the home folder exists and loads the source files.
func (a *app) sources() ([]source.Source, error) {
	dir := store.SourcesDir(a.home)
	if err := source.WriteDefaults(dir); err != nil {
		return nil, err
	}
	return source.Load(dir)
}

// New builds the command tree. out receives normal output.
func New(out io.Writer) *cobra.Command {
	a := &app{out: out, client: &http.Client{Timeout: 60 * time.Second}, nowFunc: time.Now}
	var homeFlag string

	root := &cobra.Command{
		Use:           "patchrat",
		Short:         "Tells you what you need to patch",
		Long:          rootLong,
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			h, err := store.Home(homeFlag)
			a.home = h
			return err
		},
	}
	root.SetOut(out)
	root.PersistentFlags().StringVar(&homeFlag, "home", "", "folder for all patchrat files (default $"+store.EnvHome+", else ~/.config/patchrat)")
	root.PersistentFlags().BoolVar(&a.asJSON, "json", false, "print one JSON document on stdout (for scripts and agents)")
	root.PersistentFlags().StringVar(&a.profileFlag, "profile", "", "profile file (default $"+envProfile+", else ./patchrat.toml if present, else <home>/profile.toml)")
	root.AddCommand(checkCmd(a), profileCmd(a), tuiCmd(a), searchCmd(a), explainCmd(a), notifyCmd(a), scanCmd(a), syncCmd(a), sourceCmd(a), homeCmd(a))
	return root
}

// Main runs the CLI and returns the process exit code.
func Main(args []string) int {
	root := New(os.Stdout)
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		var code exitCode
		if errors.As(err, &code) {
			return int(code)
		}
		if f := root.PersistentFlags().Lookup("json"); f != nil && f.Value.String() == "true" {
			json.NewEncoder(os.Stdout).Encode(map[string]string{"error": err.Error()})
		}
		fmt.Fprintln(os.Stderr, "patchrat:", err)
		return 1
	}
	return 0
}

func homeCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "home",
		Short: "Print the folder where patchrat keeps all its files",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.emit(map[string]string{"home": a.home, "sources": store.SourcesDir(a.home)}, func(w io.Writer) {
				fmt.Fprintln(w, a.home)
			})
		},
	}
}
