package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/PetrVorlicek/patchrat/internal/match"
	"github.com/PetrVorlicek/patchrat/internal/notify"
	"github.com/PetrVorlicek/patchrat/internal/profile"
	"github.com/PetrVorlicek/patchrat/internal/report"
)

// notify writes the RSS file (always, so it reflects the last 7 days) and,
// when there is something new, posts to Slack and sends email. Failures come
// back as warnings; they never stop the check.
func (a *app) notify(cmd *cobra.Command, p profile.Profile, r report.Report, all []match.Finding) []string {
	var warn []string
	if f := p.Notify.RSSFile; f != "" {
		if err := notify.Atom(expandHome(f), r.Profile, all, a.now()); err != nil {
			warn = append(warn, "rss file: "+err.Error())
		}
	}
	if r.New == 0 {
		return warn
	}
	if p.Notify.Slack {
		if err := notify.Slack(cmd.Context(), a.client, r); err != nil {
			warn = append(warn, err.Error())
		}
	}
	if len(p.Notify.Email) > 0 {
		if err := notify.Email(p.Notify.Email, r); err != nil {
			warn = append(warn, "email: "+err.Error())
		}
	}
	return warn
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return h + p[1:]
		}
	}
	return p
}

const notifyLong = `check sends new findings to the channels in the profile:

  Slack   patchrat profile set notify.slack true
          export PATCHRAT_SLACK_WEBHOOK=https://hooks.slack.com/services/...
  email   patchrat profile set notify.email you@example.com
          export PATCHRAT_SMTP_HOST=smtp.example.com
          export PATCHRAT_SMTP_PORT=587          (default; 465 = TLS from the start)
          export PATCHRAT_SMTP_USER=... PATCHRAT_SMTP_PASSWORD=...
          export PATCHRAT_SMTP_FROM=patchrat@example.com   (default: the user)
  RSS     patchrat profile set notify.rss_file ~/public/patchrat.xml
          (an Atom file of the last 7 days, rewritten on every check)

Secrets are read only from the environment, never stored by patchrat.
Slack and email are sent only when there is something new.`

func notifyCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "notify",
		Short: "Set up Slack, email and RSS notifications (see help)",
		Long:  notifyLong,
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "test",
		Short: "Send a test message to every channel in the profile",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			path := a.profilePath()
			p, err := profile.Load(path)
			if err != nil {
				return err
			}
			r := report.Report{Profile: path, Checked: a.now(), New: 1, Groups: []report.Group{{Name: "patchrat",
				Findings: []match.Finding{{ID: "TEST-1", Title: "Test message: notifications work", Date: a.now(), Product: "patchrat"}}}}}
			results := map[string]string{}
			if p.Notify.Slack {
				results["slack"] = okOr(notify.Slack(cmd.Context(), a.client, r))
			}
			if len(p.Notify.Email) > 0 {
				results["email"] = okOr(notify.Email(p.Notify.Email, r))
			}
			if f := p.Notify.RSSFile; f != "" {
				results["rss_file"] = okOr(notify.Atom(expandHome(f), path, r.Groups[0].Findings, a.now()))
			}
			failed := false
			for _, v := range results {
				failed = failed || v != "ok"
			}
			err = a.emit(map[string]any{"results": results}, func(w io.Writer) {
				if len(results) == 0 {
					fmt.Fprintln(w, "No channels in the profile. See: patchrat notify --help")
				}
				for _, k := range sortedKeys(results) {
					fmt.Fprintf(w, "%-9s %s\n", k, results[k])
				}
			})
			if err == nil && failed {
				err = fmt.Errorf("some channels failed")
			}
			return err
		},
	})
	return cmd
}

func okOr(err error) string {
	if err != nil {
		return err.Error()
	}
	return "ok"
}
