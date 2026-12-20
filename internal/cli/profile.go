package cli

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/PetrVorlicek/patchrat/internal/profile"
)

const profileLong = `The profile says what you run:

  systems   distro releases, written <distro>:<release>:
            ubuntu:24.04, debian:12, sles:15-sp6, opensuse-leap:15.6,
            or any OSV ecosystem such as alpine:v3.20
  products  things you run: nginx, postgresql, linux-kernel, ...
            (see "patchrat search" and <home>/aliases.toml)
  keywords  extra words to look for in KEV and RSS items

Distro advisories match when they are for one of your systems AND for one of
your products (or any package, with all_packages; or an installed package
recorded by "patchrat scan --apply"). KEV and RSS items match when they name
one of your products or keywords.

The profile is --profile, else $PATCHRAT_PROFILE, else ./patchrat.toml if it
exists, else <home>/profile.toml. It is a TOML file you can also edit by hand.`

func profileCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "profile",
		Short: "Show or change what you run (systems, products, filters)",
		Long:  profileLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := profile.Load(a.profilePath())
			if err != nil {
				return err
			}
			return a.emitProfile(p, "")
		},
	}
	cmd.AddCommand(profileAddCmd(a, true), profileAddCmd(a, false), profileMuteCmd(a, true), profileMuteCmd(a, false), profileSetCmd(a))
	return cmd
}

func (a *app) emitProfile(p profile.Profile, note string) error {
	path := a.profilePath()
	return a.emit(map[string]any{"path": path, "profile": p, "note": note}, func(w io.Writer) {
		if note != "" {
			fmt.Fprintln(w, note)
		}
		fmt.Fprintf(w, "Profile: %s\n", path)
		fmt.Fprintf(w, "  systems:  %s\n", list(p.Systems))
		fmt.Fprintf(w, "  products: %s\n", list(p.Products))
		if len(p.Keywords) > 0 {
			fmt.Fprintf(w, "  keywords: %s\n", list(p.Keywords))
		}
		f := p.Filters
		fmt.Fprintf(w, "  filters:  min_severity=%s exploited_only=%t all_packages=%t\n", orNone(f.MinSeverity), f.ExploitedOnly, f.AllPackages)
		if len(f.Mute) > 0 {
			fmt.Fprintf(w, "  muted:    %s\n", list(f.Mute))
		}
		n := p.Notify
		fmt.Fprintf(w, "  notify:   slack=%t email=%s rss_file=%s\n", n.Slack, list(n.Email), orNone(n.RSSFile))
		if len(p.Packages) > 0 {
			fmt.Fprintf(w, "  scanned:  %d installed packages\n", len(p.Packages))
		}
	})
}

func list(s []string) string {
	if len(s) == 0 {
		return "-"
	}
	return strings.Join(s, ", ")
}

func orNone(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func profileAddCmd(a *app, add bool) *cobra.Command {
	var keyword bool
	use, short := "add", "Add systems (with a colon, ubuntu:24.04) or products (nginx)"
	if !add {
		use, short = "rm", "Remove systems, products or keywords"
	}
	cmd := &cobra.Command{
		Use:     use + " <system|product>...",
		Short:   short,
		Example: "  patchrat profile " + use + " ubuntu:24.04 debian:12 nginx postgresql linux-kernel\n  patchrat profile " + use + " --keyword \"acme portal\"",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := a.profilePath()
			p, err := profile.Load(path)
			if err != nil {
				return err
			}
			aliases, err := a.aliases()
			if err != nil {
				return err
			}
			var notes []string
			for _, arg := range args {
				arg = strings.TrimSpace(arg)
				target := &p.Products
				switch {
				case keyword:
					target = &p.Keywords
				case strings.Contains(arg, ":"):
					sys, err := profile.ParseSystem(arg)
					if err != nil {
						return err
					}
					arg, target = sys.String(), &p.Systems
				default:
					arg = strings.ToLower(arg)
					if _, ok := aliases[arg]; !ok && add {
						notes = append(notes, fmt.Sprintf("note: %q has no alias; it is matched by its own name (see: patchrat search %s)", arg, arg))
					}
				}
				if add {
					*target = append(*target, arg)
				} else {
					*target = slices.DeleteFunc(*target, func(s string) bool { return s == arg })
					if target == &p.Systems { // and the packages scan recorded for it
						p.Packages = slices.DeleteFunc(p.Packages, func(pk profile.Package) bool { return pk.System == arg })
					}
				}
			}
			if err := profile.Save(path, p); err != nil {
				return err
			}
			p, _ = profile.Load(path)
			return a.emitProfile(p, strings.Join(notes, "\n"))
		},
	}
	cmd.Flags().BoolVar(&keyword, "keyword", false, "treat the arguments as keywords for KEV and RSS items")
	return cmd
}

func profileMuteCmd(a *app, mute bool) *cobra.Command {
	use, short := "mute", "Hide advisories or CVEs by ID"
	if !mute {
		use, short = "unmute", "Stop hiding advisories or CVEs"
	}
	return &cobra.Command{
		Use:     use + " <ID>...",
		Short:   short,
		Example: "  patchrat profile " + use + " CVE-2026-1234 USN-9000-1",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := a.profilePath()
			p, err := profile.Load(path)
			if err != nil {
				return err
			}
			for _, id := range args {
				if mute {
					p.Filters.Mute = append(p.Filters.Mute, id)
				} else {
					p.Filters.Mute = slices.DeleteFunc(p.Filters.Mute, func(s string) bool { return strings.EqualFold(s, id) })
				}
			}
			if err := profile.Save(path, p); err != nil {
				return err
			}
			return a.emitProfile(p, "")
		},
	}
}

var settable = []string{"min_severity", "exploited_only", "all_packages", "notify.slack", "notify.email", "notify.rss_file"}

func profileSetCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "set <key> <value>",
		Short: "Change a filter or notification setting",
		Long: `Change a setting. Keys:

  min_severity     low, medium, high, critical, or none
  exploited_only   true or false: report only exploited vulnerabilities
  all_packages     true or false: every advisory for your systems, not only your products
  notify.slack     true or false: post new findings to Slack ($PATCHRAT_SLACK_WEBHOOK)
  notify.email     comma-separated addresses, or none ($PATCHRAT_SMTP_* settings)
  notify.rss_file  path of an Atom file to write, or none`,
		Example:   "  patchrat profile set min_severity high\n  patchrat profile set notify.email me@example.com,ops@example.com",
		Args:      cobra.ExactArgs(2),
		ValidArgs: settable,
		RunE: func(cmd *cobra.Command, args []string) error {
			path := a.profilePath()
			p, err := profile.Load(path)
			if err != nil {
				return err
			}
			key, val := args[0], strings.TrimSpace(args[1])
			none := val == "none" || val == ""
			boolVal := func() (bool, error) {
				b, err := strconv.ParseBool(val)
				if err != nil {
					return false, fmt.Errorf("%s: want true or false, got %q", key, val)
				}
				return b, nil
			}
			switch key {
			case "min_severity":
				p.Filters.MinSeverity = val
				if none {
					p.Filters.MinSeverity = ""
				}
			case "exploited_only":
				p.Filters.ExploitedOnly, err = boolVal()
			case "all_packages":
				p.Filters.AllPackages, err = boolVal()
			case "notify.slack":
				p.Notify.Slack, err = boolVal()
			case "notify.email":
				p.Notify.Email = nil
				if !none {
					p.Notify.Email = strings.Split(val, ",")
				}
			case "notify.rss_file":
				p.Notify.RSSFile = val
				if none {
					p.Notify.RSSFile = ""
				}
			default:
				return fmt.Errorf("unknown key %q; keys: %s", key, strings.Join(settable, ", "))
			}
			if err != nil {
				return err
			}
			if err := profile.Save(path, p); err != nil {
				return err
			}
			return a.emitProfile(p, "")
		},
	}
}
