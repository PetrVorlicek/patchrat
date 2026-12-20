package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/PetrVorlicek/patchrat/internal/profile"
	"github.com/PetrVorlicek/patchrat/internal/scan"
)

const scanLong = `Read which packages are installed on this machine, and optionally record
them in your profile.

scan runs ONLY when you run it. Nothing ever runs it for you: not check, not
the TUI, not a schedule. It reads local files and nothing else: it starts no
programs, needs no root, and uses no network. It shows what it found and
changes nothing, unless you add --apply.

What it reads:
  /etc/os-release           which release this is (e.g. ubuntu:24.04)
  /var/lib/dpkg/status      installed packages on Debian and Ubuntu
  --rpm-list FILE           installed packages on SUSE/openSUSE (and other RPM
                            systems). patchrat does not run rpm; you do:
                              ` + scan.RPMQuery + ` | patchrat scan --rpm-list -

With --apply, the release goes into the profile's systems and the packages
with their versions into its [[package]] entries (replacing those recorded
earlier for that release). From then on check:
  - reports advisories for every recorded package, not only your products;
  - hides advisories whose fixed version you already have installed.

The recorded versions are a snapshot. After you upgrade, run scan --apply
again, or check keeps showing advisories you have already fixed. Run it on
each kind of machine you care about; one profile holds one package list per
release, so for several hosts of the same release, scan the least updated one
or keep one profile per host (--profile).

Not covered: language packages (npm, pip, Go modules, ...) and container
images. For those, use a lockfile scanner such as osv-scanner or trivy.`

type scanResult struct {
	System       string   `json:"system"`
	SystemFrom   string   `json:"system_from"`
	PackagesFrom string   `json:"packages_from"`
	Count        int      `json:"count"`
	Products     []string `json:"products"`
	Applied      bool     `json:"applied"`
	Profile      string   `json:"profile"`
	// Packages maps package name to installed version.
	Packages map[string]string `json:"packages"`
}

func scanCmd(a *app) *cobra.Command {
	var root, rpmList, system string
	var apply bool
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Read installed packages on this machine (only when you run it)",
		Long:  scanLong,
		Example: `  patchrat scan                       # show what is installed; changes nothing
  patchrat scan --apply               # record it in the profile
  ` + scan.RPMQuery + ` | patchrat scan --rpm-list - --apply
  patchrat scan --root /mnt/vm-disk   # a mounted disk or an unpacked image`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			res := scanResult{Profile: a.profilePath()}
			osr, from, osErr := scan.OSRelease(root)
			res.SystemFrom = from
			if system != "" {
				sys, err := profile.ParseSystem(system)
				if err != nil {
					return err
				}
				res.System, res.SystemFrom = sys.String(), "--system"
			} else if osErr != nil {
				return fmt.Errorf("%w; pass --system, e.g. --system debian:12", osErr)
			} else {
				s, err := scan.System(osr)
				if err != nil {
					return err
				}
				res.System = s
			}
			distro, _, _ := strings.Cut(res.System, ":")
			format := scan.FormatOf(distro)

			var pkgs scan.Installed
			var err error
			switch {
			case rpmList != "":
				format = scan.RPM
				r, name := cmd.InOrStdin(), "standard input"
				if rpmList != "-" {
					f, err := os.Open(rpmList)
					if err != nil {
						return err
					}
					defer f.Close()
					r, name = f, rpmList
				}
				res.PackagesFrom = name
				pkgs, err = scan.ReadRPMList(r)
			case format == scan.RPM:
				return fmt.Errorf("%s uses RPM, and patchrat does not run programs. Run:\n  %s | patchrat scan --rpm-list -", res.System, scan.RPMQuery)
			default:
				path := filepath.Join(root, "var/lib/dpkg/status")
				f, ferr := os.Open(path)
				if errors.Is(ferr, os.ErrNotExist) {
					return fmt.Errorf("%s not found: scan reads dpkg (Debian, Ubuntu) or an RPM list (--rpm-list); see patchrat scan --help", path)
				}
				if ferr != nil {
					return ferr
				}
				defer f.Close()
				res.PackagesFrom = path
				format = scan.Deb
				pkgs, err = scan.ReadDpkgStatus(f)
			}
			if err != nil {
				return err
			}
			if len(pkgs) == 0 {
				return fmt.Errorf("no installed packages found in %s", res.PackagesFrom)
			}
			if scan.FormatOf(distro) != format {
				return fmt.Errorf("%s does not use %s packages; pass the right --system", res.System, map[scan.Format]string{scan.Deb: "dpkg", scan.RPM: "RPM"}[format])
			}
			res.Packages, res.Count = pkgs, len(pkgs)

			aliases, err := a.aliases()
			if err != nil {
				return err
			}
			res.Products = []string{}
			for _, n := range aliases.Names() {
				if slices.ContainsFunc(pkgs.Names(), aliases[n].MatchesPackage) {
					res.Products = append(res.Products, n)
				}
			}

			if apply {
				p, err := profile.Load(res.Profile)
				if err != nil {
					return err
				}
				if !slices.Contains(p.Systems, res.System) {
					p.Systems = append(p.Systems, res.System)
				}
				p.Packages = slices.DeleteFunc(p.Packages, func(pk profile.Package) bool { return pk.System == res.System })
				for _, n := range pkgs.Names() {
					p.Packages = append(p.Packages, profile.Package{System: res.System, Name: n, Version: pkgs[n]})
				}
				if err := profile.Save(res.Profile, p); err != nil {
					return err
				}
				res.Applied = true
			}

			return a.emit(res, func(w io.Writer) {
				fmt.Fprintf(w, "system:    %s (from %s)\n", res.System, res.SystemFrom)
				fmt.Fprintf(w, "packages:  %d installed (from %s)\n", res.Count, res.PackagesFrom)
				if len(res.Products) > 0 {
					fmt.Fprintf(w, "products:  %s\n", strings.Join(res.Products, " "))
				}
				fmt.Fprintln(w)
				if res.Applied {
					fmt.Fprintf(w, "Recorded in %s. check now covers every installed package\nand hides advisories you have already patched. Run scan --apply again after upgrades.\n", res.Profile)
				} else {
					fmt.Fprintf(w, "Nothing saved. To record the system and package versions in %s:\n  patchrat scan --apply", res.Profile)
					if rpmList != "" {
						fmt.Fprint(w, " --rpm-list FILE")
					}
					fmt.Fprintln(w)
				}
				if len(res.Products) > 0 {
					fmt.Fprintf(w, "To also match the products above in KEV and feeds:\n  patchrat profile add %s\n", strings.Join(res.Products, " "))
				}
			})
		},
	}
	cmd.Flags().BoolVar(&apply, "apply", false, "record the system and package versions in the profile")
	cmd.Flags().StringVar(&rpmList, "rpm-list", "", "read an RPM package list from FILE (- for standard input) instead of dpkg")
	cmd.Flags().StringVar(&system, "system", "", "the release, when os-release cannot tell (e.g. debian:13)")
	cmd.Flags().StringVar(&root, "root", "/", "read files under this folder (a mounted disk or an unpacked image)")
	return cmd
}

// installedFunc tells match whether a recorded package already has a fix.
func installedFunc(p profile.Profile) func(system, pkg, fixed string) (bool, bool) {
	if len(p.Packages) == 0 {
		return nil
	}
	versions := map[string]string{}
	for _, pk := range p.Packages {
		if sys, err := profile.ParseSystem(pk.System); err == nil {
			versions[sys.String()+"|"+pk.Name] = pk.Version
		}
	}
	return func(system, pkg, fixed string) (bool, bool) {
		v, ok := versions[system+"|"+pkg]
		distro, _, _ := strings.Cut(system, ":")
		format := scan.FormatOf(distro)
		if !ok || format == scan.Unknown {
			return false, false
		}
		return true, scan.Compare(format, v, fixed) >= 0
	}
}
