# patchrat

patchrat tells you what you need to patch.

It reads vulnerability sources (CISA's list of exploited vulnerabilities,
Ubuntu, Debian and SUSE security advisories, and any feeds you add), keeps the
last 7 days in a small local cache, matches them against a profile of what you
run, and tells you what is new, grouped by what to update:

```
patchrat · 7 new findings since 2026-12-19 07:17 · ~/.config/patchrat/profile.toml

!! grafana  EXPLOITED
   CVE-2025-4123        2026-12-16  Grafana Cross-Site Scripting and Open Redirect Vulnerability  [exploited]

 ! redis  high
   USN-9828-1           2026-12-16  redis vulnerabilities  → ubuntu:22.04 redis 5:6.0.16-1ubuntu1.2+esm3 (+1)

   nginx  medium
   USN-9796-1           2026-12-14  nginx vulnerabilities  → ubuntu:22.04 nginx 1.18.0-6ubuntu14.25 (+1)

   linux-kernel: 2 new advisories (DLA-4991-1, DLA-4989-1); update when convenient

Nothing new: containerd, glibc, haproxy, openssh, openssl, postgresql, ...
```

Each person (or each repository) has their own profile.

## Principles

- **Never runs in the background.** Every command does its job and exits. No
  daemon, no service, no scheduled job, no auto-update, no telemetry. It uses
  the network only while a command you started downloads from your sources. A
  test (`cmd/patchrat/guard_test.go`) fails if code that could break this is
  added.
- **Minimal.** One binary, plain files, three direct dependencies (cobra,
  toml, x/term).
- **Yours to change.** Sources are plain TOML files. The built-in ones are
  ordinary files too: read, edit, disable or delete them, and add your own.
- **Made for scripts and agents too.** Every command takes `--json`.

## Install

```sh
go install github.com/PetrVorlicek/patchrat/cmd/patchrat@latest
```

## Use

```sh
patchrat profile add ubuntu:24.04 debian:12 nginx postgresql linux-kernel
patchrat check                # sync, then report what is new since the last check
patchrat --help               # everything else
```

`check` remembers what it reported, so the next run shows only what is new.
It never looks back more than 7 days. To look again without changing that:
`patchrat check --all` or `patchrat check --since 3d`.

Exit codes of `check`: `0` nothing new, `10` new findings, `1` error.

### Pick interactively

```sh
patchrat tui
```

Four tabs (Systems, Products, Sources, Filters), `/` to search, space to
toggle, `s` to save, and a live preview of how many findings your choices give
for the last 7 days. It edits the same files as the commands below.

### The profile

```sh
patchrat search postgres                 # find names to use
patchrat profile                         # show it
patchrat profile add sles:15-sp6 redis   # systems have a colon, products don't
patchrat profile rm redis
patchrat profile add --keyword "acme portal"
patchrat profile mute CVE-2026-1234
patchrat profile set min_severity high   # low, medium, high, critical, none
patchrat profile set exploited_only true
patchrat explain USN-9886-1              # why does this match (or not)?
```

- **Systems** are distro releases: `ubuntu:24.04`, `debian:12`,
  `sles:15-sp6`, `opensuse-leap:15.6`, or any OSV ecosystem like
  `alpine:v3.20`. Distro advisories only match releases you list.
- **Products** are what you run. `<home>/aliases.toml` says how each is named
  in advisories (packages) and in KEV and feeds (keywords); edit it freely.
  A product without an alias is matched by its own name.
- **Exploited** vulnerabilities always come first. An advisory is marked
  exploited when it fixes any CVE in CISA's catalogue, however old.
- **Severity** comes from the advisory where it has one (Ubuntu does; Debian
  and SUSE advisories don't). `min_severity` never hides advisories without a
  severity, and never hides exploited ones.
- The Linux kernel produces many advisories; it is shown as one line unless
  something in it is exploited (`collapse = true` in the aliases).

Which profile: `--profile <file>`, else `$PATCHRAT_PROFILE`, else
`./patchrat.toml` if it exists (so a repository can carry its own), else
`<home>/profile.toml`.

### Installed packages (`scan`, only when you run it)

Instead of naming products, you can record what a machine has installed.
`scan` runs only when you type it. It reads local files (`/etc/os-release`,
`/var/lib/dpkg/status`), starts no programs, uses no network, and changes
nothing unless you add `--apply`.

```sh
patchrat scan            # show the release, package count, matching products
patchrat scan --apply    # record release + package versions in the profile

# SUSE / openSUSE: patchrat does not run rpm, you pipe its list in
rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE} %{SOURCERPM}\n' | patchrat scan --rpm-list - --apply

patchrat scan --root /mnt/vm-disk   # a mounted disk or an unpacked image
```

With recorded versions, `check` reports advisories for every installed
package and hides the ones whose fixed version you already have (dpkg and rpm
version rules). Fixes that need an Ubuntu Pro subscription are marked
`(Ubuntu Pro)`. The versions are a snapshot: run `scan --apply` again after
upgrading. `profile rm <system>` also forgets that system's packages.

`scan` covers distro packages only. For language packages (npm, pip, Go
modules) and container images, use a lockfile scanner like
[osv-scanner](https://github.com/google/osv-scanner) or
[trivy](https://github.com/aquasecurity/trivy).

### Slack, email and RSS

`check` can also send new findings elsewhere. Secrets are read only from
environment variables; patchrat never stores them.

```sh
patchrat profile set notify.slack true
export PATCHRAT_SLACK_WEBHOOK=https://hooks.slack.com/services/...

patchrat profile set notify.email you@example.com,friend@example.com
export PATCHRAT_SMTP_HOST=smtp.example.com PATCHRAT_SMTP_PORT=587
export PATCHRAT_SMTP_USER=... PATCHRAT_SMTP_PASSWORD=... PATCHRAT_SMTP_FROM=patchrat@example.com

patchrat profile set notify.rss_file ~/public/patchrat.xml   # Atom file, last 7 days

patchrat notify test        # send a test message to each channel
```

Slack and email are sent only when there is something new. A channel that
fails becomes a warning in the report; it never stops the check.

### Daily runs

patchrat never schedules itself. If you want a daily check, add a line to your
own crontab (`crontab -e`):

```cron
PATCHRAT_SLACK_WEBHOOK=https://hooks.slack.com/services/...
17 7 * * * patchrat check >/dev/null
```

Remove the line to stop.

## Sources

Sources live in `<home>/sources/`, one file each; the file name is the source
name. The built-in ones are written there on first use:

| Source   | Format | What it is |
|----------|--------|------------|
| `kev`    | kev    | CISA Known Exploited Vulnerabilities |
| `ubuntu` | osv    | Ubuntu Security Notices (USN) |
| `debian` | osv    | Debian security advisories (DSA, DLA) |
| `suse`   | osv    | SUSE and openSUSE security updates |

A source file:

```toml
description = "Ubuntu Security Notices (USN)"
format = "osv"
url = "https://osv-vulnerabilities.storage.googleapis.com/Ubuntu"
id_prefixes = ["USN-"]   # optional, osv only
enabled = true
```

Formats:

- **`osv`**: a folder in the [OSV.dev](https://osv.dev) layout
  (`<url>/modified_id.csv` plus `<url>/<ID>.json`). Covers distros (Alpine,
  Rocky, …) and language ecosystems (`PyPI`, `npm`, `Go`, …). See the
  [list of ecosystems](https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt).
- **`kev`**: a JSON catalogue in CISA's KEV layout.
- **`rss`**: any RSS 2.0 or Atom feed: vendor advisories, release feeds,
  mailing lists.

Add your own:

```sh
patchrat source add k3s --format rss --url https://github.com/k3s-io/k3s/releases.atom
patchrat source add alpine --format osv --url https://osv-vulnerabilities.storage.googleapis.com/Alpine
patchrat source disable suse
patchrat source rm k3s
```

Language ecosystems such as npm change thousands of records a week. Add them
only if you need them; matching them against your lockfiles comes in a later
phase.

## Files and uninstalling

Everything lives in one folder: `patchrat home` prints it. By default it is
`~/.config/patchrat` (or `$XDG_CONFIG_HOME/patchrat`); set `PATCHRAT_HOME` or
pass `--home` to use another.

```
<home>/profile.toml      what you run (unless you use another profile file)
<home>/aliases.toml      how products are named in sources
<home>/sources/*.toml    your sources
<home>/cache/*.json      the last 7 days per source
<home>/state/*.json      what check already reported, per profile
```

To uninstall, delete that folder and the `patchrat` binary.

## For scripts and agents

- `--json` on any command prints exactly one JSON document on stdout.
- Exit codes: `0` success, `1` error; `check` exits `10` when there are new
  findings. With `--json`, errors are also printed as `{"error": "..."}`.
- `sync` keeps going when one source fails, reports it, and exits `1`.
  `check` reports failed sources under `warnings` and runs on the cache.
- Everything the TUI does is also a command.
- [`skills/patchrat/SKILL.md`](skills/patchrat/SKILL.md) teaches an agent to
  use patchrat. Copy it into your agent's skills folder (for Claude Code:
  `~/.claude/skills/patchrat/SKILL.md`).

## Roadmap

1. **Sources and sync** (done).
2. **Profile and `check`** (done).
3. **Agent-friendly CLI**: `search`, `profile`, `explain`, JSON, exit codes,
   `SKILL.md` (done).
4. **TUI**: search, pick and filter what you run (done).
5. **Outputs**: Slack, email, Atom file (done).
6. **`scan`**: records installed packages and versions of the machine you run
   it on, so `check` hides what you have already patched. Only when you run
   it, never automatically (done).

## How sync handles OSV

OSV's `modified_id.csv` lists records by modification time, and OSV sometimes
re-stamps a whole ecosystem at once (once, about 26,000 SUSE records in one
day). So "modified this week" doesn't mean "new". patchrat downloads each ID
series (`USN-####-1`, `SUSE-SU-####:####-1`, …) from the highest number down
and stops after 20 advisories in a row that were published before the window.
Follow-ups (`USN-8549-2`) can come out long after their first release, so they
are always checked. IDs found to be old are remembered and never downloaded
again.
