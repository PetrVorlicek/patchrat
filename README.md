# patchrat

patchrat tells you what you need to patch.

It reads vulnerability sources (CISA's list of exploited vulnerabilities,
Ubuntu, Debian and SUSE security advisories, and any feeds you add), keeps the
last 7 days in a small local cache, and reports what is new. Each person keeps
their own sources and, soon, a profile of what they run.

> **Status:** early. Phase 1 (sources and sync) works. Matching against your
> stack (`check`), the TUI, Slack/email and `scan` come next; see the roadmap.

## Principles

- **Never runs in the background.** Every command does its job and exits. No
  daemon, no service, no scheduled job, no auto-update, no telemetry. It uses
  the network only while a command you started downloads from your sources. A
  test (`cmd/patchrat/guard_test.go`) fails if code that could break this is
  added.
- **Minimal.** One binary, plain files, few dependencies.
- **Yours to change.** Sources are plain TOML files. The built-in ones are
  ordinary files too: read, edit, disable or delete them, and add your own.
- **Made for scripts and agents too.** Every command takes `--json`.

## Install

```sh
go install github.com/PetrVorlicek/patchrat/cmd/patchrat@latest
```

## Use

```sh
patchrat sync                 # download the last 7 days from enabled sources
patchrat source list          # see your sources
patchrat source test ubuntu   # fetch once and show a sample, saves nothing
patchrat --help               # everything else
```

A first `sync` takes about 10 seconds. Later ones only fetch what changed and
usually take one or two.

### Daily runs

patchrat never schedules itself. If you want a daily sync, add a line to your
own crontab (`crontab -e`):

```cron
17 7 * * * patchrat sync >/dev/null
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
<home>/sources/*.toml    your sources
<home>/cache/*.json      the last 7 days per source
```

To uninstall, delete that folder and the `patchrat` binary.

## For scripts and agents

- `--json` on any command prints exactly one JSON document on stdout.
- Exit codes: `0` success, `1` error. With `--json`, errors are also printed
  as `{"error": "..."}` on stdout.
- `sync` keeps going when one source fails, reports it, and exits `1`.

## Roadmap

1. **Sources and sync** (done).
2. **Profile and `check`**: describe what you run; get a short "what to
   update" report of what is new since the last run (7 days at most).
   Exploited vulnerabilities first; the kernel is collapsed into one line.
3. **Agent-friendly CLI**: `search`, `profile`, `explain`, stable JSON,
   exit code for "new findings", and a `SKILL.md`.
4. **TUI**: search, pick and filter what you run.
5. **Outputs**: Slack and email (secrets only from environment variables),
   optional RSS file.
6. **`scan`**: reads installed packages on the machine you run it on. Only
   when you run it, never automatically.

## How sync handles OSV

OSV's `modified_id.csv` lists records by modification time, and OSV sometimes
re-stamps a whole ecosystem at once (once, about 26,000 SUSE records in one
day). So "modified this week" doesn't mean "new". patchrat downloads each ID
series (`USN-####-1`, `SUSE-SU-####:####-1`, …) from the highest number down
and stops after 20 advisories in a row that were published before the window.
Follow-ups (`USN-8549-2`) can come out long after their first release, so they
are always checked. IDs found to be old are remembered and never downloaded
again.
