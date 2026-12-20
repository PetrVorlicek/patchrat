---
name: patchrat
description: Check which security updates a person's systems need, using the patchrat CLI. Use when asked what to patch, whether there are new vulnerabilities for their stack, to set up or change what they watch (systems, products, sources), or to explain an advisory or CVE.
---

# patchrat

`patchrat` reports new security advisories and exploited vulnerabilities that
concern a profile (what someone runs), grouped by what to update. It only
runs when invoked: it never schedules itself or runs in the background.

Always pass `--json` and parse stdout; it is exactly one JSON document.
Errors also come as `{"error": "..."}` with exit code 1.

## Answer "what do I need to patch?"

```sh
patchrat check --json
```

- Exit code `0`: nothing new since the last check. `10`: new findings. `1`: error.
- `groups` is ordered most urgent first. Each group has `name` (product or
  package), `exploited`, `severity`, `collapsed` and `findings`.
- A finding has `id`, `title`, `date`, `severity`, `exploited`, `fixes`
  (`"<system> <package> <fixed version>"`, ending in `(Ubuntu Pro)` when the
  fix needs a Pro subscription), `cves`, `url`, `why`.
- `warnings` lists sources that failed to sync; mention them.
- `quiet` lists products with nothing new.

Tell the user about exploited items first, then high or critical ones. For
collapsed groups (the Linux kernel), one line with the count is enough.

`check` marks what it reported as seen. To look without changing that, use
`patchrat check --all --json` (everything in the last 7 days) or
`--since 3d`. Use `--dry-run` to run a normal check without remembering it.

## Set up or change the profile

```sh
patchrat profile --json                         # show
patchrat search <term> --json                   # find product/system/package names
patchrat profile add ubuntu:24.04 debian:12 nginx postgresql linux-kernel --json
patchrat profile rm redis --json
patchrat profile add --keyword "acme portal" --json
patchrat profile mute CVE-2026-1234 --json
patchrat profile set min_severity high --json   # low|medium|high|critical|none
patchrat profile set exploited_only true --json
```

- Systems are `<distro>:<release>` (`ubuntu:24.04`, `debian:12`,
  `sles:15-sp6`, `opensuse-leap:15.6`). Anything without a colon is a product.
- Use `patchrat search` before adding unfamiliar products; products without an
  alias still work, matched by their own name.
- In a repository, `./patchrat.toml` is used as the profile when present.

## Explain an item

```sh
patchrat explain USN-9886-1 --json
patchrat explain CVE-2026-123158 --json
```

Shows the cached item, whether it matches the profile, why, and whether a
filter hides it.

## Sources

```sh
patchrat source list --json
patchrat source add <name> --format osv|kev|rss --url <url> --json
patchrat source test <name> --json   # fetch once, save nothing
patchrat source disable <name> --json
```

## Notifications

`patchrat notify --help` explains Slack, email and RSS setup;
`patchrat notify test --json` sends a test message to each configured channel.
Settings: `patchrat profile set notify.slack true`,
`notify.email a@b.c,d@e.f`, `notify.rss_file <path>`.

## Rules

- Do not run `patchrat scan` unless the user asks for it. It reads the
  installed packages of the machine it runs on (`scan --json` shows them and
  saves nothing); `scan --apply` records them in the profile, after which
  `check` hides advisories whose fix is already installed. On SUSE, the user
  pipes in `rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE} %{SOURCERPM}\n'`
  with `--rpm-list -`. Recorded versions are a snapshot; suggest
  `scan --apply` again after upgrades.
- Do not set up cron jobs or other schedules unless the user asks. If they
  do, it is their own crontab line, e.g. `17 7 * * * patchrat check`.
- Never put webhook URLs or passwords in the profile; they belong in the
  environment variables `PATCHRAT_SLACK_WEBHOOK` and `PATCHRAT_SMTP_*`.
