# vulnscan-ai — Command Reference

Complete reference for every `vulnscan-ai` command and option, with examples.
All commands run on RHEL-based distros (RHEL, AlmaLinux, Rocky, CentOS Stream,
Fedora). The tool is FIPS-aware and applies fixes only after explicit approval.

```
vulnscan-ai [GLOBAL OPTIONS] <command> [COMMAND OPTIONS]
```

## Commands at a glance

| Command | Purpose |
|---|---|
| [`menu`](#menu) | Interactive menu covering every command (also the default with no command) |
| [`info`](#info) | Show host / FIPS / GPU / scanner / provider status |
| [`scan`](#scan) | Scan for vulnerabilities; save findings; optional report/export. `--compliance` runs a CIS/STIG/PCI-DSS benchmark instead |
| [`fix`](#fix) | Propose AI remediation and (with approval) apply it — transactional, with auto-rollback |
| [`rollback`](#rollback) | Restore a previously-applied transactional fix from its backup |
| [`audit`](#audit) | Show the append-only remediation audit log (applied fixes & rollbacks) |
| [`report`](#report) | Render a report/export from the last saved scan |
| [`providers`](#providers) | List AI providers and their readiness |
| [`setup`](#setup) | First-run wizard: choose an offline model or a cloud provider + API key |
| [`update-oval`](#update-oval) | Download the OpenSCAP OVAL feed for this distro |
| [`scheduled`](#scheduled) | Non-interactive scan + dated report (systemd timer/cron) |
| [`dashboard`](#dashboard) | Serve saved findings over an HTTPS login dashboard |
| [`news`](#news) | Show recent vulnerability advisories (CISA KEV, NVD, distro errata) |
| [`network`](#network) | Manage the `network` scanner's authorized-target allow-list (does not scan) |
| [`srcpatch`](#srcpatch) | Interim local fix for an open-source CVE with no vendor update (upstream patch, AI backport, container build, rollback) |
| [`netscaler`](#netscaler) | Mitigation planner for NetScaler CVEs that have no patch yet (SSH, AI proposal, rollback) |

---

## Global options

These go **before** the command.

| Option | Description |
|---|---|
| `-h`, `--help` | Show help (works after any command too) |
| `--version` | Print the version and exit |
| `--no-banner` | Suppress the startup banner (also via `VULNSCANAI_NO_BANNER`) |
| `--config CONFIG` | Path to a config JSON (overrides the default search) |
| `--state-dir STATE_DIR` | Override the state/cache directory |
| `--provider PROVIDER` | AI provider: `claude` \| `openai` \| `gemini` \| `kimi` \| `deepseek` \| `mistral` \| `local` |
| `--model MODEL` | Model id override (e.g. `claude-opus-5`, `llama3.2:1b`) |
| `--effort LEVEL` | Claude reasoning effort: `low` \| `medium` \| `high` \| `xhigh` \| `max`. Turns on adaptive thinking; other providers ignore it. |

```bash
vulnscan-ai --provider local --model llama3.2:1b fix
vulnscan-ai --config /etc/vulnscan-ai/config.json scan
# Claude, deeper-reasoning model, maximum reasoning effort for the hardest fixes
vulnscan-ai --provider claude --model claude-opus-5 --effort max fix --dry-run
```

### Severity values

Wherever `--min-severity` / `--fail-on` appear, use one of:
`low` < `moderate` < `important` < `critical` (`high`≡`important`, `medium`≡`moderate`).

---

## `menu`

Launch an interactive, menu-driven front-end so you don't have to remember flags.
It covers **every** command: scan (including the `network` scanner itself),
compliance, fix, rollback, audit, report, news, info, providers, dashboard,
`network` (manage authorized scan targets), `srcpatch` and `netscaler` (interim
fixes for CVEs without a vendor patch), scheduled, update-oval and setup.

```bash
vulnscan-ai menu     # explicit
vulnscan-ai          # same thing — with no command on a terminal, the menu opens
```

Navigate with the arrow keys and Enter (a highlighted arrow-key list); press `q`
or Esc to go back. On terminals without cursor support (dumb terminals, some SSH
sessions, `TERM=dumb`, or `VULNSCANAI_NO_CURSES=1`) it automatically falls back
to a plain numbered prompt. Each choice is turned into the ordinary command and
run, so behaviour is identical to typing it by hand. Piped/non-interactive runs
(no TTY) still print help instead of opening the menu, so scripts are unaffected.

No options.

---

## `info`

Show tool version, FIPS status, **GPU/CPU**, available scanners, and AI provider
readiness.

```bash
vulnscan-ai info
```
No options. Example output includes lines like:
`FIPS mode: disabled`, `GPU: none detected — local models run on CPU`,
`dnf available`, `oscap available`, `local ready`.

---

## `scan`

Detect vulnerabilities, de-duplicate, enrich from CVE feeds, print a table, and
save findings to `<state-dir>/findings.json`. This is the primary command.

```
vulnscan-ai scan [--scanner NAME]... [--min-severity SEV] [--no-enrich]
                 [--pdf PATH] [--json PATH] [--sarif PATH]
```

| Option | Description |
|---|---|
| `--scanner NAME` | Scanner to run; repeatable. `dnf` (RHSA/updateinfo), `oscap` (OpenSCAP/OVAL), `ssh` (sshd hardening), `systemd` (service sandboxing), `ports` (network exposure), `webroot` (exposed files in web document roots), `container` (Podman/Docker runtime hardening), `effective` (reboot/restart still pending after a patch), `fips` (FIPS-mode & crypto-policy posture), `network` (remote nmap exposure check against an authorized target allow-list). Default: from config (`dnf`). |
| `--all` | Run **every** available scanner (overrides `--scanner`). Unavailable ones are skipped. |

> **Scanning a subset never discards the rest.** A scan that covers fewer
> than every scanner (the configured default, or an explicit `--scanner`)
> keeps any previously-saved finding whose source wasn't part of *this* run
> — only `--all` (or a `--scanner` list that happens to cover every scanner)
> fully replaces the saved set. So e.g. `scan --scanner network` to check
> just remote exposure never wipes out yesterday's `dnf`/`oscap`/`ssh`
> findings from `findings.json`.

> **`systemd` scanner.** Wraps `systemd-analyze security`. Conservative by
> default: only `UNSAFE` units at/above exposure `9.0`, excluding un-hardenable/
> internal units (getty, emergency, `systemd-*`, …) and units that aren't
> enabled/active. Tune the floor with `VULNSCANAI_SYSTEMD_MIN_EXPOSURE` (e.g.
> `9.6` for only the worst, `0` for all UNSAFE). Fixes are systemd drop-ins
> applied transactionally (backup → write → `daemon-reload` → `systemd-analyze
> verify` → restart → rollback).

> **`ports` scanner.** Wraps `ss -tulpn`. Conservative: flags only sockets on a
> non-loopback address that are a plaintext/legacy protocol (telnet, ftp, tftp,
> rsh, vnc, X11, …) or a sensitive service that should not face the network
> (mysql, postgresql, redis, mongodb, memcached, elasticsearch, …). Expected
> public services (HTTP/HTTPS/SSH) are not flagged. The AI picks the fix
> (bind-to-localhost, firewall rule, or disable), transactional when it touches a
> config/service.

> **`webroot` scanner.** Finds files inside a web document root that a visitor
> could fetch over HTTP but should never be public: database dumps (`*.sql`,
> `*.sqlite`), env/config with secrets (`.env`, `wp-config.php`), version-control
> dirs (`.git/`), editor/backup leftovers (`*.bak`, `*~`), archives, private keys
> — plus world-writable files. Document roots are read from the server config
> (nginx `root`, Apache `DocumentRoot`, lighttpd `server.document-root`, LiteSpeed
> `docRoot`) and well-known defaults. Filesystem-only and conservative (server
> config may still deny a path — noted per finding); the AI proposes moving/
> deleting the file, a deny rule, or tighter permissions.

> **`container` scanner.** Inspects **running** Podman and Docker containers
> (`<runtime> ps` + `inspect`, read-only, no images pulled) and flags unsafe
> runtime settings, CIS-Docker style: `--privileged`, the runtime control socket
> or sensitive host paths (`/`, `/etc`, `/var/lib/containers`, …) bind-mounted,
> host network/PID/IPC namespaces, dangerous added capabilities (`SYS_ADMIN`,
> `SYS_MODULE`, `--cap-add ALL`, …), disabled seccomp/AppArmor/SELinux, and root
> as the container user. Conservative: benign mounts are ignored, read-only
> mounts downgraded a step, `--privileged` reported once. These are runtime
> findings, so the AI's fix is to **recreate the container** without the flag (no
> service to reload) — review before acting.

> **`effective` scanner.** A patch on disk is not a patch in RAM. It reports what
> the **running** system is still using: a host on an **older kernel** than the
> one installed (package scanners call the kernel patched the instant the RPM
> lands, but you keep executing the vulnerable one until you reboot — severity
> `important`), services still mapping a **deleted/replaced library**
> (`libssl` updated on disk but the process holds the old code — restart the
> service to load the fix), and a **kpatch live-patch installed but not active**
> (a `.ko` module staged under `/var/lib/kpatch/<kernel>/` for the running
> kernel, but no patch is enabled in `/sys/kernel/livepatch` — `kpatch.service`
> never loaded it, so the kernel fix isn't in effect — severity `important`, no
> reboot needed to fix it: `systemctl restart kpatch.service`). Suppressed when
> the kernel itself is already flagged outdated (the reboot fixes both at once).
> Pure stdlib via `/proc` + `/sys/kernel/livepatch` + `rpm`; when dnf-utils'
> `needs-restarting -r` is present it is used as the authoritative reboot verdict.
> The findings are informational posture (no auto-remediation — restart/reboot on
> your schedule), and `fix` **overwrites a package fix's `requires_reboot` with
> this ground truth** after applying, so the "reboot required" note is a fact.

> **`fips` scanner.** Audits whether the host's cryptography is genuinely
> hardened (the tool is FIPS-aware — this checks its own ground). It reads
> `/proc/sys/crypto/fips_enabled`, `/proc/cmdline` and the crypto-policies state
> files (plus `fips-mode-setup --check` when present) and reports only real gaps:
> the **half-enabled FIPS** trap (kernel in FIPS mode but the system crypto-policy
> is not — so OpenSSL/GnuTLS/OpenSSH still negotiate non-approved algorithms — or
> the reverse; `important`), an **inconsistent** state, a **weakened crypto-policy**
> (`LEGACY`, or a SHA-1-restoring sub-policy such as `DEFAULT:SHA1` — flagged on
> *any* host, `important`/`moderate`), and a **pending** policy change (configured
> ≠ applied — the crypto analogue of "a patch on disk is not a patch in RAM";
> `moderate`). A consistent non-FIPS host is a legitimate configuration and
> produces **no findings**. Set `"fips_required": true` in the config to treat a
> non-FIPS host as an `important` finding (for hosts that must be FIPS 140). Pure
> stdlib; fixes are guided (`fips-mode-setup --enable` + reboot, or
> `update-crypto-policies --set …`), not auto-applied.

> **`network` scanner.** The only scanner that inspects machines *other than*
> the one it runs on, so it stays genuinely unavailable — not just quiet —
> until you authorize at least one host/CIDR/hostname (IPv4 **and IPv6**,
> e.g. `2001:db8::/64`) you are **permitted to test**: `vulnscan-ai network
> --add ...` (see [`network`](#network) below), the setup wizard, or by hand
> via `"network_targets": [...]` in the config. There is no per-scan CLI
> override or env override — `scan` never takes a `--target` flag — only the
> persisted allow-list. It shells out to `nmap -sV` for host discovery, a
> scoped port scan and service/version detection (IPv6 targets run as a
> separate `-6` invocation, since nmap can't mix address families in one
> run), then flags the same plaintext/legacy-protocol and sensitive-service
> exposures as `ports` — the same risk model, observed remotely instead of
> via local `ss` — **plus** a fallback that catches a known-risky service
> fingerprinted on a *non-standard* port, gated on nmap reporting a real
> confirmed probe match (never its unconfirmed port-number guess). That
> fallback only has non-default ports to look at when
> `"network_scan_ports"` is widened past the default `"known"` (the fixed
> risky-port list) — `"top1000"` (nmap `--top-ports 1000`), `"all"`
> (`-p 1-65535`), or a literal `-p` spec (`vulnscan-ai network --ports ...`).
> Coverage isn't uniform: some services (`nfs`, `etcd`, `couchdb`,
> `rabbitmq-mgmt`) have no distinctive nmap fingerprint to classify by name
> at all, so a non-standard port only gets caught for them via the port
> number itself. Still **no** CVE/version matching on detected services
> (parked; too high a false-positive risk without more validation). Findings
> carry the remote host in `target` and are detection-only: since a fix must
> run on the flagged host, not this one, `fix` never proposes or executes
> commands for them — only human-readable steps. Optional dependency
> (`Recommends: nmap`); run it with `--scanner network` or `--all` (a no-op
> without configured targets). `Recommends:` only auto-installs nmap on a
> fresh `dnf install` — an *upgrade* of an already-installed vulnscan-ai does
> not retroactively pull in a newly added weak dependency. `vulnscan-ai info`
> flags this: if nmap is missing it offers to install it now via `dnf`
> (interactively, TTY only) or prints the command to run yourself.

> **Exploitation intel (CISA KEV + EPSS).** During enrichment, every finding's
> CVE is checked against the **CISA KEV** catalog (actively exploited in the
> wild) and the **EPSS** exploit-probability score. KEV findings are tagged
> `[KEV]`, sorted to the top, and raised to at least `important` so they can't
> hide below the severity floor; a high probability shows as `[EPSS xx%]`. This
> reuses the advisory feeds (see [`news`](#news)); disable with
> `"exploit_enrich": false` or `--no-enrich`.
| `--min-severity SEV` | Only keep findings at/above this severity. |
| `--no-enrich` | Skip Red Hat/NVD CVE-feed lookups (faster; fully offline). |
| `--pdf PATH` | Also write a PDF report. |
| `--json PATH` | Also write a JSON export. |
| `--sarif PATH` | Also write a SARIF 2.1.0 file (GitHub code scanning, DefectDojo). |
| `--ignore PATTERN` | Suppress findings matching id / CVE / advisory / package / title (glob, repeatable). Augments the configured baseline. |
| `--compliance PROFILE` | Run a **compliance benchmark** instead of a vulnerability scan (see below). Omit the value to use the configured profile (`compliance_profile`). |
| `--list-profiles` | List the compliance profiles this host's SCAP datastream offers, then exit. |
| `--compliance-datastream PATH` | Override the SCAP datastream (default: auto-detect for this distro). |

> **Compliance benchmarks (CIS / STIG / PCI-DSS / …).** `scan --compliance
> <profile>` evaluates the host against a hardening benchmark from the SCAP
> Security Guide (`oscap xccdf eval`) and reports a **compliance score** plus
> every failing rule, sorted by severity, with each rule's identifiers (CCE/CIS/
> STIG) and whether it ships an automated remediation (`FIX = auto`). It is a
> distinct mode — it does **not** run the vulnerability scanners, and it is not
> part of `--all` (an XCCDF audit is a minutes-long full-system evaluation).
> Results are saved to `<state-dir>/compliance.json` and shown on the dashboard's
> **Compliance** tab; `--pdf`/`--json` also apply (a `.sarif` path exports SARIF).
> The command exits `3` when any rule fails (for CI/timers). Requires `oscap` and
> the `scap-security-guide` package (`dnf install scap-security-guide`). Profile
> aliases: `cis-l1`, `cis-l2`, `cis-ws-l1`, `stig`, `pci-dss`, `hipaa`, `ospp`,
> `anssi-high`, … (or pass a full XCCDF profile id). Run `--list-profiles` to see
> exactly what your datastream offers.

> **Reducing false positives.** Several measures run automatically: the `oscap`
> scanner only reports real *patch* advisories (inventory/compliance definitions
> are dropped) with proper CVE ids + severity; the `ports` scanner suppresses
> ports that firewalld blocks; and findings that the `dnf` and `oscap` scanners
> both report (same advisory/CVE) are merged. **Already-patched**: a package
> finding whose fix is in the metadata but has no installable update per
> `dnf check-update` is dropped — this clears the common lingering-old-kernel
> noise where the scanners list historical kernel advisories that `dnf` reports
> as "Nothing to do" because the newest kernel is already installed (disable with
> `"patched_filter": false`). Use a **baseline** to silence
> accepted findings: set `"ignore": [...]` in the config, list patterns (one per
> line) in `~/.config/vulnscan-ai/ignore`, set `VULNSCANAI_IGNORE=a,b`, or pass
> `--ignore`. Patterns match a finding id, CVE, advisory, package, or title
> (globs allowed); the scan prints how many were suppressed.

### Scan examples

```bash
# Default scan: dnf + enrichment, prints table, saves findings
vulnscan-ai scan

# Only critical issues
vulnscan-ai scan --min-severity critical

# Use both detection backends
vulnscan-ai scan --scanner dnf --scanner oscap

# Run every available scanner at once
vulnscan-ai scan --all

# Fully offline scan (no CVE-feed calls)
vulnscan-ai scan --no-enrich

# Scan and produce all three artifacts at once
vulnscan-ai scan --pdf report.pdf --json findings.json --sarif findings.sarif

# Scan with OpenSCAP only, important+ severity, to a PDF
vulnscan-ai scan --scanner oscap --min-severity important --pdf oscap.pdf

# Point at a different state dir (keeps findings separate)
vulnscan-ai --state-dir /srv/scans/web01 scan --min-severity moderate

# List the compliance profiles this host offers
vulnscan-ai scan --list-profiles

# Run the CIS Level 1 benchmark, write a PDF for auditors
vulnscan-ai scan --compliance cis-l1 --pdf cis-l1.pdf

# DISA STIG evaluation, export SARIF for the pipeline
vulnscan-ai scan --compliance stig --sarif stig.sarif
```

> Tip: run [`update-oval`](#update-oval) once before using `--scanner oscap`.

---

## `fix`

Ask the AI provider to propose remediation for saved (or freshly scanned)
findings, then apply with approval. Proposed commands are screened against a
safety deny-list; nothing runs without confirmation unless `--yes`.

AI calls (`fix`, `scheduled`, the dashboard fix, `netscaler`, `srcpatch`) wait at least
120 s whatever `timeout` is set to (180 s for a `srcpatch` backport), since reasoning models
routinely need longer than the 30 s default. After planning, `fix` lists package CVEs that have **no vendor patch** (Red Hat:
*will not fix* / *fix deferred* / *out of support scope*, or *affected* with no
advisory or fixed version) and prints the matching
[`srcpatch`](#srcpatch) command for each. The same hint appears in the report and as a note
on the dashboard card (the dashboard never runs it; run the command on the host).

Commands run **without a shell** (no injection surface). Creating or replacing a
file (a systemd drop-in, a new config) is done **structurally**, not with a shell
redirect: the plan carries the file path + content and `fix` writes it safely and
snapshots it for rollback. A command that instead relies on shell features
(a redirect, pipe, `&&` chain or `$( )`) is **blocked** rather than silently
doing nothing — export the fix with `--export-script` / `--export-ansible` to run
it in a real shell.

**Transactional fixes.** When a plan touches a config file or service (it
declares `backup_paths`/`write_files`/`service`/`validate_cmd`), `fix` runs it
transactionally: it snapshots the file(s), applies the change (editing and/or
writing files), **validates the config before restarting** (e.g. `sshd -t`,
`systemd-analyze verify`), reloads the service and checks it stays active — and
**automatically restores the backup if any step fails** (a restored file, or a
newly-created one removed). Backups live under `<state-dir>/backups/<id>/`; undo
a successful fix later with [`rollback`](#rollback).

**Live progress.** While a fix is applied, each step is streamed as it runs —
the backup, every command, the validate step, the service reload and health
check — together with the command's own output, so you can watch exactly what it
does instead of staring at a frozen prompt. A rollback (if triggered) prints the
same way.

**Sanitised plans.** AI proposals are cleaned before they can run: an invalid
`restart_mode` is normalised, echoed schema placeholders and non-command
"verify" strings are dropped, a malformed `--advisory=` id is rewritten to the
finding's real advisory, and package-CVE fixes (`dnf`/`oscap`) cannot carry
unrelated config backups or service restarts (those belong to config scanners).
A `dnf update` that reports **"Nothing to do"** is shown as `[no-change]` (not a
false success), so you can tell when an advisory didn't actually apply.

**Offline catalog (no AI needed for package fixes).** Package/advisory findings
(`dnf`/`oscap`) are planned by a **deterministic offline catalog** — a scoped
`dnf update -y --advisory=<id>` (or `dnf update -y <package>`) built locally with
**no AI call and no network**. This makes package fixes reproducible (same
finding → same plan) and lets `fix` work **fully air-gapped**: a host with no AI
provider configured is no longer a dead end. The AI is reserved for
config/service findings (ssh/systemd/ports/webroot/container) that genuinely need
reasoning. Control it with:

- `--offline` — plan **only** from the catalog, never call a provider (air-gapped);
  config findings that need reasoning are reported as "no offline plan" and skipped.
- `--no-catalog` — disable the catalog and use the AI provider for every finding.
- config key `offline_catalog` (default `true`) — the same default, persistently.
  `--offline` overrides it on the command line.

Catalog plans are stamped `provider=catalog / model=offline` in the report and
[audit log](#audit), and export (`--export-script`/`--export-ansible`) renders
them like any other plan.

**SCAP-grounded config fixes (less AI hallucination, no training required).**
For config/service findings that DO go to the AI, `fix` looks up a
lexically-matching rule in the host's SCAP Security Guide (SSG) datastream —
the same one `scan --compliance` reads — and hands the model that rule's
peer-reviewed shell remediation script as an optional reference to adapt, not
copy verbatim. Matching is conservative (a cosine-similarity floor AND a
minimum number of shared tokens must both clear, so an unrelated rule sharing
one word with the finding is never used as "vetted guidance"). No
`scap-security-guide` installed, or no rule clears the threshold? Silent
no-op — behaviour is unchanged. Control it with:

- `--no-scap-grounding` — disable it for this run; use the finding's own
  details only.
- config key `scap_grounding` (default `true`).

```
vulnscan-ai fix [--scan] [--scanner NAME]... [--no-enrich]
                [--min-severity SEV] [--yes] [--dry-run] [--pdf PATH]
                [--export-script PATH] [--export-ansible PATH]
                [--offline | --no-catalog] [--no-scap-grounding]
```

| Option | Description |
|---|---|
| `--scan` | Scan first instead of using the last saved findings. |
| `--scanner NAME` | Scanner(s) to use when `--scan` is given (repeatable). |
| `--all` | With `--scan`: run every available scanner. |
| `--no-enrich` | Skip CVE-feed enrichment when `--scan` is given. |
| `--min-severity SEV` | Only act on findings at/above this severity. |
| `--yes` | Auto-approve every (screened) fix — non-interactive. |
| `--dry-run` | Produce the plan but execute nothing. |
| `--pdf PATH` | Write a PDF report after fixing. |
| `--export-script PATH` | Write a ready-to-run **bash** fix script (with backup/validate/rollback) and **do not apply**. |
| `--export-ansible PATH` | Write an **Ansible playbook** of the fixes and **do not apply**. |
| `--ignore PATTERN` | With `--scan`: suppress matching findings (glob, repeatable). |
| `--offline` | Plan fixes from the deterministic offline catalog only; never call an AI provider (air-gapped). Mutually exclusive with `--no-catalog`. |
| `--no-catalog` | Disable the offline catalog; use the AI provider for every finding. |
| `--no-scap-grounding` | Disable grounding AI prompts with matching SCAP Security Guide hardening-rule snippets. |

Interactive prompt per finding: `[y]es / [n]o / [i]gnore / [a]ll / [q]uit`.
**`[i]gnore`** accepts the finding as expected and writes it to the persistent
baseline (`~/.config/vulnscan-ai/ignore`), so it won't be reported again — handy
for hardening findings you've reviewed and accepted (e.g. SSH password auth on a
LAN-only host). To accept a whole class at once instead, use a glob:
`--ignore "SSH*"` or add `SSH*` to the baseline file.

### Fix examples

```bash
# Interactive: review the last scan's findings and approve fixes one by one
vulnscan-ai fix

# Scan + fix in one step, plan only (safe preview), write a PDF plan
vulnscan-ai fix --scan --dry-run --pdf plan.pdf

# Only fix critical issues, approve each
vulnscan-ai fix --min-severity critical

# Non-interactive (CI/automation): apply every screened fix
vulnscan-ai fix --yes

# Offline AI (local model), dry-run
vulnscan-ai --provider local --model llama3.2:1b fix --dry-run

# Use Claude's deeper-reasoning model for higher-quality plans
vulnscan-ai --provider claude --model claude-opus-5 fix --min-severity important

# Don't apply — generate a bash script and an Ansible playbook to review/run later
vulnscan-ai fix --export-script fix.sh --export-ansible fix.yml
```

---

## `rollback`

Restore a previously-applied **transactional** fix from the backup `fix` stored.
Useful if a change applied cleanly but you later want to revert it.

```
vulnscan-ai rollback [--list] [ID]
```

| Option | Description |
|---|---|
| `--list` | List fixes that have a stored backup (with their finding id and state). |
| `ID` | Finding id (from `--list`) to roll back. |

```bash
vulnscan-ai rollback --list      # see what can be restored
vulnscan-ai rollback 0a43d0c46dc7
```

Restoring re-applies the service so its runtime state matches the restored config.

---

## `audit`

Show the **append-only remediation audit log**. Every fix that is actually
applied — and every rollback — is recorded, whether it came from the CLI `fix`
command or the web dashboard's **Apply fix** button. Each event is one JSON line
in `<state-dir>/audit.log` (mode `0600`) capturing the UTC timestamp, source
(`cli`/`dashboard`), actor, finding, result (`applied`/`failed`/`rolled-back`),
the AI provider/model that generated the plan, and the commands that ran.
Dry-run previews change nothing and are **not** logged.

The log lives independently of `findings.json`, so a re-scan never overwrites
your remediation history — it's the record of who changed what, when, and from
where.

```
vulnscan-ai audit [--limit N] [--json]
```

| Option | Description |
|---|---|
| `--limit N` | Show the most recent `N` events (default `50`; `0` = all). |
| `--json` | Emit the raw events as JSON (for piping into `jq`, SIEM ingest, etc.). |

```bash
vulnscan-ai audit                 # recent applied fixes & rollbacks
vulnscan-ai audit --limit 0 --json | jq '.[] | select(.source=="dashboard")'
```

---

## `report`

Render a report or machine-readable export from the **last saved scan**. The
format is chosen by the output file extension.

```
vulnscan-ai report -o PATH [--min-severity SEV]
```

| Option | Description |
|---|---|
| `-o`, `--output PATH` | Output file. Extension picks the format: `.pdf`, `.html`, `.json`, `.sarif`. Default `vulnscan-ai-report.pdf`. |
| `--min-severity SEV` | Only include findings at/above this severity. |

### Report examples

```bash
vulnscan-ai report -o latest.pdf
vulnscan-ai report -o findings.sarif --min-severity important
vulnscan-ai report -o findings.json
vulnscan-ai report -o report.html        # HTML instead of PDF
```

> PDF always produces a real PDF: `reportlab` if installed, otherwise a built-in
> dependency-free writer.

---

## `providers`

List AI providers, their default model, the API-key env var, and whether each is
ready (key present, or local server reachable).

```bash
vulnscan-ai providers
vulnscan-ai providers --verify   # also live-check each configured model id
```
`local` shows `ready` when an Ollama server answers.

`--verify` queries each **configured** provider's (key present, or local
server reachable) own list-models endpoint and reports whether the model it
would actually use still exists there — the model it would use for the
active provider (`--provider`/`VULNSCANAI_PROVIDER`, with any `--model`/
config override), and each other provider's own default otherwise. Vendor
model ids rotate over time; this catches a since-retired id before it fails
mid-`fix` with a cryptic API error. Unconfigured providers are skipped, not
failed.

Provider keys (set in the environment):

| Provider | Env var | Notes |
|---|---|---|
| `claude` | `ANTHROPIC_API_KEY` | default |
| `openai` | `OPENAI_API_KEY` | `OPENAI_BASE_URL` optional |
| `gemini` | `GEMINI_API_KEY` | |
| `kimi` | `MOONSHOT_API_KEY` | `MOONSHOT_BASE_URL` optional; use `https://api.moonshot.ai/v1` for platform.kimi.ai accounts |
| `deepseek` | `DEEPSEEK_API_KEY` | DeepSeek V4.1 Flash; `DEEPSEEK_BASE_URL` optional |
| `mistral` | `MISTRAL_API_KEY` | Mistral Small 4; `MISTRAL_BASE_URL` optional |
| `local` | (none) | `OLLAMA_HOST`, `OLLAMA_MODEL`, `OLLAMA_TIMEOUT` (e.g. StarCoder 2) |

---

## `setup`

Interactive first-run wizard. Choose how the AI remediation step gets its model:

- **Local, offline (Ollama)** — detects GPU/RAM, lists offline models sized to
  your host, can install Ollama, downloads your pick, and saves it as the
  default provider/model. No API key; nothing leaves the host.
- **Cloud provider + API key** — pick `claude` / `openai` / `gemini` / `kimi` /
  `deepseek` / `mistral`; it prompts for the key (hidden input) and stores it in
  the per-user config (mode 0600). The model is chosen from a **menu of known
  ids** for that provider (with a *custom* option and a *default* fallback), so a
  typo'd id can't slip through; for Claude it also asks for the reasoning effort.

It then offers to set up email notifications, then authorized network-scan
targets for the `network` scanner (skipped by default — most hosts never
touch this). Also runs automatically on the first interactive use.

**Re-run `setup` any time to switch backend, provider or model.** If a key for
the chosen cloud provider is already saved, it offers to **reuse it** — so you
can change just the model without pasting the key again. Choosing the local
backend takes effect immediately (the choice is saved up front), even if the
model download is deferred or you're offline and the model is already present.

```bash
vulnscan-ai setup
vulnscan-ai setup --update      # skip the wizard, refresh the local models
```

| Option | Meaning |
| --- | --- |
| `--update` | Skip the wizard and re-pull every Ollama model already downloaded |

Suppress the auto-prompt with `VULNSCANAI_NO_SETUP=1`.

**`--update` — keeping a local model current.** Ollama never refreshes a model
on its own: once pulled it runs whatever sits on disk forever. `--update`
re-pulls each downloaded model, which fetches only the changed layers, and then
reports per model whether the tag actually moved. It **cannot cross
generations** — `qwen2.5` → `qwen3` is a different model, not a newer version of
the same one — so it also lists any model that is no longer on the curated
recommendation list and points you at `vulnscan-ai setup` to switch. `info`
reports the same thing under the AI-providers block.

> An API key is **not** a Claude Pro / ChatGPT Plus subscription — create a
> developer key (with billing) at the provider's console. A real `*_API_KEY`
> env var always takes precedence over a key stored by the wizard.

---

## `update-oval`

Detect the distro and download/stage the OpenSCAP OVAL CVE feed under
`<state-dir>/oval/`, enabling the `oscap` scanner.

```bash
vulnscan-ai update-oval
vulnscan-ai scan --scanner dnf --scanner oscap   # then scan with it
```
No options.

> **Auto-refresh.** You normally don't need to run this by hand: when a scan uses
> the `oscap` scanner and the staged feed is missing or older than
> `oval_max_age_days` (default **7**), it is downloaded automatically before the
> scan. This is TTL-gated (not a per-scan download), fail-soft (a failed refresh
> falls back to the existing feed), and skipped when offline (`--no-enrich`) or
> when `oval_auto_update` is `false` — set that on air-gapped hosts and stage the
> feed manually with this command.

---

## `scheduled`

Non-interactive scan + dated report, for the systemd timer or cron. **Never
applies fixes.** Rotates old reports and can signal severity via exit code.

```
vulnscan-ai scheduled [--scanner NAME]... [--no-enrich] [--min-severity SEV]
                      [--plan] [--html] [--keep N] [--fail-on SEVERITY]
```

| Option | Description |
|---|---|
| `--scanner NAME` | Scanner(s) to run (repeatable). |
| `--all` | Run every available scanner (overrides `--scanner`). |
| `--no-enrich` | Skip CVE-feed enrichment. |
| `--min-severity SEV` | Only keep findings at/above this severity. |
| `--plan` | Embed AI remediation proposals in the report (no execution). |
| `--html` | Write an HTML report instead of PDF. |
| `--keep N` | Retain only the newest N reports (default 30). |
| `--fail-on SEVERITY` | Exit `3` if any finding is at/above this severity. |

Reports are written to `<reports-dir>` (default `<state-dir>/reports/`) as
`vulnscan-<host>-<timestamp>.<ext>`.

### Scheduled examples

```bash
# What the timer runs by default
vulnscan-ai scheduled --keep 30

# Add offline AI proposals to each report
vulnscan-ai --provider local scheduled --plan

# Alert in monitoring: non-zero exit when important+ is present
vulnscan-ai scheduled --fail-on important   # exit 3 if any >= important

# Enable the daily timer (installed by the RPM)
sudo systemctl enable --now vulnscan-ai.timer
```

---

## `dashboard`

Serve the saved findings over a small HTTPS web UI behind a login. stdlib only,
self-signed certificate on first run, a single admin account.

```
vulnscan-ai dashboard [--port N] [--bind ADDR]
vulnscan-ai dashboard --set-password [--user NAME]
vulnscan-ai dashboard --allow IP/CIDR ... | --deny IP/CIDR ... | --list
vulnscan-ai dashboard --enable-fix | --disable-fix
```

| Option | Description |
|---|---|
| `--set-password` | Prompt for and store the admin password (PBKDF2-SHA256), then exit. |
| `--user NAME` | Admin username (default `admin`). |
| `--allow IP/CIDR` | Permit a network client besides localhost (repeatable), then exit. |
| `--deny IP/CIDR` | Remove a permitted client (repeatable), then exit. |
| `--list` | Show user / port / bind / allow-list / apply-fix state, then exit. |
| `--enable-fix` | Allow applying fixes from the dashboard UI (`dashboard_allow_fix=true`), then exit. **Grants web-UI users root-equivalent remediation power.** |
| `--disable-fix` | Disable applying fixes from the dashboard UI (preview only), then exit. |
| `--port N` | Listen port (default `65101`). |
| `--bind ADDR` | Bind address (default `127.0.0.1`; auto `0.0.0.0` when an allow-list is set). |

Refuses to start until a password is set. Binds to localhost only unless an
allow-list opens it to specific network clients; loopback is always allowed.
Also serves `GET /api/findings.json` (authenticated). Run it as a service with
`systemctl enable --now vulnscan-ai-dashboard`.

**Summary tiles.** The overview shows total and per-severity counts, plus an
**actively-exploited (CISA KEV)** tile and an **EPSS ≥50%** tile whenever a
finding matches — the highest-priority signals up front.

**Actions in the UI.** A **Scan now** button runs every available scanner (like
`scan --all`, not just the configured default) in the background; per-finding
**Preview fix** shows the AI's proposed plan (dry-run, no execution). **Apply fix** runs the fix transactionally on the host and is **off
by default** — run `vulnscan-ai dashboard --enable-fix` (or set
`"dashboard_allow_fix": true` in the config, or use the interactive menu's *Web
dashboard → Enable applying fixes* entry) to make the Apply button appear (login
+ allow-list still apply). `--disable-fix` turns it back off; `--list` shows the
current state. Enabling it grants anyone who can log into the dashboard
root-equivalent remediation power, so keep the password strong and the allow-list
tight. Every fix applied from the dashboard is written to the
[`audit`](#audit) log (with the login user as the actor).

**Advisories tab.** A second tab shows recent vulnerability [news](#news) (CISA
KEV, NVD, distro errata), refreshed in the background and cached so it works
offline. Advisories whose CVE matches your last scan are flagged **on this host**.

```bash
sudo vulnscan-ai dashboard --set-password
ssh -L 65101:localhost:65101 host    # then browse https://localhost:65101/
```

---

## `news`

Show recent vulnerability advisories aggregated from public feeds. The same
feeds also enrich `scan` findings (see the exploitation-intel note under
[`scan`](#scan)).

```
vulnscan-ai news [--source kev|nvd|distro] [--refresh] [--limit N]
```

| Option | Description |
|---|---|
| `--source NAME` | Show only one feed: `kev` (CISA Known Exploited), `nvd` (recent NVD CVEs), or `distro` (the host distribution's errata). |
| `--refresh` | Fetch fresh data instead of the on-disk cache. |
| `--limit N` | Maximum advisories to show (default 30). |

Sources (all stdlib HTTP over FIPS-hardened TLS; URLs are fixed, never
user-supplied):

- **CISA KEV** — Known Exploited Vulnerabilities (actively exploited in the wild).
- **NVD** — recently published CVEs (NIST NVD API 2.0).
- **distro errata** — the host distribution's own advisories: AlmaLinux, Rocky
  Linux (RESF/Apollo) and Oracle Linux (ELSA), selected automatically.

Advisories are cached under `<state-dir>/news-cache.json` so the command (and the
dashboard tab) work offline. Items whose CVE matches the last scan are tagged
`[on-host]`; actively-exploited ones carry `[KEV]` and a high `[EPSS xx%]` score.
Configure with `news_enabled`, `news_sources`, `news_refresh_hours`.

---

## `network`

Manage the [`network` scanner](#scan)'s authorized-target allow-list. This
command only edits `network_targets`/`network_scan_ports` — it **never
scans**; run the scan itself with `vulnscan-ai scan --scanner network`.

```
vulnscan-ai network [--add HOST/CIDR]... [--remove HOST/CIDR]...
                    [--list] [--ports SPEC]
```

| Option | Description |
|---|---|
| `--add HOST/CIDR` | Authorize a target you may nmap-scan (repeatable), then exit. IPv4/IPv6 address, CIDR, or hostname. |
| `--remove HOST/CIDR` | Remove a target (repeatable), then exit. |
| `--list` | Show configured targets and settings, then exit. |
| `--ports SPEC` | Port-scan breadth: `known` (default, the fixed risky-port list) \| `top1000` \| `all` \| a literal nmap `-p` spec (e.g. `22,2222,8080-8090`), then exit. |

A bare `vulnscan-ai network` (no options) shows the same state as `--list`.

```bash
# Authorize a lab subnet and a single IPv6 host
vulnscan-ai network --add 10.0.0.0/24 --add 2001:db8::5

# Remove one, list what remains
vulnscan-ai network --remove 10.0.0.0/24
vulnscan-ai network --list

# Widen the port scan so the service-name fallback has non-standard ports
# to actually look at (slower, noisier — not the default)
vulnscan-ai network --ports top1000
```

> Only add hosts/networks you are **explicitly authorized** to test with
> nmap. There is no per-scan `--target` override on `scan` itself — this
> command is the only way to change what gets probed.

---

## `netscaler`

For a NetScaler (Citrix ADC / Gateway) CVE with **no installable patch yet**, the
AI reads the vendor advisory text plus the appliance's **redacted** running
configuration and proposes a *configuration mitigation* with an inverse command
for every step. You then choose **[1]** do it yourself (exported `apply.batch` +
`rollback.batch`), **[2]** let vulnscan-ai apply it with automatic rollback, or
**[3]** skip.

```
vulnscan-ai netscaler [--add HOST]... [--remove HOST]... [--set-user USER] [--set-key PATH]
vulnscan-ai netscaler --host HOST --check
vulnscan-ai netscaler --host HOST --cve CVE-YYYY-NNNN [--advisory-file FILE] [--dry-run]
vulnscan-ai netscaler --runs | --rollback RUN_ID
```

| Option | Description |
|---|---|
| `--add HOST` / `--remove HOST` | Authorize / remove an appliance in the `netscaler_targets` allow-list (repeatable), then exit. |
| `--set-user USER` / `--set-key PATH` | SSH user (default `nsroot`) / private key path, then exit. |
| `--host HOST` | Appliance to work on. Must be in `netscaler_targets`. |
| `--check` | Read-only probe: version + HA role over SSH. Run this first — it proves SSH reaches the NetScaler CLI. |
| `--cve CVE-ID` | The vulnerability to mitigate. |
| `--advisory-file FILE` | Vendor bulletin text (e.g. the Citrix CTX article) to ground the AI; the public NVD description is added automatically (only the CVE id leaves the host). |
| `--dry-run` | Run every read-only step, execute no change. |
| `--runs` / `--rollback RUN_ID` | List recorded runs / undo an applied mitigation. |

**Safety.** SSH key/agent auth only (no password stored or passed), strict host
key checking, allow-listed hosts only (re-checked before every apply). Nothing
reaches an external AI provider without your explicit consent per run, and
passwords/keys/secrets are redacted first (IPs and object names are not). Every
proposed command is screened against an allow-list of config verbs (`set`,
`unset`, `enable`, `disable`, `add`, `rm`, `bind`, `unbind`); `shell`, `reboot`,
`save`, users/system/HA/cluster/network objects are refused. A plan without a
1:1 inverse command cannot be auto-applied. **Firmware is never upgraded** — if
the advisory has no config mitigation you get a manual plan only. Apply order:
running config saved locally → appliance backup (`create system backup`) → apply
(running config only) → health check (vservers UP must not drop) → on failure the
inverse commands run → only after a clean check `save ns config`. On an HA pair
only the primary is touched. Runs live in `<state-dir>/netscaler/<run-id>/`.

> The CLI/output formats are assumed, not yet verified on a real appliance. Run
> `--check` and `--dry-run` first.

Mitigations may only touch an allow-list of object types (responder/rewrite,
cs/lb vserver…, vpn/aaa/ssl vserver & profile, `ns feature`, services); everything
else (users, system, HA/cluster, network, ACL/PBR, authentication, certificates)
is refused. A plan that screening blocked is shown but never exported or applied.
A failed health check **or verification command** rolls back and never saves; a
run left `failed` (e.g. save failed) or `unsaved` can be retried with `--rollback`.

---

## `srcpatch`

For an **installed open-source package** whose CVE has no vendor update yet.
It finds the upstream fix (commit links in the CVE's NVD references, or
`--patch-url` / `--patch-file`), fetches the **exact source RPM** of the installed
build (signature-checked), unpacks it in a **podman container**, and checks
whether the upstream patch applies cleanly with no fuzz. If it does, the AI is
not needed; if not, the AI **backports** it to this source version (it never
writes a fix from scratch — with no upstream patch there is nothing to install).
You then choose **[1]** do it yourself (patch exported), **[2]** build in the
container and install with rollback, or **[3]** skip.

```
vulnscan-ai srcpatch --package NAME --cve CVE-YYYY-NNNN [--patch-url URL]... [--patch-file F]
                     [--advisory-file F] [--dry-run]
vulnscan-ai srcpatch --runs | --rollback RUN_ID
```

| Option | Description |
|---|---|
| `--package NAME` | Installed package to patch (any subpackage of the source RPM). |
| `--cve CVE-ID` | The vulnerability. |
| `--patch-url URL` | https URL of the upstream fix (repeatable). Default: commit links (GitHub/GitLab) from NVD. |
| `--patch-file FILE` | Local upstream patch file. |
| `--advisory-file FILE` | Advisory text to ground the AI backport. |
| `--dry-run` | Build, but stop before installing. |
| `--runs` / `--rollback RUN_ID` | List runs / reinstall the saved original RPMs. |

**Safety.** The diff is screened (no absolute/`..` paths, binaries, symlinks,
renames, spec files; only files from the upstream patch). Source code reaches an
external AI only after explicit consent. The build runs in the container
(`srcpatch_image`, default `almalinux:<major>`), never on the host, with the
installed package's dist tag so the result sorts *above* the installed build
(release gets `.vulnscan1`) and *below* any later vendor build, which supersedes
it automatically. Before installing, the exact original RPMs of **every**
installed subpackage are saved and signature-checked; without them, or if the
build does not cover all subpackages, nothing is installed. A failed install or
`--rollback` is `dnf downgrade` from those files. `kernel`, `glibc`, `systemd`,
`rpm`/`dnf`, bootloader and SELinux policy are never rebuilt; on a FIPS host
crypto packages (openssl, gnutls, nss, libgcrypt, …) are export-only.

> The build first proves that `%prep` really applies the patch (a spec can carry a
> `Patch:` line that nothing applies) and aborts otherwise. A run left `failed` or
> `built` (interrupted install) can be retried with `--rollback`; only the packages
> that actually differ from the originals are downgraded.
>
> A successful build does **not** prove the CVE is fixed — only the package's own
> `%check` ran. The result is locally patched and unsupported by the vendor.
> Run state is kept in `<state-dir>/srcpatch/<run-id>/`.

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | No findings to act on / a step failed (e.g. OVAL download) |
| `2` | AI provider error (e.g. key missing / model unreachable) |
| `3` | `scheduled --fail-on` threshold met (findings at/above severity) |
| `130` | Interrupted (Ctrl-C) |

## Configuration precedence

Highest wins: **command-line flags** → **environment** (`VULNSCANAI_*`,
provider keys) → **user config** (`~/.config/vulnscan-ai/config.json`) →
**system config** (`/etc/vulnscan-ai/config.json`) → built-in defaults.
