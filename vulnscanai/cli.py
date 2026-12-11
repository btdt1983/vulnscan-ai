# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 techhack
"""Command line interface for vulnscan-ai."""

from __future__ import annotations

import argparse
import datetime
import glob
import os
import re
import socket
import subprocess  # nosec B404 -- only used to offer an explicit, confirmed `dnf install nmap`
import sys
from typing import Dict, List, Optional

from . import __version__, export_fix, remediation
from .ai import (AI_BACKPORT_TIMEOUT, PROVIDERS, ProviderError, ai_timeout,
                 get_provider)
from .config import Config
from .fips import status_line
from .branding import print_banner
from .models import (
    ComplianceReport, Finding, apply_exploit_priority, apply_ignores,
    apply_patched_states, apply_service_states, apply_vendor_states,
    compliance_to_json, dedup_cross_scanner, diff_findings, findings_from_json,
    findings_to_json, merge_findings, severity_rank,
)
from .report import write_compliance_report, write_report
from .scanners import (
    SCANNERS, ComplianceScanner, ExploitEnricher, NvdEnricher,
    PatchedStateEnricher, ServiceStateEnricher, detect_distro, download_oval,
    is_oval_stale, oval_age_days,
)
from .scanners.base import have


# --------------------------------------------------------------------------- #
# small terminal helpers
# --------------------------------------------------------------------------- #
def _eprint(*a, **k):
    print(*a, file=sys.stderr, **k)


def _now() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S %Z").strip()


def _hostname() -> str:
    return socket.gethostname()


_SEV_TAG = {
    "critical": "CRIT", "important": "IMPT", "high": "HIGH",
    "moderate": "MOD", "medium": "MED", "low": "LOW", "unknown": "UNK",
}
_SEV_ANSI = {
    "critical": "\033[1;31m", "important": "\033[31m", "high": "\033[31m",
    "moderate": "\033[33m", "medium": "\033[33m", "low": "\033[32m",
    "unknown": "\033[2m",
}
_RESET = "\033[0m"
# Order severities for the summary line (highest first).
_SEV_ORDER = ["critical", "important", "high", "moderate", "medium", "low", "unknown"]


def _use_color() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _severity_summary(findings: List[Finding], color: bool = False) -> str:
    """A 'CRIT 3   IMPT 11   LOW 2' tally, in severity order, optionally coloured."""
    counts: Dict[str, int] = {}
    for f in findings:
        counts[(f.severity or "unknown").lower()] = \
            counts.get((f.severity or "unknown").lower(), 0) + 1
    parts = []
    for sev in _SEV_ORDER:
        n = counts.get(sev)
        if not n:
            continue
        seg = f"{_SEV_TAG.get(sev, 'UNK')} {n}"
        if color:
            seg = _SEV_ANSI.get(sev, "") + seg + _RESET
        parts.append(seg)
    return "   ".join(parts)


def _print_findings(findings: List[Finding]) -> None:
    if not findings:
        print("No vulnerabilities found.")
        return
    # Actively-exploited (CISA KEV) findings float to the very top.
    findings = sorted(findings, key=lambda f: (-int(f.exploited),
                                               -severity_rank(f.severity),
                                               -(f.cvss_score or 0)))
    color = _use_color()
    print(f"{'SEV':<5} {'CVSS':<5} {'PACKAGE / ISSUE':<45} {'ADVISORY':<14} CVEs")
    print("-" * 90)
    for f in findings:
        sev = (f.severity or "unknown").lower()
        cell = f"{_SEV_TAG.get(sev, 'UNK'):<5}"        # pad first, colour after
        if color:
            cell = _SEV_ANSI.get(sev, "") + cell + _RESET
        cvss = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "-"
        # Package findings show the package; config findings (ssh, systemd, ...)
        # have no package, so fall back to the title.
        subject = (f.package or f.title or "-")[:44]
        adv = (f.advisory or "-")[:13]
        cves = ", ".join(f.cve_ids[:3]) + ("…" if len(f.cve_ids) > 3 else "")
        flags = ""
        if f.exploited:
            tag = "[KEV]"
            flags += " " + ((_SEV_ANSI["critical"] + tag + _RESET) if color else tag)
        if f.epss is not None and f.epss >= 0.5:
            flags += f" [EPSS {f.epss:.0%}]"
        print(f"{cell} {cvss:<5} {subject:<45} {adv:<14} {cves}{flags}")
    print("-" * 90)
    summary = _severity_summary(findings, color)
    print(f"{len(findings)} finding(s)" + (f":   {summary}" if summary else "."))


def _filter_severity(findings: List[Finding], minimum: str) -> List[Finding]:
    floor = severity_rank(minimum)
    return [f for f in findings if severity_rank(f.severity) >= floor]


def _select_scanners(args, cfg: Config) -> List[str]:
    """Which scanners to run: --all (every registered one) wins, else the
    explicit --scanner flags, else the configured default."""
    if getattr(args, "all", False):
        return list(SCANNERS)
    return args.scanner or cfg.scanners


# --------------------------------------------------------------------------- #
# scanning
# --------------------------------------------------------------------------- #
def _maybe_refresh_oval(cfg: Config) -> None:
    """Auto-refresh the OVAL feed before an oscap scan when it is stale.

    TTL-gated (oval_max_age_days) so it isn't a per-scan download, network-backed
    and fully fail-soft: if the refresh fails, the existing feed (if any) is used
    and the scan continues. Skipped entirely on air-gapped hosts via the
    oval_auto_update toggle or --no-enrich.
    """
    from .scanners.base import have
    if not have("oscap"):
        return                       # nothing will consume the feed
    max_age = int(getattr(cfg, "oval_max_age_days", 7) or 7)
    if not is_oval_stale(cfg, max_age):
        return
    age = oval_age_days(cfg)
    why = "not staged yet" if age is None else f"{age:.0f} days old (> {max_age})"
    _eprint(f"  > OVAL feed {why}; auto-refreshing (this can be tens of MB)...")
    try:
        download_oval(cfg, timeout=ai_timeout(cfg.timeout, AI_BACKPORT_TIMEOUT))
    except Exception as exc:  # noqa: BLE001
        _eprint(f"  - OVAL auto-update failed ({exc}); using the existing feed "
                f"if present (run 'vulnscan-ai update-oval' to stage one)")


def do_scan(cfg: Config, scanners: List[str], enrich: bool,
            extra_ignores: Optional[List[str]] = None) -> List[Finding]:
    findings: List[Finding] = []
    # Keep the oscap OVAL feed current automatically (TTL-gated, fail-soft).
    if ("oscap" in scanners and enrich
            and getattr(cfg, "oval_auto_update", True)):
        _maybe_refresh_oval(cfg)
    for name in scanners:
        if name == NvdEnricher.name:
            # 'nvd' is an enrichment source, not a detection scanner; it runs
            # automatically below when enrich is on. Tolerate it in the list.
            continue
        cls = SCANNERS.get(name)
        if cls is None:
            _eprint(f"  ! unknown scanner '{name}', skipping")
            continue
        scanner = cls(cfg)
        if not scanner.available():
            _eprint(f"  - {name}: not available on this host, skipping")
            continue
        _eprint(f"  > running {name} scanner...")
        try:
            produced = scanner.scan()
            _eprint(f"    {name}: {len(produced)} finding(s)")
            findings.extend(produced)
        except Exception as exc:  # noqa: BLE001
            _eprint(f"    ! {name} failed: {exc}")
    findings = merge_findings(findings)
    findings = dedup_cross_scanner(findings)
    patterns = list(cfg.ignore) + list(extra_ignores or [])
    if patterns:
        findings, suppressed = apply_ignores(findings, patterns)
        if suppressed:
            _eprint(f"  - {suppressed} finding(s) suppressed by baseline")
    if enrich and findings:
        _eprint(f"  > enriching {len(findings)} finding(s) from CVE feeds...")
        try:
            NvdEnricher(cfg).enrich(findings)
            if cfg.vendor_state_filter:
                findings, dropped = apply_vendor_states(findings)
                if dropped:
                    _eprint(f"  - {dropped} finding(s) dropped "
                            f"(Red Hat: not affected)")
        except Exception as exc:  # noqa: BLE001
            _eprint(f"  ! CVE enrichment failed (findings kept): {exc}")
    # Already-patched: drop package findings dnf can no longer act on (a fix
    # exists in the metadata but no installable update — the common lingering-
    # old-kernel case). Local dnf query; runs regardless of network enrichment.
    if getattr(cfg, "patched_filter", True) and findings:
        enricher = PatchedStateEnricher(cfg)
        if enricher.available():
            enricher.enrich(findings)
            findings, patched = apply_patched_states(findings)
            if patched:
                _eprint(f"  - {patched} finding(s) dropped "
                        f"(already patched — no installable update)")
    # Runtime exposure: downgrade findings whose daemon is stopped and disabled.
    # Local-only (rpm + systemctl), so it runs regardless of network enrichment.
    if cfg.service_state_filter and findings:
        enricher = ServiceStateEnricher(cfg)
        if enricher.available():
            enricher.enrich(findings)
            findings, downgraded = apply_service_states(findings)
            if downgraded:
                _eprint(f"  - {downgraded} finding(s) downgraded "
                        f"(service inactive/disabled)")
    # Exploitation intel: flag CISA-KEV (actively exploited) findings + EPSS.
    # Runs last so an exploited CVE outranks a dormant-service downgrade.
    if enrich and cfg.exploit_enrich and findings:
        ex = ExploitEnricher(cfg)
        if ex.available():
            _eprint("  > checking exploitation intel (CISA KEV, EPSS)...")
            try:
                ex.enrich(findings)
                findings, raised = apply_exploit_priority(findings)
                kev = sum(1 for f in findings if f.exploited)
                if kev:
                    _eprint(f"  ! {kev} finding(s) actively exploited (CISA "
                            f"KEV){f'; {raised} raised to important' if raised else ''}")
            except Exception as exc:  # noqa: BLE001
                _eprint(f"  ! exploit-intel enrichment failed (findings kept): "
                        f"{exc}")
    return findings


def _save_findings(cfg: Config, findings: List[Finding]) -> None:
    cfg.ensure_state_dir()
    with open(cfg.findings_path, "w", encoding="utf-8") as fh:
        fh.write(findings_to_json(findings))
    os.chmod(cfg.findings_path, 0o600)


def _merge_with_previous(cfg: Config, findings: List[Finding],
                         scanners: List[str],
                         previous: Optional[List[Finding]] = None) -> List[Finding]:
    """Before a scan's results overwrite the saved findings, keep any
    PREVIOUSLY saved finding whose source wasn't part of THIS run.

    A scan that only covers a subset of scanners -- the configured default,
    an explicit --scanner, or the dashboard's background scan -- must not
    silently erase a prior broader scan's results for every other scanner.
    (Concretely: probing the `network` scanner alone, a legitimate narrow
    check, used to wipe out real dnf/oscap/ssh findings from the last full
    scan, since saving was always a full overwrite.) `--all` (or any run
    that covers every registered scanner) is unaffected -- there is nothing
    to carry over.
    """
    if set(scanners) >= set(SCANNERS):
        return findings
    if previous is None:
        previous = (_load_findings_silent(cfg)
                    if os.path.isfile(cfg.findings_path) else [])
    carried = [f for f in previous if f.source not in scanners]
    if not carried:
        return findings
    _eprint(f"  i {len(carried)} finding(s) from a scanner not run this time "
            f"carried over unchanged from the last saved scan")
    return dedup_cross_scanner(merge_findings(findings + carried))


def _load_findings(cfg: Config) -> List[Finding]:
    if not os.path.isfile(cfg.findings_path):
        _eprint(f"No saved findings at {cfg.findings_path}. Run 'scan' first.")
        return []
    try:
        with open(cfg.findings_path, "r", encoding="utf-8") as fh:
            return findings_from_json(fh.read())
    except (OSError, ValueError) as exc:
        _eprint(f"Could not read findings ({cfg.findings_path}): {exc}. "
                f"Re-run 'scan' to rebuild it.")
        return []


def _load_findings_silent(cfg: Config) -> List[Finding]:
    """Load the previously-saved findings, or [] if none/unreadable (no output)."""
    try:
        with open(cfg.findings_path, "r", encoding="utf-8") as fh:
            return findings_from_json(fh.read())
    except (OSError, ValueError):
        return []


def _print_diff(added: List[Finding], resolved: List[Finding]) -> None:
    """Show drift relative to the previous scan."""
    if not added and not resolved:
        print("No change since the last scan.")
        return
    parts = []
    if added:
        parts.append(f"{len(added)} new")
    if resolved:
        parts.append(f"{len(resolved)} resolved")
    print("Since last scan: " + ", ".join(parts))
    for f in added[:10]:
        print(f"  + [{f.severity}] {(f.package or f.title)[:60]}")
    if len(added) > 10:
        print(f"  + ... and {len(added) - 10} more new")
    for f in resolved[:10]:
        print(f"  - resolved: {(f.package or f.title)[:60]}")
    if len(resolved) > 10:
        print(f"  - ... and {len(resolved) - 10} more resolved")


def _network_hint(scanner) -> None:
    """`info`'s sub-hint for the `network` scanner: explain why it's
    unavailable, and offer to install nmap now (interactively, via dnf) when
    that's the only missing piece."""
    targets = scanner._targets()
    nmap_present = have("nmap")
    if not targets:
        print("             network_targets is empty -- authorize hosts/CIDRs "
              "you are permitted to test with:")
        print("               vulnscan-ai network --add 10.0.0.0/24")
    if nmap_present:
        return
    print("             nmap is not installed (optional; Recommends: nmap)")
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("             install with:  dnf install -y nmap")
        return
    try:
        ans = input("             Install nmap now via dnf? [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if ans not in ("y", "yes"):
        print("             skipped. Install later with:  dnf install -y nmap")
        return
    rc = subprocess.run(["dnf", "install", "-y", "nmap"], check=False).returncode
    if rc == 0 and have("nmap"):
        print("             nmap installed.")
    else:
        print("             install failed; run manually:  dnf install -y nmap")


# --------------------------------------------------------------------------- #
# command handlers
# --------------------------------------------------------------------------- #
def cmd_info(cfg: Config, args) -> int:
    from .hardware import compute_budget_gb
    print(f"vulnscan-ai {__version__}")
    print(status_line())
    budget = compute_budget_gb()
    gpu = budget["gpu"]
    if gpu["present"]:
        vram = f", {gpu['vram_gb']:.0f} GB VRAM" if gpu["vram_gb"] else ""
        print(f"GPU: {gpu['name']}{vram} ({gpu['kind']}) — local models "
              f"run accelerated")
    else:
        print("GPU: none detected — local models run on CPU")
    print("\nScanners:")
    for name, cls in SCANNERS.items():
        scanner = cls(cfg)
        avail = "available" if scanner.available() else "unavailable"
        print(f"  {name:<8} {avail}")
        if name == "network" and not scanner.available():
            _network_hint(scanner)
    comp = ComplianceScanner(cfg)
    if comp.available():
        ds = os.path.basename(comp.datastream)
        print(f"  compliance  available (scan --compliance; {ds})")
    else:
        print("  compliance  unavailable (needs oscap + scap-security-guide)")
    print("\nAI providers (configured = API key/endpoint present):")
    for name, cls in PROVIDERS.items():
        inst = cls()
        flag = "ready" if inst.available() else "needs config"
        key = cls.api_key_env or "(no key)"
        print(f"  {name:<8} {flag:<12} model={inst.default_model} env={key}")
    _local_model_hint(cfg)
    print(f"\nState dir: {cfg.state_dir}")
    return 0


def _local_model_hint(cfg: Config) -> None:
    """Report the local model's real state under the provider list.

    Ollama never self-updates, so a model pulled once silently stays on that
    generation forever — nothing else in the tool would ever say so.
    """
    from . import wizard as W
    from .ai.local import LocalProvider

    selected = getattr(cfg, "provider", "") == "local"
    model = getattr(cfg, "model", "") if selected else ""
    prov = LocalProvider(model=model or None)
    if not prov.available():
        return                      # no Ollama server answering; nothing to say
    installed = W.installed_models()
    if selected:
        # The provider row above prints the class default, which is not
        # necessarily the model this host actually runs.
        state = ("downloaded" if prov.model in installed
                 else f"NOT downloaded — run: ollama pull {prov.model}")
        print(f"           local model in use: {prov.model} ({state})")
    stale = W.off_curated_list(installed)
    if stale:
        print(f"           downloaded but off the recommended list: "
              f"{', '.join(sorted(stale))}")
        print("           refresh a moved tag with 'vulnscan-ai setup --update'; "
              "switch generation with 'vulnscan-ai setup'")


# --------------------------------------------------------------------------- #
# compliance benchmark
# --------------------------------------------------------------------------- #
def _score_color(score: float) -> str:
    if score >= 90:
        return _SEV_ANSI["low"]        # green
    if score >= 70:
        return _SEV_ANSI["moderate"]   # amber
    return _SEV_ANSI["critical"]       # red


def _print_compliance(report: ComplianceReport) -> None:
    color = _use_color()
    score = report.score
    scored = f"{score:.1f}%"
    if color:
        scored = _score_color(score) + scored + _RESET
    print(f"\nCompliance: {report.profile_title or report.profile}")
    print(f"Datastream: {report.datastream}")
    print(f"Score: {scored}   "
          f"pass {report.pass_count}   fail {report.fail_count}   "
          f"error {report.error_count}   n/a {report.na_count}")
    fails = report.fails
    if not fails:
        print("\nNo failing rules. ✔")
        return
    print(f"\n{'SEV':<5} {'FIX':<4} RULE")
    print("-" * 90)
    for r in fails:
        sev = (r.severity or "unknown").lower()
        cell = f"{_SEV_TAG.get(sev, 'UNK'):<5}"
        if color:
            cell = _SEV_ANSI.get(sev, "") + cell + _RESET
        fix = "auto" if r.fix_available else "-"
        print(f"{cell} {fix:<4} {r.title[:78]}")
    print("-" * 90)
    print(f"{len(fails)} failing rule(s). "
          f"'auto' = a remediation ships with the rule.")


def _list_profiles(scanner: ComplianceScanner) -> int:
    if not scanner.available():
        _eprint("No SCAP datastream found. Install 'scap-security-guide' "
                "(dnf install scap-security-guide) and ensure 'oscap' is present.")
        return 2
    profiles = scanner.list_profiles()
    if not profiles:
        _eprint(f"No profiles found in {scanner.datastream}.")
        return 2
    print(f"Profiles in {os.path.basename(scanner.datastream)}:\n")
    for pid, title in profiles:
        suffix = pid.rsplit("_profile_", 1)[-1]
        print(f"  {suffix:<24} {title}")
    print("\nUse:  vulnscan-ai scan --compliance <profile>")
    return 0


def cmd_compliance(cfg: Config, args) -> int:
    """Run (or list) a compliance benchmark. Invoked from cmd_scan when
    --compliance/--list-profiles is given; short-circuits the vuln scan."""
    datastream = getattr(args, "compliance_datastream", None) \
        or cfg.compliance_datastream
    if datastream:
        cfg.compliance_datastream = datastream
    scanner = ComplianceScanner(cfg)
    if getattr(args, "list_profiles", False):
        return _list_profiles(scanner)
    if not scanner.available():
        _eprint("No SCAP datastream found. Install 'scap-security-guide' "
                "(dnf install scap-security-guide) and ensure 'oscap' is present.")
        return 2
    requested = args.compliance or cfg.compliance_profile
    profile_id = scanner.resolve(requested)
    if not profile_id:
        _eprint(f"Unknown compliance profile '{requested}'. "
                f"Run 'vulnscan-ai scan --list-profiles' to see the options.")
        return 2
    title = dict(scanner.list_profiles()).get(profile_id, "")
    print(f"Evaluating {title or profile_id} on {_hostname()} ...")
    print("(a full XCCDF audit — this can take a few minutes)")
    report = scanner.evaluate(profile_id, profile_title=title,
                              hostname=_hostname(), generated=_now(),
                              timeout=max(cfg.timeout, 1800))
    if report is None:
        _eprint("oscap produced no results (evaluation failed). "
                "Try 'oscap xccdf eval' manually to see the error.")
        return 2
    cfg.ensure_state_dir()
    with open(cfg.compliance_path, "w", encoding="utf-8") as fh:
        fh.write(compliance_to_json(report))
    os.chmod(cfg.compliance_path, 0o600)
    _print_compliance(report)
    print(f"\nSaved to {cfg.compliance_path}")
    for target in (getattr(args, "pdf", None), getattr(args, "json", None),
                   getattr(args, "sarif", None)):
        if target:
            out = write_compliance_report(report, target)
            print(f"Wrote {out}")
    # Exit 3 when the host has failing rules of at least the severity floor, so
    # CI/timers can gate on it (mirrors scheduled --fail-on semantics).
    return 3 if report.fail_count else 0


def cmd_scan(cfg: Config, args) -> int:
    # Compliance benchmark is a distinct mode; it short-circuits the vuln scan.
    if getattr(args, "list_profiles", False) or \
            getattr(args, "compliance", None) is not None:
        return cmd_compliance(cfg, args)
    scanners = _select_scanners(args, cfg)
    print(f"Scanning {_hostname()} ...")
    had_prev = os.path.isfile(cfg.findings_path)
    previous = _load_findings_silent(cfg) if had_prev else []
    findings = do_scan(cfg, scanners, enrich=not args.no_enrich and cfg.enrich,
                       extra_ignores=args.ignore)
    findings = _filter_severity(findings, args.min_severity or cfg.min_severity)
    findings = _merge_with_previous(cfg, findings, scanners, previous=previous)
    _save_findings(cfg, findings)
    print()
    _print_findings(findings)
    if had_prev:
        added, resolved = diff_findings(previous, findings)
        _print_diff(added, resolved)
    print(f"\nSaved to {cfg.findings_path}")
    for target in (args.pdf, args.json, args.sarif):
        if target:
            out = write_report(findings, target, _hostname(), _now())
            print(f"Wrote {out}")
    return 0


def _approve(finding: Finding, auto: bool) -> str:
    """Prompt the operator. Returns 'yes' | 'no' | 'all' | 'quit'."""
    rem = finding.remediation
    print("\n" + "=" * 70)
    print(f"[{finding.severity.upper()}] {finding.title}")
    if finding.cve_ids:
        print(f"CVEs: {', '.join(finding.cve_ids)}")
    if rem:
        print(f"Plan: {rem.summary}  (risk={rem.risk}, "
              f"confidence={rem.confidence:.0%}, "
              f"reboot={'yes' if rem.requires_reboot else 'no'})")
        if rem.backup_paths or rem.service or rem.validate_cmd:
            print("    [transactional] backup -> apply -> validate -> "
                  f"{rem.restart_mode or 'none'} -> rollback on failure")
            if rem.backup_paths:
                print(f"      backup:   {', '.join(rem.backup_paths)}")
            if rem.validate_cmd:
                print(f"      validate: {rem.validate_cmd}")
            if rem.service:
                print(f"      service:  systemctl {rem.restart_mode} {rem.service}")
        for c in rem.commands:
            blocked = remediation.screen_command(c)
            mark = "  [BLOCKED]" if blocked else ""
            print(f"    $ {c}{mark}")
        for s in rem.config_changes:
            print(f"    • {s}")
    if auto:
        return "yes"
    try:
        ans = input("Apply this fix? [y]es / [n]o / [i]gnore / [a]ll / [q]uit: "
                    ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return "quit"
    return {"y": "yes", "a": "all", "q": "quit", "i": "ignore"}.get(ans, "no")


def _baseline_ignore(finding: Finding) -> str:
    """Persist a finding to the baseline so future scans suppress it.

    Appends a readable comment plus the finding's stable id to
    ~/.config/vulnscan-ai/ignore (the file Config.load reads). Returns its path.
    """
    path = os.path.expanduser("~/.config/vulnscan-ai/ignore")
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y-%m-%d")
    title = (finding.title or finding.id).replace("\n", " ")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(f"# {title}  (ignored {stamp})\n{finding.id}\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def _print_step(r: dict) -> None:
    """Stream one apply step (command + its output) to the operator, live."""
    status = str(r.get("status", "?"))
    print(f"    [{status}] {r.get('command', '')}", flush=True)
    detail = str(r.get("detail") or "").strip()
    # Skip the noise lines; show real command output / errors / block reasons.
    if detail and detail != "not executed":
        for line in detail.splitlines():
            print(f"        {line}", flush=True)


def _print_no_patch_hints(findings) -> None:
    """Point at `srcpatch` for package CVEs the vendor has no update for."""
    from .models import no_patch_hint
    hints = [(f, h) for f in findings for h in [no_patch_hint(f)] if h]
    if not hints:
        return
    print(f"\n{len(hints)} finding(s) have NO vendor patch (dnf cannot fix them). "
          f"Interim option for open-source packages:")
    for f, h in hints[:10]:
        print(f"  {f.package}  {f.cve_ids[0]}\n      {h}")
    if len(hints) > 10:
        print(f"  ... and {len(hints) - 10} more")


def cmd_fix(cfg: Config, args) -> int:
    if args.scan:
        print(f"Scanning {_hostname()} ...")
        scanners = _select_scanners(args, cfg)
        findings = do_scan(cfg, scanners,
                           enrich=not args.no_enrich and cfg.enrich,
                           extra_ignores=getattr(args, "ignore", None))
        findings = _merge_with_previous(cfg, findings, scanners)
    else:
        findings = _load_findings(cfg)
        # The saved findings may predate a patch (or this filter): re-check so we
        # don't ask the AI to "fix" — or no-op apply — advisories the host has
        # already resolved (the lingering-old-kernel case).
        if getattr(cfg, "patched_filter", True) and findings:
            enricher = PatchedStateEnricher(cfg)
            if enricher.available():
                enricher.enrich(findings)
                findings, patched = apply_patched_states(findings)
                if patched:
                    _eprint(f"  - {patched} already-patched finding(s) skipped "
                            f"(no installable update)")
    if not findings:
        print("Nothing to fix — no actionable findings "
              "(run 'scan' first, or check --min-severity/the baseline).")
        return 1
    findings = _filter_severity(findings, args.min_severity or cfg.min_severity)

    provider = get_provider(args.provider or cfg.provider, args.model or cfg.model,
                            timeout=ai_timeout(cfg.timeout),
                            effort=cfg.claude_effort)
    # The offline catalog builds a deterministic dnf plan for package/advisory
    # findings with no AI call, so a missing provider is no longer a dead end:
    # fall back to the catalog. --offline forces catalog-only (never call the
    # AI); --no-catalog disables it (AI for everything).
    offline = bool(getattr(args, "offline", False)) or not provider.available()
    # --offline is an explicit request for the deterministic catalog and must
    # override config: force it on regardless of cfg.offline_catalog. The flags
    # are mutually exclusive, so --offline implies --no-catalog is not set.
    use_catalog = (bool(getattr(args, "offline", False))
                   or (getattr(cfg, "offline_catalog", True)
                       and not getattr(args, "no_catalog", False)))
    if not use_catalog and not provider.available():
        _eprint(f"Provider '{provider.name}' is not configured "
                f"(missing {provider.api_key_env or 'endpoint'}) and the offline "
                f"catalog is disabled (--no-catalog) — nothing can plan a fix.")
        return 2

    n = len(findings)
    if not use_catalog:
        # --no-catalog (or offline_catalog=false) with a provider available:
        # every finding goes to the AI.
        print(f"Planning fixes: offline catalog disabled — "
              f"{provider.name}/{provider.model} for all {n} finding(s)...")
    elif offline:
        if getattr(args, "offline", False) and provider.available():
            reason = f"--offline set; {provider.name} available but not used"
        elif not provider.available():
            reason = ("no AI provider configured — package/advisory fixes are "
                      "deterministic; config fixes need a provider")
        else:
            reason = "offline"
        print(f"Planning fixes from the offline catalog only ({reason}) "
              f"for {n} finding(s)...")
    else:
        print(f"Planning fixes: offline catalog for package/advisory findings, "
              f"{provider.name}/{provider.model} for the rest ({n} finding(s))...")

    def progress(i, total, f):
        _eprint(f"  [{i}/{total}] {f.package or f.primary_cve or f.title}")

    ground = (getattr(cfg, "scap_grounding", True)
             and not getattr(args, "no_scap_grounding", False))
    remediation.propose_all(provider, findings, on_progress=progress,
                            offline=offline, use_catalog=use_catalog,
                            ground=ground,
                            datastream=getattr(cfg, "compliance_datastream", None))
    _print_no_patch_hints(findings)

    # Surface AI failures up front. A failed proposal used to show only an opaque
    # "(AI proposal failed)" per finding, hiding the real reason (e.g. "credit
    # balance is too low", an invalid key, or a bad model id). Print the distinct
    # reasons, and if EVERY proposal failed it is systemic — stop rather than
    # marching the operator through empty approval prompts.
    failed = [f for f in findings
              if f.remediation and f.remediation.summary == remediation.PROPOSAL_FAILED]
    if failed:
        reasons = list(dict.fromkeys(f.remediation.explanation or "unknown error"
                                     for f in failed))
        _eprint(f"\n  ! {len(failed)}/{len(findings)} AI proposal(s) failed:")
        for r in reasons:
            _eprint(f"      - {r}")
        if len(failed) == len(findings):
            _eprint(f"  All proposals failed via {provider.name}/{provider.model} — "
                    f"this looks systemic (provider credits, API key, or model id). "
                    f"Nothing to apply.")
            _save_findings(cfg, findings)
            return 2

    # Findings the offline catalog could not plan (a config fix with no provider,
    # or a finding with no advisory/version). They carry no commands, are skipped
    # in the apply loop below, and are surfaced here so the operator knows why.
    from . import catalog
    unplanned = [f for f in findings
                 if f.remediation and f.remediation.summary == catalog.NO_PLAN]
    if unplanned:
        reasons = list(dict.fromkeys(f.remediation.explanation or "unknown"
                                     for f in unplanned))
        _eprint(f"\n  i {len(unplanned)}/{len(findings)} finding(s) have no offline "
                f"plan and are skipped:")
        for r in reasons:
            _eprint(f"      - {r}")
        actionable = [f for f in findings if f.remediation
                      and (f.remediation.commands or f.remediation.write_files)]
        if not actionable:
            _eprint("  No finding has an applicable offline fix. Nothing to apply.")
            _save_findings(cfg, findings)
            return 2

    # Export-only mode: write a bash script and/or Ansible playbook, do not apply.
    if args.export_script or args.export_ansible:
        if args.export_script:
            with open(args.export_script, "w", encoding="utf-8") as fh:
                fh.write(export_fix.to_bash_script(findings))
            # The user explicitly asked for a runnable fix script; 0755 is the point.
            os.chmod(args.export_script, 0o755)  # nosec B103
            print(f"Wrote bash script: {args.export_script}")
        if args.export_ansible:
            with open(args.export_ansible, "w", encoding="utf-8") as fh:
                fh.write(export_fix.to_ansible_playbook(findings))
            print(f"Wrote Ansible playbook: {args.export_ansible}")
        _save_findings(cfg, findings)
        return 0

    dry = args.dry_run or cfg.dry_run
    auto = args.yes or cfg.auto_approve
    applied = 0
    rolled = 0
    approve_all = auto
    ignored_ids: set = set()
    for f in findings:
        # Skip findings with no actionable plan (a failed AI proposal or an
        # offline no-plan finding): they were surfaced above, and applying an
        # empty plan would falsely report success.
        rem = f.remediation
        if rem is None or (not rem.commands and not rem.write_files):
            continue
        decision = "all" if approve_all else _approve(f, auto=False)
        if decision == "quit":
            print("Aborted by operator.")
            break
        if decision == "all":
            approve_all = True
            decision = "yes"
        if decision == "ignore":
            path = _baseline_ignore(f)
            ignored_ids.add(f.id)
            print(f"  ignored — won't be reported again (baseline: {path})")
            continue
        if decision != "yes":
            print("  skipped.")
            continue
        print(f"  {'(dry-run) ' if dry else ''}Applying ...")
        ok = remediation.apply(f, dry_run=dry, state_dir=cfg.state_dir,
                               on_step=_print_step)
        if not dry:
            from . import audit
            audit.record(cfg, f, event="apply", source="cli")
        applied += 1 if ok else 0
        if f.remediation and f.remediation.rolled_back:
            rolled += 1
            print("    ROLLED BACK — change reverted, service left healthy.")

    # Drop just-ignored findings so the saved set (and the dashboard) reflect it
    # immediately, not only on the next scan.
    if ignored_ids:
        findings = [f for f in findings if f.id not in ignored_ids]
    _save_findings(cfg, findings)
    print(f"\n{'(dry-run) ' if dry else ''}Processed; "
          f"{applied} fix(es) applied successfully"
          f"{f', {rolled} rolled back' if rolled else ''}"
          f"{f', {len(ignored_ids)} ignored' if ignored_ids else ''}.")
    reboot = [f for f in findings if f.remediation and f.remediation.applied
              and f.remediation.requires_reboot]
    if reboot:
        print(f"NOTE: {len(reboot)} applied fix(es) require a reboot to take effect.")
    if args.pdf:
        out = write_report(findings, args.pdf, _hostname(), _now())
        print(f"Report written to {out}")
    return 0


def cmd_rollback(cfg: Config, args) -> int:
    findings = _load_findings(cfg)
    if not findings:
        print("No findings to roll back.")
        return 1
    restorable = [f for f in findings
                  if f.remediation and f.remediation.backup_dir]
    if args.list or not args.id:
        if not restorable:
            print("No restorable fixes (none have a stored backup).")
            return 0
        print("Restorable fixes (backup available):")
        for f in restorable:
            rem = f.remediation
            state = "rolled-back" if rem.rolled_back else (
                "applied" if rem.applied else "pending")
            print(f"  {f.id}  [{state}]  {f.title}")
            print(f"        backup: {rem.backup_dir}")
        if not args.id:
            print("\nRun 'vulnscan-ai rollback <id>' to restore one.")
        return 0
    target = next((f for f in findings if f.id == args.id), None)
    if target is None or not (target.remediation and target.remediation.backup_dir):
        _eprint(f"No restorable fix with id {args.id!r}.")
        return 1
    print(f"Rolling back {args.id}: {target.title}")
    ok = remediation.restore_backup(target)
    from . import audit
    audit.record(cfg, target, event="rollback", source="cli")
    for r in (target.remediation.apply_results if target.remediation else []):
        print(f"    [{r['status']}] {r['command']}")
    _save_findings(cfg, findings)
    print("Rollback complete." if ok else "Rollback failed.")
    return 0 if ok else 1


def cmd_audit(cfg: Config, args) -> int:
    """Show the append-only remediation audit log (applied fixes + rollbacks)."""
    import json
    from . import audit
    events = audit.read(cfg, limit=args.limit)
    if args.json:
        print(json.dumps(events, indent=2))
        return 0
    if not events:
        print(f"No audit events yet ({audit.audit_log_path(cfg)}).")
        print("Fixes applied via 'fix' or the dashboard are recorded here.")
        return 0
    color = _use_color()
    print(f"Remediation audit log ({audit.audit_log_path(cfg)}):\n")
    print(f"{'WHEN (UTC)':<20} {'SOURCE':<9} {'ACTOR':<12} {'RESULT':<11} FINDING")
    for e in events:
        result = str(e.get("result", "?"))
        tag = f"{result:<11}"
        if color:
            ansi = {"applied": "\033[32m", "rolled-back": "\033[33m",
                    "failed": "\033[31m"}.get(result, "")
            if ansi:
                tag = ansi + tag + _RESET
        title = str(e.get("title", ""))
        if len(title) > 44:
            title = title[:43] + "…"
        print(f"{str(e.get('ts','')):<20} {str(e.get('source','')):<9} "
              f"{str(e.get('actor',''))[:12]:<12} {tag} "
              f"{e.get('finding_id','')}  {title}")
    return 0


def cmd_report(cfg: Config, args) -> int:
    findings = _load_findings(cfg)
    if not findings:
        print("No findings to report.")
        return 1
    findings = _filter_severity(findings, args.min_severity or cfg.min_severity)
    out = write_report(findings, args.output, _hostname(), _now())
    print(f"Report written to {out}")
    return 0


def _rotate_reports(reports_dir: str, keep: int) -> int:
    """Keep only the newest `keep` generated reports. Returns count removed."""
    if keep <= 0:
        return 0
    pattern = os.path.join(reports_dir, "vulnscan-*.*")
    files = [p for p in glob.glob(pattern)
             if p.endswith((".pdf", ".html"))]
    files.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    removed = 0
    for old in files[keep:]:
        try:
            os.remove(old)
            removed += 1
        except OSError:
            pass
    return removed


def cmd_scheduled(cfg: Config, args) -> int:
    """Non-interactive scan + dated report, for the systemd timer/cron.

    This NEVER applies fixes. With --plan it asks the AI for remediation
    proposals and embeds them in the report (still no execution).
    """
    host = _hostname()
    print(f"[{_now()}] scheduled scan on {host}")
    scanners = _select_scanners(args, cfg)
    previous = _load_findings_silent(cfg)
    findings = do_scan(cfg, scanners, enrich=not args.no_enrich and cfg.enrich)
    findings = _filter_severity(findings, args.min_severity or cfg.min_severity)
    findings = _merge_with_previous(cfg, findings, scanners, previous=previous)
    added, resolved = diff_findings(previous, findings)
    _save_findings(cfg, findings)
    print(f"  drift: {len(added)} new, {len(resolved)} resolved since last scan")

    if args.plan and findings:
        provider = get_provider(args.provider or cfg.provider,
                                args.model or cfg.model,
                                timeout=ai_timeout(cfg.timeout),
                                effort=cfg.claude_effort)
        use_catalog = getattr(cfg, "offline_catalog", True)
        ground = getattr(cfg, "scap_grounding", True)
        datastream = getattr(cfg, "compliance_datastream", None)
        if provider.available():
            print(f"  generating remediation plan via {provider.name}/{provider.model} "
                  f"(offline catalog for package fixes)")
            remediation.propose_all(provider, findings, use_catalog=use_catalog,
                                    ground=ground, datastream=datastream)
        elif use_catalog:
            print("  generating deterministic offline remediation plan "
                  "(no provider; package/advisory fixes only)")
            remediation.propose_all(provider, findings, offline=True, use_catalog=True)
        else:
            _eprint(f"  --plan requested but provider '{provider.name}' is not "
                    f"configured and the offline catalog is disabled; "
                    f"writing scan-only report")

    reports_dir = cfg.ensure_reports_dir()
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", host)
    ext = "html" if args.html else "pdf"
    out = os.path.join(reports_dir, f"vulnscan-{safe_host}-{stamp}.{ext}")
    written = write_report(findings, out, host, _now())
    try:
        os.chmod(written, 0o640)
    except OSError:
        pass
    print(f"  {len(findings)} finding(s); report: {written}")

    removed = _rotate_reports(reports_dir, args.keep)
    if removed:
        print(f"  rotated out {removed} old report(s)")

    # Email summary (only when configured and there is something worth sending).
    if cfg.notify_email:
        from .notify import send_scan_email
        sent, info = send_scan_email(cfg, findings, added, resolved, host, _now())
        print(f"  email: {info}")

    # Optional non-zero exit so monitoring can alert on severe findings.
    if args.fail_on:
        floor = severity_rank(args.fail_on)
        hits = [f for f in findings if severity_rank(f.severity) >= floor]
        if hits:
            print(f"  {len(hits)} finding(s) at or above '{args.fail_on}'")
            return 3
    return 0


def cmd_update_oval(cfg: Config, args) -> int:
    distro_id, major = detect_distro()
    print(f"Detected distribution: {distro_id} {major}")
    print("Downloading OVAL security feed (this can be tens of MB)...")
    try:
        path = download_oval(cfg, timeout=ai_timeout(cfg.timeout, AI_BACKPORT_TIMEOUT))
    except RuntimeError as exc:
        _eprint(str(exc))
        return 1
    size = os.path.getsize(path)
    print(f"Staged OVAL feed: {path} ({size // 1024} KiB)")
    oscap_ok = SCANNERS["oscap"](cfg).available()
    if oscap_ok:
        print("OpenSCAP is now usable: vulnscan-ai scan --scanner oscap")
    else:
        print("Note: install 'openscap-scanner' to use this feed "
              "(dnf install openscap-scanner).")
    return 0


def cmd_setup(cfg: Config, args) -> int:
    from .wizard import run_setup, update_models
    if getattr(args, "update", False):
        return update_models()
    return run_setup(cfg, force=True)


def cmd_dashboard(cfg: Config, args) -> int:
    from . import dashboard as D
    if args.set_password:
        import getpass
        try:
            pw = getpass.getpass("New dashboard password: ")
            pw2 = getpass.getpass("Repeat password: ")
        except (EOFError, KeyboardInterrupt):
            print()
            return 1
        if not pw or pw != pw2:
            _eprint("Passwords are empty or do not match.")
            return 1
        user = args.user or cfg.dashboard_user
        path = cfg.write_user_config({"dashboard_password_hash": D.hash_password(pw),
                                      "dashboard_user": user})
        print(f"Dashboard password set for user '{user}'. Saved to {path}")
        return 0
    if args.allow or args.deny:
        allow = list(cfg.dashboard_allow)
        for ip in (args.allow or []):
            if not D.valid_allow_entry(ip):
                _eprint(f"  ! invalid IP/CIDR, skipping: {ip}")
            elif ip not in allow:
                allow.append(ip)
        for ip in (args.deny or []):
            if ip in allow:
                allow.remove(ip)
        path = cfg.write_user_config({"dashboard_allow": allow})
        print(f"Allowed network clients: {allow or '(localhost only)'}")
        print(f"Saved to {path}")
        return 0
    if args.enable_fix or args.disable_fix:
        enable = bool(args.enable_fix)
        path = cfg.write_user_config({"dashboard_allow_fix": enable})
        if enable:
            print("Apply-fix from the dashboard is now ENABLED.")
            print("WARNING: anyone who can log into the dashboard can now run "
                  "privileged remediation (system/config changes) from the web "
                  "UI. Keep the login password strong and the allow-list tight.")
        else:
            print("Apply-fix from the dashboard is now DISABLED (preview only).")
        print(f"Saved to {path}")
        return 0
    if args.list:
        pw = "set" if cfg.dashboard_password_hash else "NOT set (run --set-password)"
        print(f"user:     {cfg.dashboard_user}")
        print(f"password: {pw}")
        print(f"port:     {cfg.dashboard_port}")
        print(f"bind:     {cfg.dashboard_bind}  (auto 0.0.0.0 when an allow-list is set)")
        print(f"allow:    {cfg.dashboard_allow or '(localhost only)'}")
        print(f"apply-fix: {'enabled' if cfg.dashboard_allow_fix else 'off (preview only)'}")
        return 0
    try:
        return D.serve(cfg, port=args.port, bind=args.bind)
    except D.DashboardError as exc:
        _eprint(str(exc))
        return 1
    except OSError as exc:
        _eprint(f"dashboard failed to start: {exc}")
        return 1


def cmd_network(cfg: Config, args) -> int:
    """Manage the `network` scanner's authorized-target allow-list. This
    subcommand only edits `network_targets`/`network_scan_ports` -- it never
    scans (that's `scan --scanner network`, or the menu's Network-scan
    entry)."""
    from .scanners.network import valid_target
    if args.add or args.remove:
        targets = list(cfg.network_targets)
        for t in (args.add or []):
            t = t.strip()
            if not valid_target(t):
                _eprint(f"  ! invalid host/CIDR/hostname, skipping: {t}")
            elif t not in targets:
                targets.append(t)
        for t in (args.remove or []):
            t = t.strip()
            if t in targets:
                targets.remove(t)
        path = cfg.write_user_config({"network_targets": targets})
        print(f"Authorized network_targets: {targets or '(none)'}")
        print("Only scan hosts/networks you are explicitly authorized to test.")
        print(f"Saved to {path}")
        return 0
    if args.ports:
        path = cfg.write_user_config({"network_scan_ports": args.ports})
        print(f"network_scan_ports set to: {args.ports}")
        print(f"Saved to {path}")
        return 0
    targets = list(cfg.network_targets)
    print(f"network_targets:      {targets or '(none configured)'}")
    print(f"network_scan_ports:   {getattr(cfg, 'network_scan_ports', 'known')}")
    print(f"network_scan_timeout: {cfg.network_scan_timeout}s")
    print("Run the scan itself with:  vulnscan-ai scan --scanner network")
    return 0


def _ns_advisory_text(cfg, cve: str, path: Optional[str]) -> str:
    """Advisory grounding: an operator-supplied file (vendor bulletin text) plus
    the public NVD description, best-effort. Only the CVE id leaves the host."""
    parts: List[str] = []
    if path:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            parts.append(fh.read(60000))
    try:
        from . import http
        headers = {"apiKey": cfg.nvd_api_key} if cfg.nvd_api_key else {}
        data = http.get_json(f"{cfg.nvd_api}?cveId={cve}", headers=headers,
                             timeout=cfg.timeout)
        for v in (data.get("vulnerabilities") or [])[:1]:
            for d in (v.get("cve", {}).get("descriptions") or []):
                if d.get("lang") == "en":
                    parts.append("NVD: " + str(d.get("value", "")))
                    break
    except Exception as exc:  # noqa: BLE001 -- NVD is optional grounding
        _eprint(f"  ! NVD description unavailable ({exc}); using supplied text only")
    return "\n\n".join(parts)


def _ns_print_plan(plan) -> None:
    print(f"\n  CVE        : {plan.cve}   host: {plan.host}")
    print(f"  Fix type   : {plan.fix_type}   (risk: {plan.risk}, "
          f"confidence: {plan.confidence:.2f}, model: {plan.provider}/{plan.model})")
    if plan.summary:
        print(f"  Summary    : {plan.summary}")
    if plan.explanation:
        print(f"  Explanation: {plan.explanation}")
    if plan.fixed_in:
        print(f"  Fixed in   : {plan.fixed_in}  (as stated in the advisory text -- verify)")
    for i, c in enumerate(plan.commands):
        inv = plan.rollback_commands[i] if i < len(plan.rollback_commands) else "?"
        print(f"  [{i + 1}] {c}\n      undo: {inv}")
    for b in plan.blocked:
        print(f"  ! blocked: {b}")
    if plan.requires_downtime:
        print("  ! the advisory/AI indicates this may cause downtime")


def cmd_netscaler(cfg: Config, args) -> int:
    """NetScaler mitigation planner (SSH). See vulnscanai/netscaler.py."""
    from . import audit, netscaler as ns
    from .models import Finding, Remediation

    if args.set_user or args.set_key:
        upd: Dict[str, object] = {}
        if args.set_user:
            upd["netscaler_user"] = args.set_user
        if args.set_key:
            upd["netscaler_key"] = os.path.expanduser(args.set_key)
        print(f"Saved to {cfg.write_user_config(upd)}")
        return 0
    if args.add or args.remove:
        targets = list(cfg.netscaler_targets)
        for t in (args.add or []):
            t = t.strip()
            if not ns.valid_host(t):
                _eprint(f"  ! invalid host (single hostname/IP only), skipping: {t}")
            elif t not in targets:
                targets.append(t)
        for t in (args.remove or []):
            if t.strip() in targets:
                targets.remove(t.strip())
        print(f"Authorized netscaler_targets: {targets or '(none)'}")
        print("Only add appliances you administer. SSH keys/agent only; no password is stored.")
        print(f"Saved to {cfg.write_user_config({'netscaler_targets': targets})}")
        return 0
    if args.runs:
        runs = ns.list_runs(cfg)
        if not runs:
            print("No NetScaler runs recorded.")
        for p in runs:
            print(f"  {p.run_id}  [{p.state}]  {p.cve}  {p.host}  {p.summary[:60]}")
        return 0

    _eprint("  ! netscaler: the NetScaler CLI/output formats this command relies on have\n"
            "    NOT been tested against a real appliance. Start with --check and --dry-run,\n"
            "    and review every command before it runs.")
    run = ns.make_runner(cfg)
    if args.rollback:
        plan, ok = ns.rollback_run(cfg, args.rollback, run,
                                   on_step=lambda r: print(f"    [{r['status']}] {r['command']}"))
        audit.record(cfg, Finding(source="netscaler", title=f"{plan.cve} mitigation",
                                  target=plan.host, cve_ids=[plan.cve],
                                  remediation=Remediation(
                                      applied=False, rolled_back=ok,
                                      apply_results=list(plan.steps))),
                     event="rollback", source="cli")
        if ok:
            print("Rollback complete and saved.")
        elif plan.state == "unsaved":
            print("Undone in the running config, but `save ns config` failed. "
                  f"Retry:  vulnscan-ai netscaler --rollback {plan.run_id}")
        else:
            print("Rollback FAILED -- check the appliance; the saved config is in the "
                  "run directory (retry with --rollback).")
        return 0 if ok else 1

    if not args.host:
        print(f"netscaler_targets: {cfg.netscaler_targets or '(none configured)'}")
        print(f"netscaler_user:    {cfg.netscaler_user}")
        print(f"netscaler_key:     {cfg.netscaler_key or '(ssh-agent / default keys)'}")
        print("Probe:   vulnscan-ai netscaler --host H --check")
        print("Plan:    vulnscan-ai netscaler --host H --cve CVE-YYYY-NNNN [--advisory-file F]")
        return 0
    host = args.host.strip()
    if not ns.valid_host(host):
        _eprint(f"invalid host: {host!r}")
        return 2
    if not ns.is_authorized(cfg, host):
        _eprint(f"{host} is not in netscaler_targets. Authorize it first:\n"
                f"  vulnscan-ai netscaler --add {host}")
        return 2

    if args.check:
        info = ns.check(host, run)
        print(f"  {info['version'] or '(version not parsed)'}")
        print(f"  release {info['release'] or '?'}  build {info['build'] or '?'}  HA role: {info['ha']}")
        print("  SSH reaches the NetScaler CLI: OK")
        return 0

    cve = (args.cve or "").strip().upper()
    if not ns.CVE_RE.match(cve):
        _eprint("give the vulnerability with --cve CVE-YYYY-NNNN")
        return 2
    provider = get_provider(args.provider or cfg.provider, args.model or cfg.model,
                            timeout=ai_timeout(cfg.timeout), effort=cfg.claude_effort)
    if not provider.available():
        _eprint(f"AI provider {provider.name!r} is not available (no API key?).")
        return 2

    info = ns.check(host, run)
    print(f"  {info['version']}  (HA role: {info['ha']})")
    advisory = _ns_advisory_text(cfg, cve, args.advisory_file)
    config_text: Optional[str] = None
    if provider.name != "local":
        print(f"\n  The AI provider '{provider.name}' is an EXTERNAL service.")
        print("  It will receive: the CVE text, the NetScaler version, and (if you agree)")
        print("  the running configuration with passwords/keys/secrets redacted.")
        print("  IP addresses, vserver and policy names stay in. Review before agreeing.")
    if sys.stdin.isatty():
        while True:
            ans = input("  Share redacted running config with the AI? "
                        "[y]es / [v]iew first / [n]o, advisory+version only: ").strip().lower()
            if ans in ("v", "view"):
                red, n = ns.prepare_config_for_ai(ns.fetch_config(host, run))
                print(red)
                print(f"  --- {n} secret value(s) redacted ---")
                continue
            if ans in ("y", "yes"):
                config_text, n = ns.prepare_config_for_ai(ns.fetch_config(host, run))
                print(f"  ({n} secret value(s) redacted)")
            break
    elif provider.name == "local":
        config_text, _ = ns.prepare_config_for_ai(ns.fetch_config(host, run))

    plan = ns.propose(provider, host, cve, ns.parse_version(info["version"]),
                      info["ha"], advisory, config_text)
    run_id, run_dir = ns.new_run_dir(cfg, host)
    plan.run_id = run_id
    ns.save_plan(run_dir, plan)
    _ns_print_plan(plan)
    print(f"\n  Run id: {run_id}   (saved in {run_dir})")

    if plan.fix_type == "firmware_upgrade":
        print("\n  No configuration mitigation: this needs the vendor's fixed build. "
              "vulnscan-ai never upgrades firmware -- follow the Citrix/NetScaler bulletin.")
        return 0
    if plan.fix_type == "none" or not plan.commands:
        print("\n  Nothing to change on this appliance.")
        return 0
    if plan.blocked:
        print("\n  The plan was blocked by screening, so nothing is exported or applied:")
        for b in plan.blocked:
            print(f"    - {b}")
        return 1
    apply_f, rollback_f = ns.export_batch(plan, run_dir)
    if not sys.stdin.isatty():
        print(f"\n  Non-interactive: nothing applied. Exported:\n    {apply_f}\n    {rollback_f}")
        return 0
    print("\n  [1] do it yourself (exported batch + rollback files)")
    print("  [2] let vulnscan-ai apply it (with automatic rollback)"
          + ("" if plan.auto_applicable else "   -- UNAVAILABLE for this plan"))
    print("  [3] skip")
    choice = input("  Choose [1/2/3]: ").strip()
    if choice == "1":
        print(f"\n  Apply with:    batch -fileName {apply_f}  (after copying it to the appliance)")
        print(f"  Roll back with: {rollback_f}\n  Then persist with `save ns config`.")
        return 0
    if choice != "2" or not plan.auto_applicable:
        print("  Skipped." if choice != "2" else "  Cannot auto-apply this plan; use option 1.")
        return 0
    print(f"\n  This changes the LIVE configuration of {host}.")
    if input(f"  Type the hostname ({host}) to confirm: ").strip() != host:
        print("  Not confirmed; nothing changed.")
        return 1
    dry = args.dry_run or cfg.dry_run
    ok = ns.apply_plan(cfg, plan, run_dir, run, dry_run=dry,
                       on_step=lambda r: print(f"    [{r['status']}] {r['command']}"
                                               + (f"  {str(r['detail'])[:100]}" if r.get('detail') else "")))
    ns.save_plan(run_dir, plan)
    audit.record(cfg, Finding(source="netscaler", title=f"{cve} mitigation",
                              target=host, cve_ids=[cve],
                              remediation=Remediation(
                                  applied=ok and plan.state == "applied",
                                  rolled_back=plan.state == "rolled-back",
                                  commands=list(plan.commands),
                                  apply_results=list(plan.steps))),
                 event="apply", source="cli", dry_run=dry)
    if ok:
        print("\n  Done." if not dry else "\n  Dry run complete; nothing executed.")
        if not dry:
            print(f"  Undo later with:  vulnscan-ai netscaler --rollback {run_id}")
        return 0
    print(f"\n  FAILED; state: {plan.state}. "
          + ("Changes were rolled back." if plan.state == "rolled-back"
             else f"CHECK THE APPLIANCE; saved config in {run_dir}"))
    return 1


def cmd_srcpatch(cfg: Config, args) -> int:
    """Open-source backport planner. See vulnscanai/srcpatch.py."""
    from . import audit, srcpatch as sp
    from .fips import fips_enabled
    from .models import Finding, Remediation

    run = sp.make_runner()
    step = lambda r: print(f"    [{r['status']}] {r['command']}")  # noqa: E731
    if args.runs:
        runs = sp.list_runs(cfg)
        if not runs:
            print("No srcpatch runs recorded.")
        for p in runs:
            print(f"  {p.run_id}  [{p.state}]  {p.cve}  {p.srcnvr}")
        return 0
    if args.rollback:
        plan, ok = sp.rollback_run(cfg, args.rollback, run, step)
        audit.record(cfg, Finding(source="srcpatch", title=f"{plan.cve} local patch",
                                  cve_ids=[plan.cve], package=plan.package,
                                  remediation=Remediation(applied=False, rolled_back=ok,
                                                          apply_results=list(plan.steps))),
                     event="rollback", source="cli")
        print("Rolled back to the original packages." if ok else
              "Rollback FAILED -- reinstall the saved rpms in the run directory manually.")
        return 0 if ok else 1

    cve = (args.cve or "").strip().upper()
    if not args.package or not sp.CVE_RE.match(cve):
        _eprint("usage: vulnscan-ai srcpatch --package NAME --cve CVE-YYYY-NNNN "
                "[--patch-url URL] [--patch-file FILE]")
        return 2
    inst, subs = sp.resolve_installed(run, args.package)
    srcname, ver, rel = sp.srpm_nvr(inst.srpm)
    fips = fips_enabled()
    pol, why = sp.package_policy(srcname, fips)
    if pol == "blocked":
        _eprint(f"refusing: {why}")
        return 2
    plan = sp.SpPlan(package=args.package, srcname=srcname,
                     srcnvr=f"{srcname}-{ver}-{rel}", cve=cve, dist=sp.dist_of(rel),
                     installed=[{**vars(p)} for p in subs], export_only=why)
    print(f"  {inst.nvra}  (source {plan.srcnvr}, {len(subs)} subpackage(s), dist {plan.dist})")
    if why:
        print(f"  ! export-only: {why}")

    # --- upstream patch ------------------------------------------------------
    texts: List[str] = []
    origin = "upstream-direct"
    if args.patch_file:
        with open(args.patch_file, "r", encoding="utf-8", errors="replace") as fh:
            texts.append(fh.read(sp.MAX_PATCH_BYTES + 1))
        origin = "user-file"
    urls = list(args.patch_url or [])
    if not urls and not args.patch_file:
        try:
            urls = sp.commit_patch_urls(sp.nvd_references(cfg, cve))
        except Exception as exc:  # noqa: BLE001
            _eprint(f"  ! NVD references unavailable ({exc})")
    for u in urls:
        try:
            texts.append(sp.fetch_patch(u))
            plan.patch_urls.append(u)
            print(f"  upstream patch: {u}")
        except Exception as exc:  # noqa: BLE001
            _eprint(f"  ! {u}: {exc}")
    if not texts:
        print("\n  No upstream fix found. Supply one with --patch-url / --patch-file.\n"
              "  vulnscan-ai never invents a security fix from scratch.")
        return 1
    upstream, kept, dropped = sp.filter_patch("\n".join(texts))
    if dropped:
        print(f"  (ignored test/doc files: {', '.join(dropped[:6])})")
    why = sp.screen_patch(upstream)
    if why:
        _eprint(f"  upstream patch rejected: {why}")
        return 1

    # --- source tree + apply -------------------------------------------------
    run_id, run_dir = sp.new_run_dir(cfg, args.package)
    plan.run_id = run_id
    try:
        tree = sp.prepare_source(cfg, run, plan, run_dir, step)
    except sp.SrcpatchError as exc:
        _eprint(f"  ! {exc}")
        sp.save_plan(run_dir, plan)
        return 1
    uf = os.path.join(run_dir, "upstream.patch")
    with open(uf, "w", encoding="utf-8") as fh:
        fh.write(upstream if upstream.endswith("\n") else upstream + "\n")
    ok, msg = sp.apply_check(run, tree, uf)
    if ok:
        plan.patch_text, plan.patch_origin = upstream, origin
        plan.patch_files = sp.patch_paths(upstream)
        plan.summary = f"upstream fix for {cve} applies cleanly (no fuzz)"
        print("  The upstream patch applies cleanly to this source version.")
    else:
        print("  The upstream patch does not apply as-is; a backport is needed.")
        provider = get_provider(args.provider or cfg.provider, args.model or cfg.model,
                                timeout=ai_timeout(cfg.timeout, AI_BACKPORT_TIMEOUT), effort=cfg.claude_effort)
        if not provider.available():
            _eprint(f"  AI provider {provider.name!r} is unavailable; exporting the upstream patch.")
            plan.patch_text = upstream
            sp.export_patch(plan, run_dir)
            sp.save_plan(run_dir, plan)
            return 1
        if provider.name != "local":
            print(f"  '{provider.name}' is an EXTERNAL service. It would receive: the CVE text,")
            print("  the upstream patch and the current source of the files it touches.")
        if not sys.stdin.isatty() or input("  Send these to the AI? [y/N]: ").strip().lower() != "y":
            print("  Not sent. Upstream patch exported; nothing built.")
            plan.patch_text = upstream
            print(f"  {sp.export_patch(plan, run_dir)}")
            sp.save_plan(run_dir, plan)
            return 0
        advisory = _ns_advisory_text(cfg, cve, args.advisory_file)
        try:
            good = sp.ai_backport(provider, run, tree, run_dir, cve, advisory,
                                  upstream, kept, plan)
        except sp.SrcpatchError as exc:
            _eprint(f"  ! {exc}")
            good = False
        if not good:
            print("  The AI could not produce a verified backport. Upstream patch exported.")
            plan.patch_text = upstream
            print(f"  {sp.export_patch(plan, run_dir)}")
            sp.save_plan(run_dir, plan)
            return 1
    sp.save_plan(run_dir, plan)
    exported = sp.export_patch(plan, run_dir)
    print(f"\n  Patch ({plan.patch_origin}, files: {', '.join(plan.patch_files)})")
    if plan.summary:
        print(f"  {plan.summary}")
    if plan.explanation:
        print(f"  {plan.explanation}")
    print(f"  Saved: {exported}\n  Run id: {run_id}")
    print("\n  NOTE: a successful build does not prove the CVE is fixed (only the "
          "package's own %check runs). The result is locally patched and "
          "vendor-unsupported; a later vendor build supersedes it.")
    if not sys.stdin.isatty():
        return 0
    can = not plan.export_only
    print("\n  [1] do it yourself (patch exported)")
    print("  [2] build in a container and install (with rollback)"
          + ("" if can else "   -- UNAVAILABLE: " + plan.export_only))
    print("  [3] skip")
    choice = input("  Choose [1/2/3]: ").strip()
    if choice != "2" or not can:
        print("  Done." if choice == "1" else "  Skipped." if choice != "2"
              else "  Install is not allowed for this package; use option 1.")
        return 0
    try:
        built = sp.build_rpms(cfg, run, plan, run_dir, step)
        sp.check_built_set(run, plan, built)
    except sp.SrcpatchError as exc:
        _eprint(f"  ! {exc}")
        sp.save_plan(run_dir, plan)
        return 1
    print(f"\n  Built {len(built)} rpm(s). This REPLACES the installed {args.package} "
          f"packages on this host.")
    if input(f"  Type the package name ({args.package}) to install: ").strip() != args.package:
        print("  Not confirmed; nothing installed. Built rpms are in the run directory.")
        return 0
    dry = args.dry_run or cfg.dry_run
    if dry:
        print("  Dry run: stopping before the install.")
        return 0
    try:
        good = sp.install_plan(cfg, run, plan, run_dir, built, fips, step)
    except sp.SrcpatchError as exc:
        _eprint(f"  ! {exc}")
        sp.save_plan(run_dir, plan)
        return 1
    audit.record(cfg, Finding(source="srcpatch", title=f"{cve} local patch",
                              cve_ids=[cve], package=args.package,
                              remediation=Remediation(
                                  applied=good, rolled_back=plan.state == "rolled-back",
                                  commands=["dnf install <built rpms>"],
                                  apply_results=list(plan.steps))),
                 event="apply", source="cli")
    if good:
        rs = sp.needs_restart(run)
        print("\n  Installed (locally patched, unsupported)."
              + (f"\n  Restart needed for:\n{rs}" if rs else ""))
        print(f"  Undo with:  vulnscan-ai srcpatch --rollback {run_id}")
        return 0
    print(f"\n  FAILED; state: {plan.state}.")
    return 1


def cmd_menu(cfg: Config, args) -> int:
    """Launch the interactive, menu-driven front-end."""
    from .menu import run_menu
    return run_menu(cfg, build_parser())


def cmd_providers(cfg: Config, args) -> int:
    verify = getattr(args, "verify", False)
    # Mirror the resolution order get_provider() is actually called with
    # elsewhere (args.provider or cfg.provider, args.model or cfg.model), so
    # --verify checks the model a real run would use, not just the class
    # default — a per-provider --model override in config.json is exactly
    # the kind of thing worth live-checking.
    active_name = (getattr(args, "provider", None) or cfg.provider or "").lower()
    active_model = getattr(args, "model", None) or cfg.model
    for name, cls in PROVIDERS.items():
        inst = cls(model=active_model if name == active_name else None)
        flag = "ready" if inst.available() else "needs config"
        print(f"{name:<8} {flag:<12} default-model={inst.default_model} "
              f"key-env={cls.api_key_env or '(none)'}")
        if not verify or not inst.available():
            continue
        if name == "local" and name != active_name:
            # local.available() just means an Ollama server answers somewhere
            # on the network — unlike a cloud key, that's not a deliberate
            # "I use this provider" signal, and its class default_model is a
            # historical fallback nobody actually pulls. Checking it anyway
            # would flag a provider the user never configured.
            continue
        try:
            live = inst.list_models()
        except ProviderError as exc:
            print(f"         verify: {exc}")
            continue
        if not live:
            print("         verify: could not retrieve a live model list")
        elif inst.model in live:
            print(f"         verify: OK — '{inst.model}' is live")
        else:
            sample = ", ".join(sorted(live)[:5])
            print(f"         verify: STALE — '{inst.model}' not found among "
                  f"{len(live)} live model(s), e.g. {sample}")
    return 0


def cmd_news(cfg: Config, args) -> int:
    """Show recent vulnerability advisories (CISA KEV, NVD, distro errata)."""
    from . import feeds
    sources = [args.source] if args.source else cfg.news_sources
    if args.refresh:
        print("Fetching latest advisories ...")
        items, fetched_at = feeds.refresh_news(cfg, sources, limit_per=args.limit)
    else:
        items, fetched_at = feeds.load_cache(cfg)
        if not items:
            print("No cached advisories; fetching ...")
            items, fetched_at = feeds.refresh_news(cfg, sources, limit_per=args.limit)
    if args.source == "distro":
        items = [i for i in items if i.source in feeds.DISTRO_SOURCES]
    elif args.source:
        items = [i for i in items if i.source == args.source]
    # Cross-reference the last scan so locally-relevant advisories stand out.
    relevant = set()
    try:
        with open(cfg.findings_path, encoding="utf-8") as fh:
            relevant = {c.upper() for f in findings_from_json(fh.read())
                        for c in (f.cve_ids or [])}
    except (OSError, ValueError):
        pass
    color = _use_color()
    print(f"Advisories (updated {fetched_at or 'never'}):\n")
    for it in items[:args.limit]:
        sev = (it.severity or "unknown").lower()
        tag = f"{_SEV_TAG.get(sev, 'UNK'):<5}"
        if color:
            tag = _SEV_ANSI.get(sev, "") + tag + _RESET
        flags = ""
        if it.exploited:
            kev = "[KEV]"
            flags += " " + ((_SEV_ANSI["critical"] + kev + _RESET) if color else kev)
        if it.epss is not None and it.epss >= 0.5:
            flags += f" [EPSS {it.epss:.0%}]"
        if relevant and any(c.upper() in relevant for c in it.cve_ids):
            flags += " [on-host]"
        date = (it.published or "")[:10]
        print(f"{tag} {date:<10} {it.title[:70]}{flags}")
    print(f"\n{len(items)} advisory(ies) from: {', '.join(sorted({i.source for i in items})) or '-'}")
    return 0


# --------------------------------------------------------------------------- #
# argument parsing
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vulnscan-ai",
        description="RHEL vulnerability scanner with AI-assisted remediation "
                    "(FIPS-aware).",
    )
    p.add_argument("--version", action="version",
                   version=f"vulnscan-ai {__version__}")
    p.add_argument("--no-banner", action="store_true",
                   help="suppress the startup banner")
    p.add_argument("--config", help="path to config JSON")
    p.add_argument("--state-dir", help="override state/cache directory")
    p.add_argument("--provider",
                   help="AI provider (claude|openai|gemini|kimi|deepseek|mistral|local)")
    p.add_argument("--model", help="model id override")
    p.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"],
                   help="Claude reasoning effort (turns on adaptive thinking; "
                        "other providers ignore it)")
    # Optional: bare `vulnscan-ai` on a terminal opens the interactive menu.
    sub = p.add_subparsers(dest="command", required=False)

    sp = sub.add_parser("menu",
                        help="interactive menu (also the default with no command)")
    sp.set_defaults(func=cmd_menu)

    sp = sub.add_parser("info", help="show host/FIPS/scanner/provider status")
    sp.set_defaults(func=cmd_info)

    sp = sub.add_parser("scan", help="scan for vulnerabilities")
    sp.add_argument("--scanner", action="append",
                    help="scanner to run (repeatable): dnf, oscap, ssh, systemd, ports, webroot, container, effective, fips, network")
    sp.add_argument("--all", action="store_true",
                    help="run every available scanner (overrides --scanner)")
    sp.add_argument("--min-severity", help="floor: low|moderate|important|critical")
    sp.add_argument("--no-enrich", action="store_true",
                    help="skip CVE-feed enrichment")
    sp.add_argument("--pdf", help="also write a PDF report to this path")
    sp.add_argument("--json", help="also write a JSON export to this path")
    sp.add_argument("--sarif", help="also write a SARIF 2.1.0 file to this path")
    sp.add_argument("--ignore", action="append", metavar="PATTERN",
                    help="suppress findings matching id/CVE/advisory/package/"
                         "title (glob, repeatable); augments the baseline")
    sp.add_argument("--compliance", metavar="PROFILE", nargs="?", const="",
                    help="run a compliance benchmark instead of a vuln scan: "
                         "cis-l1|cis-l2|stig|pci-dss|hipaa|... (or a full XCCDF "
                         "profile id); omit the value to use the configured one")
    sp.add_argument("--list-profiles", action="store_true",
                    help="list the compliance profiles this host's SCAP "
                         "datastream offers, then exit")
    sp.add_argument("--compliance-datastream", metavar="PATH",
                    help="override the SCAP datastream (default: auto-detect)")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("fix", help="propose and (with approval) apply fixes")
    sp.add_argument("--scan", action="store_true",
                    help="scan first instead of using saved findings")
    sp.add_argument("--scanner", action="append")
    sp.add_argument("--all", action="store_true",
                    help="with --scan: run every available scanner")
    sp.add_argument("--no-enrich", action="store_true")
    sp.add_argument("--min-severity")
    sp.add_argument("--yes", action="store_true",
                    help="auto-approve every fix (non-interactive)")
    sp.add_argument("--dry-run", action="store_true",
                    help="plan only; never execute")
    sp.add_argument("--pdf", help="write a PDF report after fixing")
    sp.add_argument("--export-script", metavar="PATH",
                    help="write a ready-to-run bash fix script (does not apply)")
    sp.add_argument("--export-ansible", metavar="PATH",
                    help="write an Ansible playbook of the fixes (does not apply)")
    sp.add_argument("--ignore", action="append", metavar="PATTERN",
                    help="with --scan: suppress findings matching this pattern "
                         "(glob, repeatable)")
    catgrp = sp.add_mutually_exclusive_group()
    catgrp.add_argument("--offline", action="store_true",
                        help="plan fixes from the deterministic offline catalog "
                             "only; never call an AI provider (air-gapped)")
    catgrp.add_argument("--no-catalog", action="store_true",
                        help="disable the offline catalog; use the AI provider "
                             "for every finding")
    sp.add_argument("--no-scap-grounding", action="store_true",
                    help="disable grounding AI prompts with matching SCAP "
                         "Security Guide hardening-rule snippets")
    sp.set_defaults(func=cmd_fix)

    sp = sub.add_parser(
        "rollback",
        help="restore a previously-applied transactional fix from its backup")
    sp.add_argument("id", nargs="?", help="finding id to roll back")
    sp.add_argument("--list", action="store_true",
                    help="list fixes that have a stored backup")
    sp.set_defaults(func=cmd_rollback)

    sp = sub.add_parser("report", help="render a report from saved findings")
    sp.add_argument("-o", "--output", default="vulnscan-ai-report.pdf",
                    help="output path; format by extension: "
                         ".pdf .html .json .sarif")
    sp.add_argument("--min-severity")
    sp.set_defaults(func=cmd_report)

    sp = sub.add_parser("providers", help="list AI providers")
    sp.add_argument("--verify", action="store_true",
                    help="query each configured provider's live model list and "
                         "flag a default/selected model id that no longer exists")
    sp.set_defaults(func=cmd_providers)

    sp = sub.add_parser(
        "news", help="show recent vulnerability advisories (CISA KEV, NVD, errata)")
    sp.add_argument("--source", choices=["kev", "nvd", "distro"],
                    help="only show one feed source")
    sp.add_argument("--refresh", action="store_true",
                    help="fetch fresh data instead of using the cache")
    sp.add_argument("--limit", type=int, default=30,
                    help="max advisories to show (default 30)")
    sp.set_defaults(func=cmd_news)

    sp = sub.add_parser(
        "setup", help="interactive first-run wizard: pick an offline AI model")
    sp.add_argument("--update", action="store_true",
                    help="skip the wizard: re-pull the local Ollama models "
                         "already downloaded, picking up a re-published tag")
    sp.set_defaults(func=cmd_setup)

    sp = sub.add_parser("update-oval",
                        help="download the OpenSCAP OVAL feed for this distro")
    sp.set_defaults(func=cmd_update_oval)

    sp = sub.add_parser(
        "scheduled",
        help="non-interactive scan + dated report (for systemd timer/cron)")
    sp.add_argument("--scanner", action="append")
    sp.add_argument("--all", action="store_true",
                    help="run every available scanner")
    sp.add_argument("--no-enrich", action="store_true")
    sp.add_argument("--min-severity")
    sp.add_argument("--plan", action="store_true",
                    help="embed AI remediation proposals (no execution)")
    sp.add_argument("--html", action="store_true",
                    help="write an HTML report instead of PDF")
    sp.add_argument("--keep", type=int, default=30,
                    help="how many past reports to retain (default 30)")
    sp.add_argument("--fail-on", metavar="SEVERITY",
                    help="exit 3 if any finding is at/above this severity")
    sp.set_defaults(func=cmd_scheduled)

    sp = sub.add_parser("dashboard",
                        help="serve saved findings over an HTTPS login dashboard")
    sp.add_argument("--set-password", action="store_true",
                    help="set the admin password (prompts), then exit")
    sp.add_argument("--user", help="admin username (default: admin)")
    sp.add_argument("--allow", action="append", metavar="IP/CIDR",
                    help="permit a network client besides localhost (repeatable), then exit")
    sp.add_argument("--deny", action="append", metavar="IP/CIDR",
                    help="remove a permitted client (repeatable), then exit")
    sp.add_argument("--list", action="store_true",
                    help="show dashboard settings, then exit")
    fixgrp = sp.add_mutually_exclusive_group()
    fixgrp.add_argument("--enable-fix", action="store_true",
                        help="allow applying fixes from the dashboard UI "
                             "(sets dashboard_allow_fix=true), then exit")
    fixgrp.add_argument("--disable-fix", action="store_true",
                        help="disable applying fixes from the dashboard UI "
                             "(preview only), then exit")
    sp.add_argument("--port", type=int, help="listen port (default: 65101)")
    sp.add_argument("--bind",
                    help="bind address (default: 127.0.0.1; auto 0.0.0.0 with an allow-list)")
    sp.set_defaults(func=cmd_dashboard)

    sp = sub.add_parser(
        "network",
        help="manage the network scanner's authorized-target allow-list "
             "(does not scan)")
    sp.add_argument("--add", action="append", metavar="HOST/CIDR",
                    help="authorize a target you may nmap-scan (repeatable), then exit")
    sp.add_argument("--remove", action="append", metavar="HOST/CIDR",
                    help="remove a target (repeatable), then exit")
    sp.add_argument("--list", action="store_true",
                    help="show configured targets/settings, then exit")
    sp.add_argument("--ports", metavar="SPEC",
                    help="port-scan breadth: known (default) | top1000 | all "
                         "| a literal nmap -p spec, then exit")
    sp.set_defaults(func=cmd_network)

    sp = sub.add_parser(
        "netscaler",
        help="mitigation planner for NetScaler CVEs without a patch (SSH, "
             "AI proposal, rollback)")
    sp.add_argument("--add", action="append", metavar="HOST",
                    help="authorize an appliance (repeatable), then exit")
    sp.add_argument("--remove", action="append", metavar="HOST",
                    help="remove an appliance (repeatable), then exit")
    sp.add_argument("--set-user", metavar="USER", help="ssh user (default nsroot), then exit")
    sp.add_argument("--set-key", metavar="PATH", help="ssh private key path, then exit")
    sp.add_argument("--host", metavar="HOST", help="appliance to work on (must be authorized)")
    sp.add_argument("--check", action="store_true",
                    help="read-only probe: version + HA role over SSH, then exit")
    sp.add_argument("--cve", metavar="CVE-ID", help="the vulnerability to mitigate")
    sp.add_argument("--advisory-file", metavar="FILE",
                    help="vendor bulletin text (Citrix CTX article) to ground the AI")
    sp.add_argument("--dry-run", action="store_true",
                    help="run every read-only step but execute no change")
    sp.add_argument("--rollback", metavar="RUN_ID", help="undo an applied mitigation")
    sp.add_argument("--runs", action="store_true", help="list recorded runs, then exit")
    sp.set_defaults(func=cmd_netscaler)

    sp = sub.add_parser(
        "srcpatch",
        help="interim local fix for an open-source CVE with no vendor update "
             "(upstream patch, AI backport, container build, rollback)")
    sp.add_argument("--package", metavar="NAME", help="installed package to patch")
    sp.add_argument("--cve", metavar="CVE-ID", help="the vulnerability to fix")
    sp.add_argument("--patch-url", action="append", metavar="URL",
                    help="https URL of the upstream fix (repeatable); default: "
                         "commit links from the CVE's NVD references")
    sp.add_argument("--patch-file", metavar="FILE", help="local upstream patch file")
    sp.add_argument("--advisory-file", metavar="FILE",
                    help="advisory text to ground the AI backport")
    sp.add_argument("--dry-run", action="store_true",
                    help="build, but stop before installing")
    sp.add_argument("--rollback", metavar="RUN_ID", help="reinstall the saved originals")
    sp.add_argument("--runs", action="store_true", help="list recorded runs, then exit")
    sp.set_defaults(func=cmd_srcpatch)

    sp = sub.add_parser("audit",
                        help="show the remediation audit log (applied fixes + rollbacks)")
    sp.add_argument("--limit", type=int, default=50,
                    help="how many recent events to show (default 50; 0 = all)")
    sp.add_argument("--json", action="store_true",
                    help="emit the raw events as JSON")
    sp.set_defaults(func=cmd_audit)
    return p


def _apply_overrides(cfg: Config, args) -> None:
    if args.state_dir:
        cfg.state_dir = args.state_dir
    if args.provider:
        cfg.provider = args.provider
    if args.model:
        cfg.model = args.model
    if getattr(args, "effort", None):
        cfg.claude_effort = args.effort


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)   # argparse exits via SystemExit on bad args
    # Everything past argument parsing runs under a last-resort guard so the tool
    # degrades with a readable message instead of dumping a traceback — this is a
    # security tool that changes systems; an operator must never be left staring
    # at a stack trace. VULNSCANAI_DEBUG=1 re-raises for development.
    try:
        cfg = Config.load(args.config)
        _apply_overrides(cfg, args)

        if getattr(args, "no_banner", False):
            os.environ["VULNSCANAI_NO_BANNER"] = "1"
        # The interactive menu draws the banner itself (as a header that survives
        # the curses screen clear), so skip the pre-print for it (no double).
        command = getattr(args, "command", None)
        opening_menu = command == "menu" or (not command and sys.stdin.isatty()
                                             and sys.stdout.isatty())
        if not opening_menu:
            print_banner(command, _hostname())

        # First run on an interactive terminal: offer the offline-model wizard,
        # then reload config so the just-made choice applies to this command.
        from .wizard import should_offer_setup, run_setup
        if should_offer_setup(cfg, command):
            run_setup(cfg)
            cfg = Config.load(args.config)
            _apply_overrides(cfg, args)

        # No subcommand: open the interactive menu on a real terminal, otherwise
        # (pipes, scripts, cron) show help and exit non-zero.
        if not command:
            if sys.stdin.isatty() and sys.stdout.isatty():
                from .menu import run_menu
                return run_menu(cfg, parser)
            parser.print_help()
            return 1

        return args.func(cfg, args)
    except KeyboardInterrupt:
        _eprint("\nInterrupted.")
        return 130
    except ProviderError as exc:
        _eprint(f"AI provider error: {exc}")
        return 2
    except Exception as exc:  # noqa: BLE001 -- last resort: no raw tracebacks
        if os.environ.get("VULNSCANAI_DEBUG"):
            raise
        _eprint(f"vulnscan-ai: unexpected error: {type(exc).__name__}: {exc}")
        _eprint("Set VULNSCANAI_DEBUG=1 to see the full traceback.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
