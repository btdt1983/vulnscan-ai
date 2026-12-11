# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 techhack
"""NetScaler (Citrix ADC / Gateway) mitigation planner, over SSH.

For a NetScaler CVE that has no (installable) patch yet, this reads the
vendor advisory text plus the appliance's redacted running configuration and
asks the AI for a *configuration mitigation*, with an inverse command for every
step. The operator then chooses: [1] export it and apply it by hand, [2] let the
tool apply it with automatic rollback, or [3] skip.

Safety posture (this is the one place the tool changes a REMOTE, often
internet-facing, appliance -- so it is deliberately stricter than `remediation`):

  * Only hosts in the config-only `netscaler_targets` allow-list are ever
    contacted, and the allow-list is re-checked right before every apply.
  * Plain `ssh` (no password is ever stored or passed), BatchMode, strict host
    key checking. The SSH runner is injectable so tests never touch a network.
  * Nothing from the appliance reaches an external AI provider without an
    explicit per-run consent, and secrets are redacted first.
  * The model proposes; this module *screens* every command against an
    allow-list of config verbs (never `shell`, `reboot`, firmware, users, ...).
  * Firmware upgrades are NEVER performed -- a "needs the vendor build" answer
    yields a manual plan only.
  * Apply order: save running config locally -> appliance backup -> apply
    (running config only) -> health check -> on any failure run the inverse
    commands -> only after a clean check `save ns config`. HA: primary only.

Anything marked UNVERIFIED below is a NetScaler CLI/output assumption that must
be confirmed against a real appliance (see tests/fixtures notes).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple

from .ai import AIProvider, ProviderError, extract_json

# (host, command) -> (returncode, stdout, stderr). Injected in tests.
Runner = Callable[[str, str], Tuple[int, str, str]]

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_HOST_RE = re.compile(
    r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
    r"|\[?[0-9A-Fa-f:]{2,39}\]?)$")

MAX_CONFIG_CHARS = 40000


class NetscalerError(Exception):
    pass


# --------------------------------------------------------------------------- #
# Target allow-list + SSH runner
# --------------------------------------------------------------------------- #
def valid_host(host: str) -> bool:
    """A single hostname/IP (never a CIDR, never something ssh would read as an
    option: a leading '-' is rejected)."""
    host = (host or "").strip()
    return bool(host) and not host.startswith("-") and bool(_HOST_RE.match(host))


def is_authorized(cfg, host: str) -> bool:
    return host in (getattr(cfg, "netscaler_targets", None) or [])


def make_runner(cfg) -> Runner:
    """Real runner: the system `ssh` binary, key/agent auth only."""
    def run(host: str, command: str) -> Tuple[int, str, str]:
        if not valid_host(host):
            raise NetscalerError(f"invalid host: {host!r}")
        argv = ["ssh", "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=yes",
                "-o", f"ConnectTimeout={int(cfg.netscaler_ssh_timeout)}",
                "-l", cfg.netscaler_user]
        if cfg.netscaler_key:
            argv += ["-i", cfg.netscaler_key, "-o", "IdentitiesOnly=yes"]
        argv += ["--", host, command]
        try:
            proc = subprocess.run(argv, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True,
                                  timeout=max(60, int(cfg.netscaler_ssh_timeout) * 8),
                                  check=False)
        except FileNotFoundError as exc:
            raise NetscalerError("the 'ssh' client is not installed") from exc
        except subprocess.TimeoutExpired as exc:
            raise NetscalerError(f"ssh timed out running: {command}") from exc
        return proc.returncode, proc.stdout, proc.stderr
    return run


def _read(run: Runner, host: str, command: str) -> str:
    rc, out, err = run(host, command)
    if rc != 0 or re.search(r"^\s*ERROR:", out, re.M):
        raise NetscalerError(f"`{command}` failed on {host}: "
                             f"{(err or out).strip()[:300]}")
    return out


# --------------------------------------------------------------------------- #
# Parsers (UNVERIFIED output formats -- tolerant on purpose)
# --------------------------------------------------------------------------- #
def parse_version(text: str) -> Dict[str, str]:
    """`show ns version` -> {"release": "13.1", "build": "49.13", "raw": ...}."""
    m = re.search(r"NS(\d+\.\d+):\s*Build\s*(\d+(?:\.\d+)*)", text or "")
    return {"release": m.group(1) if m else "", "build": m.group(2) if m else "",
            "raw": (text or "").strip().splitlines()[0] if (text or "").strip() else ""}


def parse_ha_role(text: str) -> str:
    """`show ha node` -> primary | secondary | unknown. The first node listed is
    the local one."""
    m = re.search(r"Master State:\s*(\w+)", text or "", re.I)
    if not m:
        return "unknown"
    state = m.group(1).lower()
    return state if state in ("primary", "secondary") else "unknown"


_STATE_RE = re.compile(r"\bState:\s*(UP|DOWN|OUT OF SERVICE|UNKNOWN)\b", re.I)
_VSERVER_SHOWS = ("show lb vserver", "show cs vserver", "show vpn vserver",
                  "show gslb vserver")


def count_states(text: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for m in _STATE_RE.finditer(text or ""):
        k = m.group(1).upper()
        out[k] = out.get(k, 0) + 1
    return out


def health_snapshot(run: Runner, host: str) -> Dict[str, int]:
    """Aggregate vserver states + liveness. Raises if the appliance is not
    answering at all (that alone is a failed health check)."""
    _read(run, host, "show ns version")
    total: Dict[str, int] = {}
    for cmd in _VSERVER_SHOWS:
        try:
            rc, out, _ = run(host, cmd)
        except NetscalerError:
            raise
        if rc != 0:
            continue                      # a feature may simply be absent
        for k, v in count_states(out).items():
            total[k] = total.get(k, 0) + v
    return total


def health_regressed(before: Dict[str, int], after: Dict[str, int]) -> Optional[str]:
    if after.get("UP", 0) < before.get("UP", 0):
        return (f"vservers UP dropped {before.get('UP', 0)} -> "
                f"{after.get('UP', 0)}")
    return None


# --------------------------------------------------------------------------- #
# Redaction (nothing sensitive may reach an external provider)
# --------------------------------------------------------------------------- #
_SECRET_OPT = re.compile(
    r'(?i)(\s-(?:\w*(?:password|passwd|passphrase|secret|community|token|'
    r'cred|key|salt)\w*))\s+("[^"]*"|\S+)')
_SKIP_OPT = re.compile(r"(?i)^\s-(?:certkeyname|sslcertkey|keyfile|keyname|"
                       r"certkey|keyformat|keyalgo|keysize|keyalgorithm)$")


# A hash/ciphertext printed positionally right before `-encrypted`
# (e.g. `add system user nsroot <hash> -encrypted ...`).
_BEFORE_ENCRYPTED = re.compile(r'("[^"]*"|\S+)(\s+-encrypted\b)')
# Positional community strings: `add snmp community <string> ...`.
_SNMP_COMMUNITY = re.compile(r"(?i)(\bsnmp\s+community\s+)(\"[^\"]*\"|\S+)")


def redact_config(text: str) -> Tuple[str, int]:
    """Mask the value of every credential-like option. Returns (text, count)."""
    count = 0

    def sub(m: "re.Match[str]") -> str:
        nonlocal count
        if _SKIP_OPT.match(m.group(1)):
            return m.group(0)
        count += 1
        return f"{m.group(1)} <REDACTED>"
    out = _SECRET_OPT.sub(sub, text or "")

    def before_enc(m: "re.Match[str]") -> str:
        nonlocal count
        if m.group(1) == "<REDACTED>":
            return m.group(0)
        count += 1
        return "<REDACTED>" + m.group(2)
    out = _BEFORE_ENCRYPTED.sub(before_enc, out)

    def snmp(m: "re.Match[str]") -> str:
        nonlocal count
        count += 1
        return m.group(1) + "<REDACTED>"
    out = _SNMP_COMMUNITY.sub(snmp, out)
    return out, count


# --------------------------------------------------------------------------- #
# Command screening (allow-list; the string goes through `ssh host <cmd>`)
# --------------------------------------------------------------------------- #
_ALLOWED_VERBS = {"set", "unset", "enable", "disable", "add", "rm", "bind",
                  "unbind"}
# Mitigations may only touch these object types (allow-list). Everything else
# -- users, system, HA/cluster, network/routing/ACL objects, authentication, AAA
# users, certificates, licences -- is export-only.
_ALLOWED_OBJECT = re.compile(
    r"^(?:set|unset|enable|disable|add|rm|bind|unbind)\s+"
    r"(?:responder\s+(?:policy|action|global|param)|"
    r"rewrite\s+(?:policy|action|global|param)|"
    r"(?:cs|lb)\s+(?:vserver|policy|action|monitor|parameter)|"
    r"vpn\s+(?:vserver|parameter|sessionPolicy|sessionAction)|"
    r"aaa\s+(?:parameter|vserver)|"
    r"ssl\s+(?:vserver|profile|parameter|cipher|policy|action)|"
    r"ns\s+(?:feature|httpProfile|tcpProfile|httpParam)\b|"
    r"service(?:Group)?)\b", re.I)
# Belt and braces: never, whatever the object.
_DENY_OBJECT = re.compile(
    r"^(?:\w+)\s+(?:system\b|ns\s+(?:ip6?|config|rpcnode|hostname|license|mode)\b|"
    r"ha\b|cluster\b|ssh\b|route6?\b|interface\b|channel\b|vlan\b|file\b)", re.I)
_FORBIDDEN_ANYWHERE = re.compile(
    r"(?i)\b(?:shell|reboot|shutdown|batch|install|upgrade|clear|save|"
    r"stat\s+system)\b")


def screen_ns_command(cmd: str) -> Optional[str]:
    """Return a reason string if `cmd` must not run, else None."""
    cmd = (cmd or "").strip()
    if not cmd:
        return "empty command"
    if re.search(r"[\x00-\x1f\x7f]", cmd):
        return "control character / newline"
    if "`" in cmd or "$(" in cmd or "${" in cmd:
        return "command substitution"
    verb = cmd.split(None, 1)[0].lower()
    if verb not in _ALLOWED_VERBS:
        return f"verb '{verb}' is not an allowed configuration verb"
    if _DENY_OBJECT.match(cmd):
        return "touches management/identity/network-critical objects"
    if not _ALLOWED_OBJECT.match(cmd):
        return "object type is not on the mitigation allow-list"
    in_q = False
    outside_buf: List[str] = []
    i = 0
    while i < len(cmd):
        ch = cmd[i]
        if in_q:
            if ch == "\\":
                i += 2                  # an escaped character inside quotes
                continue
            if ch == '"':
                in_q = False
        elif ch == '"':
            in_q = True
        elif ch in ";|&<>(){}\\'":
            return f"unquoted shell metacharacter {ch!r}"
        else:
            outside_buf.append(ch)
        i += 1
    if in_q:
        return "unbalanced double quote"
    if _FORBIDDEN_ANYWHERE.search("".join(outside_buf)):
        return "contains a forbidden word (shell/reboot/install/save/...)"
    return None


# --------------------------------------------------------------------------- #
# AI proposal
# --------------------------------------------------------------------------- #
SYSTEM_PROMPT = """You are a senior NetScaler (Citrix ADC / NetScaler Gateway) \
security engineer. A CVE affects the appliance described below and no patched \
build is being installed right now. Propose a CONFIGURATION MITIGATION.

Rules:
- Base the mitigation ONLY on the vendor advisory text provided. If the \
advisory states no configuration mitigation exists (upgrade only), answer \
fix_type "firmware_upgrade" with empty commands. NEVER invent a mitigation, \
a fixed build number or a command you are not sure exists.
- Check the redacted running configuration: if the vulnerable feature is not \
configured/exposed, say so (fix_type "none").
- Commands are NetScaler CLI commands, one per list item, using only the verbs \
set, unset, enable, disable, add, rm, bind, unbind on ONLY these objects: \
responder/rewrite policy|action|global|param, cs/lb vserver|policy|action|\
monitor|parameter, vpn vserver|parameter|sessionPolicy|sessionAction, aaa \
parameter|vserver, ssl vserver|profile|parameter|cipher|policy|action, ns \
feature|httpProfile|tcpProfile|httpParam, service, serviceGroup. Never use shell, reboot, \
upgrade, install, `save ns config`, users/system/ha/cluster/network objects, or \
any shell metacharacter (; | & ` $( ) redirects). Policy expressions may use \
double quotes.
- For EVERY command give the exact inverse in rollback_commands at the same \
index (rollback_commands[i] undoes commands[i]). If a command has no safe \
inverse, do not propose it.
- Do not disable the management access path used for this SSH session.
- Mark persistent-session cleanup or anything needing downtime in explanation \
and requires_downtime.

Respond with ONLY a JSON object:
{
  "fix_type": "mitigation" | "firmware_upgrade" | "none",
  "summary": "<one line>",
  "explanation": "<why this works, caveats, what the advisory says>",
  "affected": true | false,
  "fixed_in": "<build from the advisory text, or null>",
  "commands": ["<ns cli command>"],
  "rollback_commands": ["<inverse of commands[i]>"],
  "verification": "<read-only ns cli command to confirm, or null>",
  "requires_downtime": false,
  "risk": "low|medium|high",
  "confidence": 0.0
}"""


@dataclass
class NsPlan:
    host: str = ""
    cve: str = ""
    fix_type: str = "none"          # mitigation | firmware_upgrade | none
    summary: str = ""
    explanation: str = ""
    affected: bool = True
    fixed_in: Optional[str] = None
    commands: List[str] = field(default_factory=list)
    rollback_commands: List[str] = field(default_factory=list)
    verification: Optional[str] = None
    requires_downtime: bool = False
    risk: str = "unknown"
    confidence: float = 0.0
    provider: str = ""
    model: str = ""
    version: Dict[str, str] = field(default_factory=dict)
    blocked: List[str] = field(default_factory=list)   # why it can't auto-apply
    # run state
    run_id: str = ""
    state: str = "proposed"         # proposed|applied|rolled-back|failed
    steps: List[Dict[str, object]] = field(default_factory=list)
    backup_name: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, object]) -> "NsPlan":
        known = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in d.items() if k in known})

    @property
    def auto_applicable(self) -> bool:
        return self.fix_type == "mitigation" and bool(self.commands) \
            and not self.blocked


def _strs(v) -> List[str]:
    if isinstance(v, str):
        v = [v]
    return [str(x).strip() for x in (v or []) if str(x).strip()] \
        if isinstance(v, list) else []


def sanitize_plan(data: dict, host: str, cve: str) -> NsPlan:
    """Turn raw model JSON into a screened NsPlan. Anything unsafe is recorded
    in `blocked` (and disables auto-apply) rather than silently dropped."""
    fix_type = str(data.get("fix_type") or "none").lower().strip()
    if fix_type not in ("mitigation", "firmware_upgrade", "none"):
        fix_type = "none"
    plan = NsPlan(
        host=host, cve=cve, fix_type=fix_type,
        summary=str(data.get("summary") or "")[:300],
        explanation=str(data.get("explanation") or "")[:4000],
        affected=bool(data.get("affected", True)),
        fixed_in=(str(data["fixed_in"])[:60] if data.get("fixed_in") else None),
        commands=_strs(data.get("commands")),
        rollback_commands=_strs(data.get("rollback_commands")),
        verification=(str(data["verification"]).strip()
                      if data.get("verification") else None),
        requires_downtime=bool(data.get("requires_downtime", False)),
        risk=str(data.get("risk") or "unknown").lower(),
    )
    try:
        plan.confidence = float(data.get("confidence", 0.0) or 0.0)
    except (TypeError, ValueError):
        plan.confidence = 0.0
    if fix_type != "mitigation":
        plan.commands, plan.rollback_commands = [], []
        return plan
    if not plan.commands:
        plan.blocked.append("the plan contains no commands")
    if len(plan.rollback_commands) != len(plan.commands):
        plan.blocked.append("every command needs exactly one inverse "
                            "(rollback) command")
    for c in plan.commands + plan.rollback_commands:
        why = screen_ns_command(c)
        if why:
            plan.blocked.append(f"`{c}` rejected: {why}")
    if plan.verification:
        # Read-only probe only: a `show ...` with no shell metacharacters.
        v = plan.verification
        if not v.lower().startswith("show ") or re.search(r"[;|&`$<>\n\r]", v):
            plan.verification = None
    return plan


_NEEDS_CURRENT = re.compile(r"^(?:set|unset)\s", re.I)


def build_brief(host: str, cve: str, version: Dict[str, str], ha: str,
                advisory: str, config: Optional[str]) -> str:
    parts = [f"Appliance: {host}", f"CVE: {cve}",
             f"Version: {version.get('raw') or 'unknown'}",
             f"HA role: {ha}", "", "--- Vendor advisory text ---",
             advisory.strip() or "(none provided)"]
    if config is not None:
        parts += ["", "--- Redacted running configuration ---", config]
    else:
        parts += ["", "(running configuration NOT shared by the operator)"]
    return "\n".join(parts)


def propose(provider: AIProvider, host: str, cve: str, version: Dict[str, str],
            ha: str, advisory: str, config: Optional[str]) -> NsPlan:
    text = provider.complete(SYSTEM_PROMPT,
                             build_brief(host, cve, version, ha, advisory, config))
    plan = sanitize_plan(extract_json(text), host, cve)
    plan.provider, plan.model, plan.version = provider.name, provider.model, version
    if config is None and plan.fix_type == "mitigation":
        # Without the current values an inverse `set`/`unset` is a guess.
        for c in plan.commands:
            if _NEEDS_CURRENT.match(c):
                plan.blocked.append(
                    f"`{c}` changes an existing value but the running config "
                    f"was not shared, so its rollback would be a guess "
                    f"(use option [1], or share the redacted config)")
    return plan


# --------------------------------------------------------------------------- #
# Run directory, export, apply, rollback
# --------------------------------------------------------------------------- #
def runs_dir(cfg) -> str:
    return os.path.join(cfg.state_dir, "netscaler")


def new_run_dir(cfg, host: str) -> Tuple[str, str]:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", host)
    run_id = f"{ts}-{safe}"
    path = os.path.join(runs_dir(cfg), run_id)
    os.makedirs(path, mode=0o700, exist_ok=True)
    return run_id, path


def save_plan(run_dir: str, plan: NsPlan) -> None:
    fd = os.open(os.path.join(run_dir, "plan.json"),
                 os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(plan.to_dict(), fh, indent=2)


def load_plan(cfg, run_id: str) -> Tuple[NsPlan, str]:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", run_id or ""):
        raise NetscalerError(f"invalid run id: {run_id!r}")
    run_dir = os.path.join(runs_dir(cfg), run_id)
    try:
        with open(os.path.join(run_dir, "plan.json"), encoding="utf-8") as fh:
            return NsPlan.from_dict(json.load(fh)), run_dir
    except (OSError, ValueError) as exc:
        raise NetscalerError(f"no such run {run_id!r}: {exc}") from exc


def list_runs(cfg) -> List[NsPlan]:
    out: List[NsPlan] = []
    try:
        names = sorted(os.listdir(runs_dir(cfg)))
    except OSError:
        return out
    for n in names:
        try:
            out.append(load_plan(cfg, n)[0])
        except NetscalerError:
            continue
    return out


def export_batch(plan: NsPlan, run_dir: str) -> Tuple[str, str]:
    """Write apply.batch + rollback.batch for manual use (`batch -f <file>`).
    Never for a plan that screening blocked: the operator would run exactly what
    the allow-list stopped."""
    if plan.blocked:
        raise NetscalerError("not exporting a blocked plan: " + "; ".join(plan.blocked))
    def write(name: str, header: str, cmds: List[str]) -> str:
        p = os.path.join(run_dir, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(f"# {header}\n# Host: {plan.host}   CVE: {plan.cve}\n"
                     f"# Review every line. Changes affect the RUNNING config "
                     f"only; run `save ns config` yourself once verified.\n")
            for c in cmds:
                fh.write(c + "\n")
        return p
    return (write("apply.batch", "vulnscan-ai mitigation (apply)", plan.commands),
            write("rollback.batch", "vulnscan-ai mitigation (ROLLBACK)",
                  list(reversed(plan.rollback_commands))))


StepCb = Optional[Callable[[Dict[str, object]], None]]


def _step(plan: NsPlan, on_step: StepCb, command: str, status: str,
          detail: str = "") -> Dict[str, object]:
    res = {"command": command, "status": status, "detail": detail[-1500:]}
    plan.steps.append(res)
    if on_step:
        on_step(res)
    return res


def _ok(rc: int, out: str) -> bool:
    return rc == 0 and not re.search(r"^\s*ERROR:", out, re.M)


def _exec(run: Runner, plan: NsPlan, on_step: StepCb, command: str,
          label: Optional[str] = None) -> bool:
    """Run one command, record it. A transport failure (ssh timeout, no ssh) is
    a failed step, never an escaping exception: callers must be able to roll back."""
    try:
        rc, out, err = run(plan.host, command)
    except NetscalerError as exc:
        _step(plan, on_step, label or command, "failed", f"transport error: {exc}")
        return False
    good = _ok(rc, out)
    _step(plan, on_step, label or command, "ok" if good else "failed", err or out)
    return good


def _run_cmds(run: Runner, host: str, cmds: List[str], plan: NsPlan,
              on_step: StepCb) -> int:
    """Run commands in order, stopping at the first failure. Returns how many
    SUCCEEDED (so a rollback only undoes what was actually applied)."""
    done = 0
    for c in cmds:
        if not _exec(run, plan, on_step, c):
            break
        done += 1
    return done


def _rollback(run: Runner, plan: NsPlan, on_step: StepCb,
              applied: Optional[int] = None, uncertain: bool = False,
              best_effort: bool = False) -> bool:
    """Undo the first `applied` commands (default: all), newest first. A failing
    inverse is recorded but does NOT stop the remaining ones. With `uncertain`,
    the inverse of the command that failed is also tried best-effort (an SSH
    error does not prove it never took effect). With `best_effort` (a retry
    from an unknown state) no inverse failure counts. The caller sets the
    run state."""
    n = len(plan.rollback_commands) if applied is None else applied
    todo = [(c, not best_effort) for c in plan.rollback_commands[:n]]
    if uncertain and n < len(plan.rollback_commands):
        todo.append((plan.rollback_commands[n], False))
    ok = True
    for c, required in reversed(todo):
        good = _exec(run, plan, on_step, c, "rollback: " + c)
        ok = ok and (good or not required)
    return ok


def _save(run: Runner, plan: NsPlan, on_step: StepCb) -> bool:
    return _exec(run, plan, on_step, "save ns config")


def apply_plan(cfg, plan: NsPlan, run_dir: str, run: Runner, *,
               dry_run: bool = False, on_step: StepCb = None) -> bool:
    """Apply the mitigation with rollback. Returns True on a verified, saved
    change (or a dry run). Never upgrades firmware; never saves a failed state."""
    host = plan.host
    if not is_authorized(cfg, host):
        raise NetscalerError(f"{host} is not in netscaler_targets")
    if not plan.auto_applicable:
        raise NetscalerError("this plan cannot be auto-applied: "
                             + ("; ".join(plan.blocked) or plan.fix_type))
    # Re-screen: the plan may have been hand-edited on disk since it was made.
    for c in plan.commands + plan.rollback_commands:
        why = screen_ns_command(c)
        if why:
            raise NetscalerError(f"`{c}` rejected: {why}")
    plan.steps = []

    role = parse_ha_role(_read(run, host, "show ha node"))
    _step(plan, on_step, "show ha node", "ok", f"role: {role}")
    if role == "secondary":
        raise NetscalerError("this is the HA SECONDARY; run against the primary "
                             "(config syncs to the secondary automatically)")
    before = health_snapshot(run, host)
    _step(plan, on_step, "health snapshot (before)", "ok", json.dumps(before))
    cfg_before = _read(run, host, "show ns runningConfig")
    p = os.path.join(run_dir, "running-config.before")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(cfg_before)
    _step(plan, on_step, "save running config locally", "ok", p)

    if dry_run:
        for c in plan.commands:
            _step(plan, on_step, c, "dry-run", "not executed")
        return True

    if getattr(cfg, "netscaler_appliance_backup", True):
        plan.backup_name = "vulnscan-" + time.strftime("%Y%m%d%H%M%S")
        if not _exec(run, plan, on_step,
                     f"create system backup {plan.backup_name} -level basic",
                     "create system backup"):
            plan.state = "failed"
            save_plan(run_dir, plan)
            return False

    plan.state = "applied"
    save_plan(run_dir, plan)             # record intent BEFORE changing anything

    def undo(applied: Optional[int] = None, uncertain: bool = False) -> bool:
        ok = _rollback(run, plan, on_step, applied=applied, uncertain=uncertain)
        plan.state = "rolled-back" if ok else "failed"
        save_plan(run_dir, plan)
        return False

    done = _run_cmds(run, host, plan.commands, plan, on_step)
    if done < len(plan.commands):
        _step(plan, on_step, "apply", "failed",
              f"{done}/{len(plan.commands)} applied; rolling those back")
        return undo(applied=done, uncertain=True)

    try:
        after = health_snapshot(run, host)
        problem = health_regressed(before, after)
    except NetscalerError as exc:
        after, problem = {}, f"appliance not answering: {exc}"
    _step(plan, on_step, "health check (after)", "failed" if problem else "ok",
          problem or json.dumps(after))
    if not problem and plan.verification:
        if not _exec(run, plan, on_step, plan.verification):
            problem = "the verification command failed"
    if problem:
        return undo()

    if not _save(run, plan, on_step):
        plan.state = "failed"            # live but unsaved: `--rollback` can undo it
        save_plan(run_dir, plan)
        return False
    plan.state = "applied"
    save_plan(run_dir, plan)
    return True


def rollback_run(cfg, run_id: str, run: Runner,
                 on_step: StepCb = None) -> Tuple[NsPlan, bool]:
    """Undo a mitigation (inverse commands, then save). Accepts 'applied', and
    'failed' (live state unknown: inverses are best-effort) and 'unsaved' (the
    inverses already ran; only the save is retried)."""
    plan, run_dir = load_plan(cfg, run_id)
    if not is_authorized(cfg, plan.host):
        raise NetscalerError(f"{plan.host} is not in netscaler_targets")
    if plan.state not in ("applied", "failed", "unsaved"):
        raise NetscalerError(f"run is '{plan.state}', nothing to roll back")
    for c in plan.rollback_commands:
        why = screen_ns_command(c)
        if why:
            raise NetscalerError(f"`{c}` rejected: {why}")
    plan.steps = []
    undone = True
    if plan.state != "unsaved":
        undone = _rollback(run, plan, on_step, best_effort=plan.state == "failed")
    if not undone:
        plan.state = "failed"
        ok = False
    elif _save(run, plan, on_step):
        plan.state, ok = "rolled-back", True
    else:
        plan.state, ok = "unsaved", False   # undone in running config, save pending
    save_plan(run_dir, plan)
    return plan, ok


# --------------------------------------------------------------------------- #
# Read-only collection
# --------------------------------------------------------------------------- #
def check(host: str, run: Runner) -> Dict[str, str]:
    """Connectivity + identity probe (read-only). Confirms that `ssh <host>
    <cmd>` really reaches the NetScaler CLI."""
    version = parse_version(_read(run, host, "show ns version"))
    ha = parse_ha_role(_read(run, host, "show ha node"))
    return {"host": host, "release": version["release"],
            "build": version["build"], "version": version["raw"], "ha": ha}


def fetch_config(host: str, run: Runner) -> str:
    return _read(run, host, "show ns runningConfig")


def prepare_config_for_ai(raw: str) -> Tuple[str, int]:
    red, n = redact_config(raw)
    if len(red) > MAX_CONFIG_CHARS:
        red = red[:MAX_CONFIG_CHARS] + "\n# ... truncated ..."
    return red, n
