# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 techhack
"""Open-source backport planner: an interim local fix for a CVE with no vendor
update yet.

Flow (one installed RPM package, one CVE):

  1. Fetch the EXACT source RPM of the installed build (signature-checked).
  2. Unpack + `%prep` it inside a podman container (never on the host).
  3. Get the upstream fix: commit URLs from the CVE's NVD references, or
     `--patch-url` / `--patch-file`. If it applies cleanly (no fuzz) the AI is
     not needed; otherwise the AI *backports* it to this source version. The AI
     never writes a fix from scratch -- with no upstream patch there is nothing
     to install, export only.
  4. Screen the diff (paths, binaries, spec, file set), build the RPMs in the
     container with the patch added and `Release` suffixed `.vulnscan1`.
  5. Operator chooses: [1] export, [2] build + install, [3] skip.
     Install saves the exact original RPMs of EVERY installed subpackage first
     and refuses without them; any failure or rollback is `dnf downgrade` from
     those saved files.

A successful build is NOT proof the CVE is fixed (only the package's own
`%check` ran). The result is a locally-patched, vendor-unsupported package; a
later vendor build with a higher release supersedes it automatically.

Everything external goes through an injectable argv runner (no shell).
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Set, Tuple

from .ai import AIProvider, extract_json

# (argv, timeout_seconds) -> (returncode, stdout, stderr). Injected in tests.
Runner = Callable[[List[str], int], Tuple[int, str, str]]

SUFFIX = ".vulnscan1"
PATCH_NUM = 9000
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,100}$")
MAX_PATCH_BYTES = 1_000_000
MAX_FILE_BYTES = 80_000
MAX_AI_BYTES = 200_000

# Never rebuilt/installed by this tool, whatever the CVE.
EXCLUDED = ("kernel*", "glibc*", "systemd*", "rpm", "rpm-*", "dnf*", "libdnf*",
            "microdnf*", "shim*", "grub2*", "dracut*", "selinux-policy*",
            "glibc", "bash", "coreutils")
# Crypto modules: on a FIPS host a rebuilt module is no longer the validated
# one, so these are export-only there.
CRYPTO = ("openssl*", "gnutls*", "nss*", "libgcrypt*", "nettle*", "libkcapi*",
          "openssh*", "krb5*")


class SrcpatchError(Exception):
    pass


# --------------------------------------------------------------------------- #
# Runner
# --------------------------------------------------------------------------- #
def make_runner() -> Runner:
    import subprocess

    def run(argv: List[str], timeout: int = 600) -> Tuple[int, str, str]:
        try:
            p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, timeout=timeout, check=False)
        except FileNotFoundError as exc:
            raise SrcpatchError(f"{argv[0]} is not installed") from exc
        except subprocess.TimeoutExpired as exc:
            raise SrcpatchError(f"timed out: {' '.join(argv[:3])}...") from exc
        return p.returncode, p.stdout, p.stderr
    return run


# --------------------------------------------------------------------------- #
# RPM version ordering (so our build supersedes nothing it shouldn't)
# --------------------------------------------------------------------------- #
def rpmvercmp(a: str, b: str) -> int:
    ta = re.findall(r"[0-9]+|[A-Za-z]+", a)
    tb = re.findall(r"[0-9]+|[A-Za-z]+", b)
    for x, y in zip(ta, tb):
        if x.isdigit() and y.isdigit():
            if int(x) != int(y):
                return 1 if int(x) > int(y) else -1
        elif x.isdigit() != y.isdigit():
            return 1 if x.isdigit() else -1        # numeric segment is newer
        elif x != y:
            return 1 if x > y else -1
    if len(ta) == len(tb):
        return 0
    return 1 if len(ta) > len(tb) else -1


def evr_cmp(a: Tuple[str, str, str], b: Tuple[str, str, str]) -> int:
    ea, eb = int(a[0] or 0), int(b[0] or 0)
    if ea != eb:
        return 1 if ea > eb else -1
    return rpmvercmp(a[1], b[1]) or rpmvercmp(a[2], b[2])


# --------------------------------------------------------------------------- #
# Policy
# --------------------------------------------------------------------------- #
def package_policy(srcname: str, fips: bool) -> Tuple[str, str]:
    """('blocked'|'export-only'|'ok', reason)."""
    if any(fnmatch.fnmatch(srcname, p) for p in EXCLUDED):
        return "blocked", f"{srcname} is core system software; never rebuilt by this tool"
    if fips and any(fnmatch.fnmatch(srcname, p) for p in CRYPTO):
        return "export-only", ("FIPS mode is on: a rebuilt crypto module is no "
                               "longer the validated one")
    return "ok", ""


def localpkg_gpgcheck_enabled(dnf_conf: str = "/etc/dnf/dnf.conf") -> bool:
    try:
        with open(dnf_conf, encoding="utf-8") as fh:
            for line in fh:
                m = re.match(r"\s*localpkg_gpgcheck\s*=\s*(\S+)", line, re.I)
                if m:
                    return m.group(1).lower() in ("1", "true", "yes")
    except OSError:
        pass
    return False


# --------------------------------------------------------------------------- #
# Installed package resolution
# --------------------------------------------------------------------------- #
_QF = "%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\n"


@dataclass
class Pkg:
    name: str
    epoch: str
    version: str
    release: str
    arch: str
    srpm: str

    @property
    def nvra(self) -> str:
        return f"{self.name}-{self.version}-{self.release}.{self.arch}"

    @property
    def evr(self) -> Tuple[str, str, str]:
        return (self.epoch, self.version, self.release)


def _parse_pkgs(out: str) -> List[Pkg]:
    pkgs = []
    for line in out.splitlines():
        f = line.split("\t")
        if len(f) == 6 and f[0] != "gpg-pubkey":
            pkgs.append(Pkg(f[0], "" if f[1] in ("(none)", "0") else f[1],
                            f[2], f[3], f[4], f[5]))
    return pkgs


def srpm_nvr(srpm: str) -> Tuple[str, str, str]:
    base = re.sub(r"\.src\.rpm$", "", srpm)
    parts = base.rsplit("-", 2)
    if len(parts) != 3:
        raise SrcpatchError(f"cannot parse source rpm name {srpm!r}")
    return parts[0], parts[1], parts[2]


def resolve_installed(run: Runner, package: str) -> Tuple[Pkg, List[Pkg]]:
    """(the named package, every installed subpackage of the same source rpm)."""
    if not PKG_RE.match(package or ""):
        raise SrcpatchError(f"invalid package name: {package!r}")
    rc, out, err = run(["rpm", "-q", "--qf", _QF, package], 60)
    pk = _parse_pkgs(out) if rc == 0 else []
    if not pk or pk[0].srpm in ("(none)", ""):
        raise SrcpatchError(f"{package} is not an installed distro package")
    rc, out, _ = run(["rpm", "-qa", "--qf", _QF], 120)
    subs = [p for p in _parse_pkgs(out) if p.srpm == pk[0].srpm]
    return pk[0], sorted(subs, key=lambda p: (p.name, p.arch))


def dist_of(release: str) -> str:
    m = re.search(r"\.el\d+(?:_\d+)?", release)
    if not m:
        raise SrcpatchError(f"cannot derive the dist tag from release {release!r}")
    return m.group(0)


# --------------------------------------------------------------------------- #
# Upstream patch discovery + patch handling
# --------------------------------------------------------------------------- #
_COMMIT_RES = (
    re.compile(r"^(https://github\.com/[\w.-]+/[\w.-]+/commit/[0-9a-f]{7,40})$"),
    re.compile(r"^(https://gitlab\.[\w.-]+/[\w./-]+/-/commit/[0-9a-f]{7,40})$"),
)


def commit_patch_urls(refs: List[str], limit: int = 3) -> List[str]:
    out: List[str] = []
    for r in refs:
        r = r.split("#")[0].split("?")[0].rstrip("/")
        for rx in _COMMIT_RES:
            m = rx.match(r)
            if m:
                u = m.group(1) + ".patch"
                if u not in out:
                    out.append(u)
    return out[:limit]


def fetch_patch(url: str) -> str:
    from . import http
    if not url.startswith("https://"):
        raise SrcpatchError("patch URLs must be https://")
    raw = http.get_bytes(url, timeout=60)
    if len(raw) > MAX_PATCH_BYTES:
        raise SrcpatchError(f"patch from {url} is larger than {MAX_PATCH_BYTES} bytes")
    text = raw.decode("utf-8", errors="replace")
    if not re.search(r"^(diff --git |--- )", text, re.M):
        raise SrcpatchError(f"{url} does not look like a patch")
    return text


def nvd_references(cfg, cve: str) -> List[str]:
    from . import http
    headers = {"apiKey": cfg.nvd_api_key} if cfg.nvd_api_key else {}
    data = http.get_json(f"{cfg.nvd_api}?cveId={cve}", headers=headers,
                         timeout=cfg.timeout)
    refs: List[str] = []
    for v in (data.get("vulnerabilities") or [])[:1]:
        for r in (v.get("cve", {}).get("references") or []):
            if r.get("url"):
                refs.append(str(r["url"]))
    return refs


_SKIP_PATH = re.compile(r"(^|/)(tests?|testsuite|t|doc|docs|man|examples?)/|"
                        r"(^|/)(CHANGES|NEWS|ChangeLog|README)[^/]*$", re.I)


_HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")


def patch_paths(text: str) -> List[str]:
    """File paths from the diff HEADERS only. Hunk bodies are skipped by their
    line counts, so a removed line such as `-- comment` or an added `++ x` is
    never mistaken for a `---`/`+++` header."""
    lines = text.splitlines()
    paths: List[str] = []

    def add(h: str) -> None:
        tok = h.split()[0] if h.split() else ""
        if tok.startswith(("a/", "b/")):
            tok = tok[2:]
        if tok and tok != "/dev/null" and tok not in paths:
            paths.append(tok)

    i = 0
    while i < len(lines):
        ln = lines[i]
        m = _HUNK_RE.match(ln)
        if m:
            old = int(m.group(1)) if m.group(1) is not None else 1
            new = int(m.group(2)) if m.group(2) is not None else 1
            i += 1
            while i < len(lines) and (old > 0 or new > 0):
                c = lines[i][:1]
                if c == "-":
                    old -= 1
                elif c == "+":
                    new -= 1
                elif c in (" ", ""):
                    old -= 1
                    new -= 1
                i += 1                       # '\\ No newline...' counts for neither
            continue
        if ln.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            add(ln[4:])
            add(lines[i + 1][4:])
            i += 2
            continue
        i += 1
    return paths


def filter_patch(text: str) -> Tuple[str, List[str], List[str]]:
    """Drop test/doc/changelog file diffs from a git-format patch (they often do
    not apply to a distro source tree and are irrelevant to the fix).
    Returns (patch, kept_paths, dropped_paths)."""
    if "\ndiff --git " not in "\n" + text:
        return text, patch_paths(text), []
    chunks = re.split(r"(?m)^(?=diff --git )", text)
    head, body = (chunks[0], chunks[1:]) if not chunks[0].startswith("diff --git") \
        else ("", chunks)
    kept, dropped_p, kept_p = [], [], []
    for c in body:
        m = re.match(r"diff --git a/(\S+) b/(\S+)", c)
        path = m.group(2) if m else ""
        if path and _SKIP_PATH.search(path):
            dropped_p.append(path)
        else:
            kept.append(c)
            if path:
                kept_p.append(path)
    return "".join(kept), kept_p, dropped_p


def screen_patch(text: str, allowed: Optional[Set[str]] = None) -> Optional[str]:
    """Reason the diff must not be used, or None."""
    if not text.strip():
        return "empty patch"
    if len(text) > MAX_PATCH_BYTES:
        return "patch too large"
    if "\x00" in text:
        return "binary content"
    if re.search(r"^(GIT binary patch|Binary files )", text, re.M):
        return "binary change"
    if re.search(r"^(new|old) file mode 120000", text, re.M) or \
            re.search(r"^(rename|copy) (from|to) ", text, re.M):
        return "symlink/rename/copy not allowed"
    paths = patch_paths(text)
    if not paths:
        return "no file paths found (is this a unified diff?)"
    for p in paths:
        if p.startswith("/") or ".." in p.split("/") or "\\" in p:
            return f"unsafe path {p!r}"
        if p.endswith(".spec") or p.endswith((".rpm", ".so", ".a", ".o")):
            return f"spec/binary file {p!r} not allowed"
        if allowed is not None and p not in allowed:
            return f"{p!r} is outside the upstream patch's file set"
    return None


# --------------------------------------------------------------------------- #
# Spec editing
# --------------------------------------------------------------------------- #
def _applies_all_patches(prep_body: str) -> bool:
    """True only if %prep demonstrably applies EVERY PatchN automatically:
    `%autosetup` without -N, or `%autopatch` without a range/selection. With
    `-N`, `-m/-M` or explicit patch numbers a new patch would be silently skipped."""
    for ln in prep_body.splitlines():
        t = ln.strip()
        if re.match(r"%autosetup\b", t) and not re.search(r"\s-\w*N", t):
            return True
        if re.match(r"%autopatch\b", t) and not re.search(r"\s-\w*[mM]\b|\s\d", t):
            return True
    return False


def edit_spec(spec: str, patch_name: str) -> str:
    """Add the patch + suffix the Release. Pure function."""
    lines = spec.splitlines(keepends=True)
    out: List[str] = []
    rel_done = False
    last_src = -1
    max_patch = -1
    for i, ln in enumerate(lines):
        m = re.match(r"^(Release:\s*)(.*?)(\s*)$", ln)
        if m and not rel_done:
            val = m.group(2)
            if SUFFIX not in val:
                ln = f"{m.group(1)}{val}{SUFFIX}\n"
            rel_done = True
        if re.match(r"^(Source|Patch)\d*\s*:", ln):
            last_src = i
        pm = re.match(r"^Patch(\d+)\s*:", ln)
        if pm:
            max_patch = max(max_patch, int(pm.group(1)))
        out.append(ln)
    if not rel_done:
        raise SrcpatchError("spec has no Release: line")
    if last_src < 0:
        raise SrcpatchError("spec has no Source/Patch lines to anchor the patch")
    num = max(PATCH_NUM, max_patch + 1)
    out.insert(last_src + 1, f"Patch{num}: {patch_name}\n")
    text = "".join(out)
    prep = re.search(r"(?m)^%prep\b.*$", text)
    if not prep:
        raise SrcpatchError("spec has no %prep section")
    nxt = re.search(r"(?m)^%(build|generate_buildrequires|conf)\b", text[prep.end():])
    prep_body = text[prep.end(): prep.end() + nxt.start()] if nxt else text[prep.end():]
    if not _applies_all_patches(prep_body):
        if not nxt:
            raise SrcpatchError("cannot find the end of %prep")
        pos = prep.end() + nxt.start()
        text = text[:pos] + f"%patch -P {num} -p1\n\n" + text[pos:]
    return text


# --------------------------------------------------------------------------- #
# Plan + run directory
# --------------------------------------------------------------------------- #
@dataclass
class SpPlan:
    run_id: str = ""
    package: str = ""
    srcname: str = ""
    srcnvr: str = ""
    cve: str = ""
    dist: str = ""
    installed: List[Dict[str, str]] = field(default_factory=list)
    patch_origin: str = ""          # upstream-direct | ai-backport | user-file
    patch_urls: List[str] = field(default_factory=list)
    patch_files: List[str] = field(default_factory=list)
    patch_text: str = ""
    summary: str = ""
    explanation: str = ""
    confidence: float = 0.0
    provider: str = ""
    model: str = ""
    export_only: str = ""           # non-empty = reason install is not allowed
    built: List[str] = field(default_factory=list)
    state: str = "proposed"   # proposed|built|installed|rolled-back|failed
    steps: List[Dict[str, object]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, object]) -> "SpPlan":
        known = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in d.items() if k in known})


def runs_dir(cfg) -> str:
    return os.path.join(cfg.state_dir, "srcpatch")


def new_run_dir(cfg, package: str) -> Tuple[str, str]:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"{ts}-{re.sub(r'[^A-Za-z0-9._+-]', '_', package)}"
    path = os.path.join(runs_dir(cfg), run_id)
    os.makedirs(path, mode=0o700, exist_ok=True)
    return run_id, path


def save_plan(run_dir: str, plan: SpPlan) -> None:
    fd = os.open(os.path.join(run_dir, "plan.json"),
                 os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(plan.to_dict(), fh, indent=2)


def load_plan(cfg, run_id: str) -> Tuple[SpPlan, str]:
    if not re.fullmatch(r"[A-Za-z0-9._+-]+", run_id or ""):
        raise SrcpatchError(f"invalid run id: {run_id!r}")
    run_dir = os.path.join(runs_dir(cfg), run_id)
    try:
        with open(os.path.join(run_dir, "plan.json"), encoding="utf-8") as fh:
            return SpPlan.from_dict(json.load(fh)), run_dir
    except (OSError, ValueError) as exc:
        raise SrcpatchError(f"no such run {run_id!r}: {exc}") from exc


def list_runs(cfg) -> List[SpPlan]:
    out: List[SpPlan] = []
    try:
        names = sorted(os.listdir(runs_dir(cfg)))
    except OSError:
        return out
    for n in names:
        try:
            out.append(load_plan(cfg, n)[0])
        except SrcpatchError:
            continue
    return out


StepCb = Optional[Callable[[Dict[str, object]], None]]


def _step(plan: SpPlan, cb: StepCb, command: str, status: str,
          detail: str = "") -> None:
    res = {"command": command, "status": status, "detail": detail[-1200:]}
    plan.steps.append(res)
    if cb:
        cb(res)


def _must(run: Runner, plan: SpPlan, cb: StepCb, argv: List[str], timeout: int,
          label: Optional[str] = None) -> str:
    rc, out, err = run(argv, timeout)
    _step(plan, cb, label or " ".join(shlex.quote(a) for a in argv)[:200],
          "ok" if rc == 0 else "failed", (err or out))
    if rc != 0:
        raise SrcpatchError(f"{label or argv[0]} failed: {(err or out).strip()[-300:]}")
    return out


# --------------------------------------------------------------------------- #
# Container steps
# --------------------------------------------------------------------------- #
def container_image(cfg, dist: str) -> str:
    if getattr(cfg, "srcpatch_image", None):
        return cfg.srcpatch_image
    m = re.match(r"\.el(\d+)", dist)
    return f"almalinux:{m.group(1) if m else '9'}"


def _podman(run: Runner, image: str, work: str, script: str,
            timeout: int) -> Tuple[int, str, str]:
    return run(["podman", "run", "--rm", "--security-opt", "label=disable",
                "-v", f"{work}:/work", image, "bash", "-ec", script], timeout)


def find_tree(build_dir: str) -> str:
    """The unpacked source directory inside rpmbuild/BUILD (rpm 4.16: BUILD/<n-v>,
    rpm 4.20: BUILD/<n-v>-build/<n-v>)."""
    try:
        ents = [e for e in sorted(os.listdir(build_dir))
                if os.path.isdir(os.path.join(build_dir, e))]
    except OSError as exc:
        raise SrcpatchError(f"no BUILD dir: {exc}") from exc
    if len(ents) == 1 and ents[0].endswith("-build"):
        sub = os.path.join(build_dir, ents[0])
        inner = [e for e in sorted(os.listdir(sub))
                 if os.path.isdir(os.path.join(sub, e))]
        if len(inner) == 1:
            return os.path.join(sub, inner[0])
    if len(ents) == 1:
        return os.path.join(build_dir, ents[0])
    raise SrcpatchError(f"cannot identify the source tree in {build_dir}: {ents}")


def prepare_source(cfg, run: Runner, plan: SpPlan, run_dir: str,
                   cb: StepCb = None) -> str:
    """Download the exact SRPM, verify it, unpack+%prep in a container.
    Returns the source tree path (host side, read-only use)."""
    src_dir = os.path.join(run_dir, "src")
    os.makedirs(src_dir, exist_ok=True)
    _must(run, plan, cb, ["dnf", "download", "--source", "--enablerepo=*-source",
                          "--destdir", src_dir, plan.srcnvr], 900,
          f"download source {plan.srcnvr}")
    srpm = os.path.join(src_dir, plan.srcnvr + ".src.rpm")
    if not os.path.isfile(srpm):
        raise SrcpatchError(f"the exact source rpm {plan.srcnvr} is not available "
                            f"from the configured source repos; refusing to "
                            f"patch different code")
    out = _must(run, plan, cb, ["rpm", "-K", srpm], 60, "verify source rpm signature")
    if not _sig_ok(out, 1):
        raise SrcpatchError("source rpm signature is not verified "
                            "(is the distro GPG key imported?)")
    script = (
        "set -e; dnf -y install rpm-build >/dev/null; "
        "rpm -ivh --define '_topdir /work/rpmbuild' /work/src/"
        + shlex.quote(os.path.basename(srpm)) + " >/dev/null; "
        "spec=$(ls /work/rpmbuild/SPECS/*.spec | head -1); "
        f"rpmbuild -bp --nodeps --define '_topdir /work/rpmbuild' "
        f"--define 'dist {plan.dist}' \"$spec\""
    )
    rc, o, e = _podman(run, container_image(cfg, plan.dist), run_dir, script, 1800)
    _step(plan, cb, "container: unpack + %prep", "ok" if rc == 0 else "failed", e or o)
    if rc != 0:
        raise SrcpatchError("could not prepare the source in the container")
    return find_tree(os.path.join(run_dir, "rpmbuild", "BUILD"))


def apply_check(run: Runner, tree: str, patch_file: str) -> Tuple[bool, str]:
    rc, out, err = run(["patch", "-p1", "-F0", "--dry-run", "--no-backup-if-mismatch",
                        "-d", tree, "-i", patch_file], 60)
    return rc == 0, (out + err)[-1500:]


# --------------------------------------------------------------------------- #
# AI backport
# --------------------------------------------------------------------------- #
SYSTEM_PROMPT = """You are a senior C/open-source security engineer backporting \
an UPSTREAM security fix to an older distro source tree.

Rules:
- You are given the upstream patch and the CURRENT contents of the files it \
touches in the distro's source tree. Produce the same fix for these files. Do \
not invent a different fix, do not refactor, do not touch other files.
- Output a unified diff with `a/` and `b/` path prefixes relative to the tree \
root (applies with `patch -p1`), with correct hunk headers and enough context \
lines taken VERBATIM from the files shown. Only files from the upstream patch.
- No binary changes, renames, symlinks, spec files, tests or documentation.
- If the fix cannot be backported with confidence, return an empty patch.

Respond with ONLY a JSON object:
{"patch": "<unified diff or empty string>", "summary": "<one line>", \
"explanation": "<what changed and what differs from upstream>", \
"confidence": 0.0}"""


def build_brief(cve: str, advisory: str, upstream: str,
                files: Dict[str, str], prev_error: Optional[str]) -> str:
    parts = [f"CVE: {cve}", "", "--- Advisory ---", advisory.strip() or "(none)",
             "", "--- Upstream patch ---", upstream]
    for path, content in files.items():
        parts += ["", f"--- Current file: {path} ---", content]
    if prev_error:
        parts += ["", "--- Your previous diff failed `patch --dry-run`: ---", prev_error]
    return "\n".join(parts)


def read_target_files(tree: str, paths: List[str]) -> Dict[str, str]:
    files: Dict[str, str] = {}
    total = 0
    for p in paths:
        full = os.path.realpath(os.path.join(tree, p))
        if not full.startswith(os.path.realpath(tree) + os.sep):
            raise SrcpatchError(f"unsafe path {p!r}")
        if not os.path.isfile(full):
            continue                                   # new file in the patch
        with open(full, encoding="utf-8", errors="replace") as fh:
            data = fh.read()
        if len(data) > MAX_FILE_BYTES:
            raise SrcpatchError(f"{p} is larger than {MAX_FILE_BYTES} bytes; "
                                f"too big to backport with the AI (export only)")
        total += len(data)
        if total > MAX_AI_BYTES:
            raise SrcpatchError("touched files exceed the AI size budget")
        files[p] = data
    return files


def ai_backport(provider: AIProvider, run: Runner, tree: str, run_dir: str,
                cve: str, advisory: str, upstream: str, upstream_paths: List[str],
                plan: SpPlan) -> bool:
    files = read_target_files(tree, upstream_paths)
    err: Optional[str] = None
    allowed = set(upstream_paths)
    for _ in range(2):                                   # one retry with the error
        text = provider.complete(SYSTEM_PROMPT,
                                 build_brief(cve, advisory, upstream, files, err))
        data = extract_json(text)
        patch = str(data.get("patch") or "")
        plan.summary = str(data.get("summary") or "")[:300]
        plan.explanation = str(data.get("explanation") or "")[:3000]
        try:
            plan.confidence = float(data.get("confidence", 0.0) or 0.0)
        except (TypeError, ValueError):
            plan.confidence = 0.0
        plan.provider, plan.model = provider.name, provider.model
        if not patch.strip():
            err = "empty patch returned"
            break
        if not patch.endswith("\n"):
            patch += "\n"
        why = screen_patch(patch, allowed)
        if why:
            err = f"rejected: {why}"
            continue
        pf = os.path.join(run_dir, "candidate.patch")
        with open(pf, "w", encoding="utf-8") as fh:
            fh.write(patch)
        ok, msg = apply_check(run, tree, pf)
        if ok:
            plan.patch_text, plan.patch_origin = patch, "ai-backport"
            plan.patch_files = patch_paths(patch)
            return True
        err = msg
    return False


# --------------------------------------------------------------------------- #
# Build
# --------------------------------------------------------------------------- #
def build_rpms(cfg, run: Runner, plan: SpPlan, run_dir: str,
               cb: StepCb = None) -> List[str]:
    """Add the patch to the unpacked spec and build in the container.
    Returns the built RPM file paths (binary rpms only)."""
    specs = [f for f in os.listdir(os.path.join(run_dir, "rpmbuild", "SPECS"))
             if f.endswith(".spec")]
    if len(specs) != 1:
        raise SrcpatchError("expected exactly one spec file")
    spec_path = os.path.join(run_dir, "rpmbuild", "SPECS", specs[0])
    pname = f"vulnscan-{plan.cve}.patch"
    with open(spec_path, encoding="utf-8") as fh:
        new = edit_spec(fh.read(), pname)
    with open(spec_path, "w", encoding="utf-8") as fh:
        fh.write(new)
    with open(os.path.join(run_dir, "rpmbuild", "SOURCES", pname), "w",
              encoding="utf-8") as fh:
        fh.write(plan.patch_text)
    nocheck = " --nocheck" if getattr(cfg, "srcpatch_skip_check", False) else ""
    script = (
        "set -e; dnf -y install rpm-build dnf-plugins-core >/dev/null; "
        "dnf config-manager --set-enabled crb >/dev/null 2>&1 || true; "
        f"spec=/work/rpmbuild/SPECS/{shlex.quote(specs[0])}; "
        # Prove %prep really applies our patch (a spec can add a Patch: line that
        # nothing applies); a build that silently skips it would ship vulnerable code.
        "rpmbuild -bp --nodeps --define '_topdir /work/rpmbuild' "
        f"--define 'dist {plan.dist}' \"$spec\" > /work/prep-verify.log 2>&1 || "
        "{ tail -20 /work/prep-verify.log >&2; exit 1; }; "
        f"grep -qF -- {shlex.quote(pname)} /work/prep-verify.log || "
        "{ echo 'the patch was NOT applied by %prep' >&2; exit 42; }; "
        "dnf -y builddep --define '_topdir /work/rpmbuild' "
        f"--define 'dist {plan.dist}' \"$spec\" >/dev/null; "
        f"rpmbuild -bb{nocheck} --define '_topdir /work/rpmbuild' "
        f"--define 'dist {plan.dist}' \"$spec\""
    )
    rc, o, e = _podman(run, container_image(cfg, plan.dist), run_dir, script, 7200)
    _step(plan, cb, "container: builddep + rpmbuild (runs %check)",
          "ok" if rc == 0 else "failed", e or o)
    if rc != 0:
        raise SrcpatchError("the build failed (see the run directory); nothing installed")
    out: List[str] = []
    rpm_root = os.path.join(run_dir, "rpmbuild", "RPMS")
    for dp, _, fns in os.walk(rpm_root):
        out += [os.path.join(dp, f) for f in sorted(fns) if f.endswith(".rpm")]
    if not out:
        raise SrcpatchError("the build produced no rpms")
    return out


def _sig_ok(rpm_k_output: str, n: int) -> bool:
    """`rpm -K` prints '<path>: digests signatures OK' per good file. Judge only
    the verdict after the last ': ' on each line -- never the path, which may
    legitimately contain words like 'bad'."""
    good = 0
    for line in rpm_k_output.splitlines():
        if ": " not in line:
            continue
        verdict = line.rsplit(": ", 1)[1].strip()
        if verdict == "digests signatures OK":
            good += 1
        else:
            return False
    return good >= n


def _query_rpm(run: Runner, path: str) -> Pkg:
    rc, out, err = run(["rpm", "-qp", "--qf", _QF, path], 60)
    pk = _parse_pkgs(out) if rc == 0 else []
    if not pk:
        raise SrcpatchError(f"cannot read {path}: {err.strip()[:200]}")
    return pk[0]


def check_built_set(run: Runner, plan: SpPlan, built: List[str]) -> Dict[str, str]:
    """The built rpms must cover every installed subpackage, carry the expected
    release, and sort ABOVE the installed build. Returns {name.arch: path}."""
    by_key: Dict[str, str] = {}
    for path in built:
        pk = _query_rpm(run, path)
        by_key[f"{pk.name}.{pk.arch}"] = path
        for inst in plan.installed:
            if inst["name"] == pk.name and inst["arch"] == pk.arch:
                want = inst["release"] + SUFFIX
                if pk.release != want:
                    raise SrcpatchError(
                        f"{pk.name}: built release {pk.release} != expected {want} "
                        f"(dist tag mismatch would make this a downgrade)")
                if pk.version != inst["version"]:
                    raise SrcpatchError(f"{pk.name}: version changed on rebuild")
                if evr_cmp((inst["epoch"], pk.version, pk.release),
                           (inst["epoch"], inst["version"], inst["release"])) <= 0:
                    raise SrcpatchError(f"{pk.name}: built package does not sort "
                                        f"above the installed one")
    missing = [f"{i['name']}.{i['arch']}" for i in plan.installed
               if f"{i['name']}.{i['arch']}" not in by_key]
    if missing:
        raise SrcpatchError("the build does not cover installed subpackages "
                            f"{missing}; a partial upgrade could break "
                            f"dependencies, so nothing will be installed")
    return {f"{i['name']}.{i['arch']}": by_key[f"{i['name']}.{i['arch']}"]
            for i in plan.installed}


# --------------------------------------------------------------------------- #
# Install / rollback (dnf; originals saved first)
# --------------------------------------------------------------------------- #
def save_originals(run: Runner, plan: SpPlan, run_dir: str, cb: StepCb) -> List[str]:
    orig = os.path.join(run_dir, "orig")
    os.makedirs(orig, exist_ok=True)
    specs = [f"{i['name']}-{i['version']}-{i['release']}.{i['arch']}"
             for i in plan.installed]
    _must(run, plan, cb, ["dnf", "download", "--destdir", orig] + specs, 900,
          "save the original rpms (for rollback)")
    files = []
    for i in plan.installed:
        f = os.path.join(orig, f"{i['name']}-{i['version']}-{i['release']}.{i['arch']}.rpm")
        if not os.path.isfile(f):
            raise SrcpatchError(f"original rpm for {i['name']} could not be saved "
                                f"({f}); refusing to install without a rollback path")
        files.append(f)
    out = _must(run, plan, cb, ["rpm", "-K"] + files, 120, "verify the saved originals")
    if not _sig_ok(out, len(files)):
        raise SrcpatchError("a saved original rpm failed signature verification")
    return files


def _installed_now(run: Runner) -> Dict[str, str]:
    rc, out, _ = run(["rpm", "-qa", "--qf", _QF], 120)
    return {f"{p.name}.{p.arch}": p.release for p in _parse_pkgs(out)}


def install_plan(cfg, run: Runner, plan: SpPlan, run_dir: str, built: List[str],
                 fips: bool, cb: StepCb = None) -> bool:
    """Install the built set; on any failure downgrade from the saved originals."""
    pol, why = package_policy(plan.srcname, fips)
    if pol != "ok":
        raise SrcpatchError(why)
    if localpkg_gpgcheck_enabled():
        raise SrcpatchError("dnf has localpkg_gpgcheck enabled; the unsigned local "
                            "build would be rejected")
    paths = check_built_set(run, plan, built)
    origs = save_originals(run, plan, run_dir, cb)
    plan.state = "built"
    plan.built = list(paths.values())
    save_plan(run_dir, plan)
    try:
        rc, out, err = run(["dnf", "-y", "install"] + list(paths.values()), 1800)
    except SrcpatchError as exc:            # timeout: the transaction may be half done
        rc, out, err = 1, "", f"transport error: {exc}"
    _step(plan, cb, "dnf install (built rpms)", "ok" if rc == 0 else "failed", err or out)
    good = rc == 0
    if good:
        try:
            now = _installed_now(run)
        except SrcpatchError:
            now = {}
        for i in plan.installed:
            if now.get(f"{i['name']}.{i['arch']}") != i["release"] + SUFFIX:
                good = False
                _step(plan, cb, f"verify {i['name']}", "failed",
                      "installed release is not the patched build")
    if good:
        plan.state = "installed"
        save_plan(run_dir, plan)
        return True
    ok = _undo_install(run, plan, run_dir, cb)
    plan.state = "rolled-back" if ok else "failed"
    save_plan(run_dir, plan)
    return False


def _orig_file(run_dir: str, i: Dict[str, str]) -> str:
    return os.path.join(run_dir, "orig",
                        f"{i['name']}-{i['version']}-{i['release']}.{i['arch']}.rpm")


def _undo_install(run: Runner, plan: SpPlan, run_dir: str, cb: StepCb) -> bool:
    """Bring every subpackage back to its original build. Only the ones that
    actually differ are downgraded (dnf refuses a no-op), so this is also safe
    to retry from an unknown or half-installed state."""
    try:
        now = _installed_now(run)
    except SrcpatchError:
        now = {}                                  # unknown: downgrade everything
    differ = [i for i in plan.installed
              if now.get(f"{i['name']}.{i['arch']}") != i["release"]]
    if now and not differ:
        _step(plan, cb, "rollback: nothing to undo", "ok",
              "every package is already at its original build")
        return True
    files = [_orig_file(run_dir, i) for i in (differ or plan.installed)]
    if not all(os.path.isfile(f) for f in files):
        _step(plan, cb, "rollback", "failed", "saved original rpms are missing")
        return False
    try:
        rc, out, err = run(["dnf", "-y", "downgrade"] + files, 1800)
    except SrcpatchError as exc:
        rc, out, err = 1, "", f"transport error: {exc}"
    _step(plan, cb, "rollback: dnf downgrade (saved originals)",
          "ok" if rc == 0 else "failed", err or out)
    return rc == 0


def rollback_run(cfg, run_id: str, run: Runner,
                 cb: StepCb = None) -> Tuple[SpPlan, bool]:
    """Undo an installed local patch. Also accepts 'failed' and 'built' (an
    interrupted install or a failed earlier rollback) -- retryable."""
    plan, run_dir = load_plan(cfg, run_id)
    if plan.state not in ("installed", "failed", "built"):
        raise SrcpatchError(f"run is '{plan.state}', nothing to roll back")
    plan.steps = []
    ok = _undo_install(run, plan, run_dir, cb)
    plan.state = "rolled-back" if ok else "failed"
    save_plan(run_dir, plan)
    return plan, ok


def export_patch(plan: SpPlan, run_dir: str) -> str:
    p = os.path.join(run_dir, f"vulnscan-{plan.cve}.patch")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(plan.patch_text)
    return p


def needs_restart(run: Runner) -> str:
    try:
        rc, out, _ = run(["needs-restarting", "-s"], 60)
    except SrcpatchError:
        return ""
    return out.strip() if rc == 0 else ""
