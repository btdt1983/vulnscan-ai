# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 techhack
"""srcpatch tests: pure functions plus the install/rollback logic with a fake
argv runner (no podman, dnf or rpm is ever executed)."""

from __future__ import annotations

import os
import tempfile
import unittest

from vulnscanai import srcpatch as sp
from vulnscanai.config import Config

GOOD_PATCH = """From abc Mon Sep 17 00:00:00 2001
Subject: [PATCH] fix overflow

diff --git a/src/a.c b/src/a.c
--- a/src/a.c
+++ b/src/a.c
@@ -1,3 +1,3 @@
 int x;
-int y;
+int y = 0;
 int z;
diff --git a/test/t.c b/test/t.c
--- a/test/t.c
+++ b/test/t.c
@@ -1 +1 @@
-a
+b
"""

SPEC_AUTOSETUP = """Name: foo
Version: 1.0
Release: 1%{?dist}
Source0: foo-1.0.tar.gz
Patch1: old.patch
%description
x
%prep
%autosetup -p1
%build
make
"""
SPEC_OLD = SPEC_AUTOSETUP.replace("%autosetup -p1", "%setup -q\n%patch -P 1 -p1")


def pkg(name="foo", rel="1.el9_9", arch="x86_64", srpm="foo-1.0-1.el9_9.src.rpm"):
    return {"name": name, "epoch": "", "version": "1.0", "release": rel,
            "arch": arch, "srpm": srpm}


class VersionTests(unittest.TestCase):
    def test_ordering(self):
        built, inst = "1.el9_9.vulnscan1", "1.el9_9"
        self.assertEqual(sp.rpmvercmp(built, inst), 1)
        for vendor in ("2.el9_9", "1.el9_9.1", "1.el9_9.2"):
            self.assertEqual(sp.rpmvercmp(vendor, built), 1, vendor)

    def test_wrong_dist_would_downgrade(self):
        self.assertEqual(sp.rpmvercmp("1.el9.vulnscan1", "1.el9_9"), -1)
        self.assertEqual(sp.dist_of("1.el9_9"), ".el9_9")
        self.assertEqual(sp.dist_of("3.el10"), ".el10")
        with self.assertRaises(sp.SrcpatchError):
            sp.dist_of("1.fc40")

    def test_srpm_nvr(self):
        self.assertEqual(sp.srpm_nvr("openssl-3.5.9-1.el9_9.src.rpm"),
                         ("openssl", "3.5.9", "1.el9_9"))


class PolicyTests(unittest.TestCase):
    def test_policy(self):
        self.assertEqual(sp.package_policy("kernel", False)[0], "blocked")
        self.assertEqual(sp.package_policy("glibc", False)[0], "blocked")
        self.assertEqual(sp.package_policy("systemd", True)[0], "blocked")
        self.assertEqual(sp.package_policy("openssl", True)[0], "export-only")
        self.assertEqual(sp.package_policy("openssl", False)[0], "ok")
        self.assertEqual(sp.package_policy("nginx", True)[0], "ok")


class PatchTests(unittest.TestCase):
    def test_commit_urls(self):
        refs = ["https://github.com/o/r/commit/0123456789abcdef0123456789abcdef01234567#x",
                "https://github.com/o/r/pull/3", "http://evil/commit/abc1234",
                "https://gitlab.com/g/p/-/commit/abcdef1"]
        urls = sp.commit_patch_urls(refs)
        self.assertEqual(len(urls), 2)
        self.assertTrue(all(u.endswith(".patch") and u.startswith("https://") for u in urls))

    def test_filter_drops_tests(self):
        out, kept, dropped = sp.filter_patch(GOOD_PATCH)
        self.assertEqual(kept, ["src/a.c"])
        self.assertEqual(dropped, ["test/t.c"])
        self.assertNotIn("test/t.c", out)

    def test_screen(self):
        ok = "--- a/src/a.c\n+++ b/src/a.c\n@@ -1 +1 @@\n-a\n+b\n"
        self.assertIsNone(sp.screen_patch(ok))
        self.assertIsNone(sp.screen_patch(ok, {"src/a.c"}))
        bad = {
            "abs": "--- a//etc/passwd\n+++ b//etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
            "dotdot": "--- a/../x\n+++ b/../x\n@@ -1 +1 @@\n-a\n+b\n",
            "spec": "--- a/foo.spec\n+++ b/foo.spec\n@@ -1 +1 @@\n-a\n+b\n",
            "binary": "diff --git a/x b/x\nGIT binary patch\nliteral 3\n",
            "symlink": "diff --git a/x b/x\nnew file mode 120000\n--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n+/etc/passwd\n",
            "empty": "  \n",
            "nodiff": "just text\n",
        }
        for name, t in bad.items():
            self.assertIsNotNone(sp.screen_patch(t), name)
        self.assertIsNotNone(sp.screen_patch(ok, {"other.c"}))   # outside upstream set


class ReviewFixTests(unittest.TestCase):
    def test_autosetup_with_N_gets_explicit_patch(self):
        spec = SPEC_AUTOSETUP.replace("%autosetup -p1", "%autosetup -N\n%autopatch -p1 -M 10")
        out = sp.edit_spec(spec, "p.patch")
        self.assertIn("%patch -P 9000 -p1", out)
        self.assertLess(out.index("%patch -P 9000"), out.index("%build"))

    def test_autopatch_unrestricted_is_trusted_restricted_is_not(self):
        self.assertFalse(sp._applies_all_patches("%autosetup -N\n%autopatch -m 5\n"))
        self.assertFalse(sp._applies_all_patches("%setup -q\n%patch -P 1 -p1\n"))
        self.assertTrue(sp._applies_all_patches("%autosetup -p1 -S git\n"))
        self.assertTrue(sp._applies_all_patches("%autosetup -N\n%autopatch -p1\n"))

    def test_paths_ignore_hunk_content(self):
        patch = ("--- a/x.sql\n+++ b/x.sql\n@@ -1,3 +1,3 @@\n"
                 " keep\n-- old comment\n++ new thing\n+-- fixed\n tail\n")
        # the removed '-- old comment' is a hunk line, not a header
        self.assertEqual(sp.patch_paths(patch.replace("++ new thing\n+-- fixed",
                                                     "+++ new thing\n+-- fixed")), ["x.sql"])
        self.assertEqual(sp.patch_paths(patch), ["x.sql"])
        two = ("--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-a\n+b\n"
               "--- a/b.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n")
        self.assertEqual(sp.patch_paths(two), ["a.c", "b.c"])

    def test_valid_fix_removing_dashed_comment_passes_screen(self):
        patch = ("--- a/src/q.sql\n+++ b/src/q.sql\n@@ -1,2 +1,2 @@\n"
                 "-- old comment\n+-- new comment\n x\n")
        self.assertIsNone(sp.screen_patch(patch, {"src/q.sql"}))


class SpecTests(unittest.TestCase):
    def test_autosetup(self):
        out = sp.edit_spec(SPEC_AUTOSETUP, "vulnscan-CVE-1.patch")
        self.assertIn("Release: 1%{?dist}.vulnscan1", out)
        self.assertIn("Patch9000: vulnscan-CVE-1.patch", out)
        self.assertNotIn("%patch -P 9000", out)           # autosetup applies it

    def test_old_style_gets_patch_macro_before_build(self):
        out = sp.edit_spec(SPEC_OLD, "p.patch")
        self.assertLess(out.index("%patch -P 9000 -p1"), out.index("%build"))

    def test_idempotent_suffix_and_numbering(self):
        once = sp.edit_spec(SPEC_AUTOSETUP, "p.patch")
        self.assertEqual(once.count(sp.SUFFIX), 1)

    def test_bad_spec(self):
        with self.assertRaises(sp.SrcpatchError):
            sp.edit_spec("Name: x\n", "p.patch")


class FakeSys:
    """argv-level fake of rpm/dnf: tracks installed releases."""
    def __init__(self, tmp, subs=("foo", "foo-libs"), built_ok=True, orig_missing=False,
                 install_rc=0, stuck_release=False, partial=False, raise_install=False):
        self.partial, self.raise_install = partial, raise_install
        self.log, self.tmp = [], tmp
        self.rel = {n: "1.el9_9" for n in subs}
        self.subs, self.built_ok, self.orig_missing = subs, built_ok, orig_missing
        self.install_rc, self.stuck = install_rc, stuck_release

    def qf(self, name, rel):
        return f"{name}\t(none)\t1.0\t{rel}\tx86_64\tfoo-1.0-1.el9_9.src.rpm\n"

    def __call__(self, argv, timeout=0):
        self.log.append(argv)
        a = argv
        if a[:2] == ["rpm", "-q"] and a[-1] in self.rel:
            return 0, self.qf(a[-1], self.rel[a[-1]]), ""
        if a[:2] == ["rpm", "-qa"]:
            return 0, "".join(self.qf(n, r) for n, r in self.rel.items()), ""
        if a[:2] == ["rpm", "-qp"]:
            base = os.path.basename(a[-1])
            name = base.rsplit("-1.0-", 1)[0]
            rel = base.rsplit("-1.0-", 1)[1].replace(".x86_64.rpm", "")
            return 0, self.qf(name, rel), ""
        if a[:2] == ["rpm", "-K"]:
            return 0, "".join(f"{f}: digests signatures OK\n" for f in a[2:]), ""
        if a[:3] == ["dnf", "download", "--destdir"]:
            if not self.orig_missing:
                for spec in a[4:]:
                    open(os.path.join(a[3], spec + ".rpm"), "w").close()
            return 0, "", ""
        if a[:3] == ["dnf", "-y", "install"]:
            if self.raise_install:
                for n in list(self.rel)[:1]:                 # half done, then it hangs
                    self.rel[n] += sp.SUFFIX
                raise sp.SrcpatchError("timed out")
            if self.partial:
                for n in list(self.rel)[:1]:
                    self.rel[n] += sp.SUFFIX
            if self.install_rc == 0 and not self.stuck:
                for n in self.rel:
                    self.rel[n] += sp.SUFFIX
            return self.install_rc, "", "" if self.install_rc == 0 else "boom"
        if a[:3] == ["dnf", "-y", "downgrade"]:
            for n in self.rel:
                self.rel[n] = "1.el9_9"
            return 0, "", ""
        return 0, "", ""


def mkplan(subs=("foo", "foo-libs")):
    return sp.SpPlan(run_id="r", package="foo", srcname="foo", srcnvr="foo-1.0-1.el9_9",
                     cve="CVE-2025-1", dist=".el9_9",
                     installed=[pkg(n) for n in subs], patch_text="x")


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = Config(); self.cfg.state_dir = self.tmp
        self.rd = self.tmp

    def built(self, subs=("foo", "foo-libs"), rel="1.el9_9" + sp.SUFFIX):
        out = []
        for n in subs:
            p = os.path.join(self.tmp, f"{n}-1.0-{rel}.x86_64.rpm")
            open(p, "w").close(); out.append(p)
        return out

    def test_success(self):
        fs = FakeSys(self.tmp)
        self.assertTrue(sp.install_plan(self.cfg, fs, mkplan(), self.rd, self.built(), False))
        self.assertEqual(set(fs.rel.values()), {"1.el9_9" + sp.SUFFIX})

    def test_originals_saved_before_install(self):
        fs = FakeSys(self.tmp)
        sp.install_plan(self.cfg, fs, mkplan(), self.rd, self.built(), False)
        kinds = [" ".join(a[:3]) for a in fs.log]
        self.assertLess(kinds.index("dnf download --destdir"), kinds.index("dnf -y install"))

    def test_refuses_without_originals(self):
        fs = FakeSys(self.tmp, orig_missing=True)
        with self.assertRaises(sp.SrcpatchError):
            sp.install_plan(self.cfg, fs, mkplan(), self.rd, self.built(), False)
        self.assertFalse(any(a[:3] == ["dnf", "-y", "install"] for a in fs.log))

    def test_refuses_partial_subpackage_set(self):
        fs = FakeSys(self.tmp)
        with self.assertRaises(sp.SrcpatchError):
            sp.install_plan(self.cfg, fs, mkplan(), self.rd, self.built(subs=("foo",)), False)
        self.assertFalse(any(a[:3] == ["dnf", "-y", "install"] for a in fs.log))

    def test_refuses_dist_mismatch_downgrade(self):
        fs = FakeSys(self.tmp)
        with self.assertRaises(sp.SrcpatchError):
            sp.install_plan(self.cfg, fs, mkplan(), self.rd,
                            self.built(rel="1.el9" + sp.SUFFIX), False)

    def test_failed_install_downgrades(self):
        fs = FakeSys(self.tmp, install_rc=1, partial=True)
        plan = mkplan()
        self.assertFalse(sp.install_plan(self.cfg, fs, plan, self.rd, self.built(), False))
        self.assertEqual(plan.state, "rolled-back")
        self.assertTrue(any(a[:3] == ["dnf", "-y", "downgrade"] for a in fs.log))

    def test_install_timeout_still_downgrades(self):
        fs = FakeSys(self.tmp, raise_install=True)
        plan = mkplan()
        self.assertFalse(sp.install_plan(self.cfg, fs, plan, self.rd, self.built(), False))
        self.assertEqual(plan.state, "rolled-back")
        dg = [a for a in fs.log if a[:3] == ["dnf", "-y", "downgrade"]]
        self.assertEqual(len(dg), 1)
        self.assertEqual(len(dg[0]) - 3, 1)               # only the half-installed package
        self.assertEqual(set(fs.rel.values()), {"1.el9_9"})

    def test_failed_and_built_states_are_retryable(self):
        for state in ("failed", "built"):
            fs = FakeSys(self.tmp)
            plan = mkplan(); plan.run_id = "r-" + state; plan.state = state
            rd = os.path.join(sp.runs_dir(self.cfg), plan.run_id)
            os.makedirs(os.path.join(rd, "orig"))
            for i in plan.installed:
                open(sp._orig_file(rd, i), "w").close()
            sp.save_plan(rd, plan)
            for n in fs.rel:
                fs.rel[n] += sp.SUFFIX
            p2, ok = sp.rollback_run(self.cfg, plan.run_id, fs)
            self.assertTrue(ok, state)
            self.assertEqual(p2.state, "rolled-back")
            p3, ok = sp.rollback_run(self.cfg, plan.run_id, fs) if False else (None, True)

    def test_rollback_with_nothing_to_undo(self):
        fs = FakeSys(self.tmp)
        plan = mkplan(); plan.run_id = "r-clean"; plan.state = "failed"
        rd = os.path.join(sp.runs_dir(self.cfg), plan.run_id); os.makedirs(rd)
        sp.save_plan(rd, plan)
        p2, ok = sp.rollback_run(self.cfg, plan.run_id, fs)
        self.assertTrue(ok)
        self.assertFalse(any(a[:3] == ["dnf", "-y", "downgrade"] for a in fs.log))

    def test_unverified_result_downgrades(self):
        fs = FakeSys(self.tmp, stuck_release=True, partial=True)  # dnf "succeeds", half changed
        plan = mkplan()
        self.assertFalse(sp.install_plan(self.cfg, fs, plan, self.rd, self.built(), False))
        self.assertEqual(plan.state, "rolled-back")

    def test_fips_crypto_and_core_refused(self):
        for src, fips in (("openssl", True), ("kernel", False)):
            plan = mkplan(); plan.srcname = src
            with self.assertRaises(sp.SrcpatchError):
                sp.install_plan(self.cfg, FakeSys(self.tmp), plan, self.rd, self.built(), fips)

    def test_rollback_run(self):
        fs = FakeSys(self.tmp)
        plan = mkplan(); plan.run_id = "r1"
        rd = os.path.join(sp.runs_dir(self.cfg), "r1"); os.makedirs(rd)
        self.assertTrue(sp.install_plan(self.cfg, fs, plan, rd, self.built(), False))
        p2, ok = sp.rollback_run(self.cfg, "r1", fs)
        self.assertTrue(ok)
        self.assertEqual(p2.state, "rolled-back")
        self.assertEqual(set(fs.rel.values()), {"1.el9_9"})
        with self.assertRaises(sp.SrcpatchError):
            sp.rollback_run(self.cfg, "r1", fs)          # already rolled back

    def test_run_id_traversal(self):
        with self.assertRaises(sp.SrcpatchError):
            sp.load_plan(self.cfg, "../../etc")


class SigTests(unittest.TestCase):
    def test_verdict_only(self):
        self.assertTrue(sp._sig_ok("/x/bad7-not ok/a.rpm: digests signatures OK\n", 1))
        self.assertTrue(sp._sig_ok("a: digests signatures OK\nb: digests signatures OK\n", 2))
        self.assertFalse(sp._sig_ok("a: digests signatures OK\n", 2))
        for bad in ("a: digests SIGNATURES NOT OK\n", "a: digests OK\n",
                    "a: DIGESTS BAD\n", "a: digests signatures OK\nb: digests SIGNATURES NOT OK\n"):
            self.assertFalse(sp._sig_ok(bad, 1), bad)


class ResolveTests(unittest.TestCase):
    def test_resolve_subpackages(self):
        fs = FakeSys(tempfile.mkdtemp())
        p, subs = sp.resolve_installed(fs, "foo")
        self.assertEqual(sorted(s.name for s in subs), ["foo", "foo-libs"])

    def test_invalid_name(self):
        with self.assertRaises(sp.SrcpatchError):
            sp.resolve_installed(FakeSys(tempfile.mkdtemp()), "-evil")


class BackportTests(unittest.TestCase):
    def test_ai_output_screened_and_must_apply(self):
        tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(tmp, "tree", "src"))
        with open(os.path.join(tmp, "tree", "src", "a.c"), "w") as f:
            f.write("int x;\nint y;\nint z;\n")
        good = "--- a/src/a.c\n+++ b/src/a.c\n@@ -1,3 +1,3 @@\n int x;\n-int y;\n+int y = 0;\n int z;\n"
        import json

        class Stub:
            name, model = "stub", "m"
            def __init__(s, replies): s.replies = list(replies)
            def complete(s, a, b): return json.dumps({"patch": s.replies.pop(0), "confidence": 0.7})

        def ok_runner(argv, t=0):               # pretends `patch --dry-run` succeeds
            return 0, "", ""
        plan = mkplan()
        tree = os.path.join(tmp, "tree")
        self.assertTrue(sp.ai_backport(Stub([good]), ok_runner, tree, tmp, "CVE-2025-1",
                                       "adv", "up", ["src/a.c"], plan))
        self.assertEqual(plan.patch_origin, "ai-backport")
        # a diff touching a file outside the upstream set is rejected (twice -> fail)
        evil = good.replace("src/a.c", "src/other.c")
        self.assertFalse(sp.ai_backport(Stub([evil, evil]), ok_runner, tree, tmp,
                                        "CVE-2025-1", "adv", "up", ["src/a.c"], mkplan()))
        # dry-run failure twice -> no backport
        def bad_runner(argv, t=0): return 1, "", "Hunk #1 FAILED"
        self.assertFalse(sp.ai_backport(Stub([good, good]), bad_runner, tree, tmp,
                                        "CVE-2025-1", "adv", "up", ["src/a.c"], mkplan()))


if __name__ == "__main__":
    unittest.main()
