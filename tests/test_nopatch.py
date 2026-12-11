# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 techhack
"""No-vendor-patch detection + its surfacing (fix output, report, dashboard,
interactive menu)."""

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

from vulnscanai import cli, dashboard, menu
from vulnscanai.models import Finding, no_patch_hint


def fnd(**kw):
    base = dict(source="dnf", title="t", severity="important", package="libfoo",
                cve_ids=["CVE-2026-1234"], vendor_fix_state="Will not fix")
    base.update(kw)
    return Finding(**base)


class HintTests(unittest.TestCase):
    def test_no_fix_states(self):
        for st in ("Will not fix", "Fix deferred", "Out of support scope"):
            self.assertEqual(no_patch_hint(fnd(vendor_fix_state=st)),
                             "vulnscan-ai srcpatch --package libfoo --cve CVE-2026-1234")

    def test_affected_only_when_nothing_to_install(self):
        self.assertIsNotNone(no_patch_hint(fnd(vendor_fix_state="Affected")))
        self.assertIsNone(no_patch_hint(fnd(vendor_fix_state="Affected", advisory="RHSA-2026:1")))
        self.assertIsNone(no_patch_hint(fnd(vendor_fix_state="Affected", fixed_version="1.2")))

    def test_not_for_other_cases(self):
        self.assertIsNone(no_patch_hint(fnd(vendor_fix_state=None)))
        self.assertIsNone(no_patch_hint(fnd(vendor_fix_state="Not affected")))
        self.assertIsNone(no_patch_hint(fnd(source="ssh")))
        self.assertIsNone(no_patch_hint(fnd(target="10.0.0.1")))
        self.assertIsNone(no_patch_hint(fnd(package=None)))
        self.assertIsNone(no_patch_hint(fnd(cve_ids=[])))

    def test_core_packages_get_no_hint(self):
        for pkg in ("kernel", "kernel-core", "glibc", "systemd-libs", "rpm-libs", "dnf"):
            self.assertIsNone(no_patch_hint(fnd(package=pkg)), pkg)
        self.assertIsNotNone(no_patch_hint(fnd(package="openssl")))   # export-only on FIPS, not refused

    def test_hostile_values_not_echoed(self):
        self.assertIsNone(no_patch_hint(fnd(package="x; rm -rf /")))
        self.assertIsNone(no_patch_hint(fnd(cve_ids=["CVE-1; id"])))


class SurfaceTests(unittest.TestCase):
    def test_fix_prints_hint_only_when_relevant(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli._print_no_patch_hints([fnd(), fnd(vendor_fix_state=None, package="bar")])
        out = buf.getvalue()
        self.assertIn("1 finding(s) have NO vendor patch", out)
        self.assertIn("srcpatch --package libfoo", out)
        self.assertNotIn("bar", out)
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli._print_no_patch_hints([fnd(vendor_fix_state=None)])
        self.assertEqual(buf.getvalue(), "")

    def test_dashboard_card_has_escaped_hint(self):
        html = dashboard.render_dashboard([fnd(title="<b>x</b>")], "h", "now", [])
        self.assertIn("no vendor patch", html)
        self.assertIn("srcpatch --package libfoo", html)
        self.assertNotIn("<b>x</b>", html)


class ReportTests(unittest.TestCase):
    def test_html_report_carries_hint(self):
        import os, tempfile
        from vulnscanai import report
        path = os.path.join(tempfile.mkdtemp(), "r.html")
        report.write_report([fnd()], path, "h", "now")
        with open(path, encoding="utf-8") as fh:
            self.assertIn("srcpatch --package libfoo", fh.read())


class MenuTests(unittest.TestCase):
    def build(self, fn, choose, asks, yesno=True):
        with mock.patch.object(menu, "_choose", return_value=choose), \
                mock.patch.object(menu, "_ask", side_effect=list(asks)), \
                mock.patch.object(menu, "_ask_yesno", return_value=yesno):
            return fn(mock.Mock(netscaler_targets=["ns1"]))

    def test_srcpatch_plan(self):
        self.assertEqual(self.build(menu._b_srcpatch, "plan", ["openssl", "CVE-2026-1", ""]),
                         ["srcpatch", "--package", "openssl", "--cve", "CVE-2026-1"])
        self.assertEqual(self.build(menu._b_srcpatch, "plan", ["p", "CVE-2026-1", "https://x/y.patch"])[-2:],
                         ["--patch-url", "https://x/y.patch"])
        self.assertIsNone(self.build(menu._b_srcpatch, "plan", [""]))
        self.assertEqual(self.build(menu._b_srcpatch, "runs", []), ["srcpatch", "--runs"])

    def test_netscaler_plan_defaults_to_dry_run(self):
        argv = self.build(menu._b_netscaler, "plan", ["ns1", "CVE-2026-9", ""])
        self.assertEqual(argv, ["netscaler", "--host", "ns1", "--cve", "CVE-2026-9", "--dry-run"])
        argv = self.build(menu._b_netscaler, "plan", ["ns1", "CVE-2026-9", ""], yesno=False)
        self.assertNotIn("--dry-run", argv)
        self.assertEqual(self.build(menu._b_netscaler, "check", ["ns1"]),
                         ["netscaler", "--host", "ns1", "--check"])

    def test_menu_entries_registered_and_parse(self):
        keys = {k for _, k in menu._TOP}
        self.assertTrue({"srcpatch", "netscaler"} <= keys)
        self.assertTrue(keys <= set(menu._BUILDERS))
        parser = cli.build_parser()
        for argv in (["srcpatch", "--package", "p", "--cve", "CVE-2026-1"],
                     ["netscaler", "--host", "h", "--cve", "CVE-2026-1", "--dry-run"]):
            parser.parse_args(argv)


if __name__ == "__main__":
    unittest.main()
