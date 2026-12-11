# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 techhack
"""NetScaler planner tests. The SSH runner is faked: no network, no appliance.

NOTE: the canned outputs below are ASSUMED formats, not captured from a real
appliance. Replace them with real `show ns version` / `show ha node` / vserver
output once available (see netscaler.py "UNVERIFIED")."""

from __future__ import annotations

import os
import tempfile
import unittest

from vulnscanai import netscaler as ns
from vulnscanai.config import Config

VERSION = "\tNetScaler NS13.1: Build 49.13.nc, Date: Jan 11 2024, 06:08:38  (64-bit)\n Done\n"
HA_PRIMARY = "1)\tNode ID:\t0\n\tIP:\t10.0.0.1\n\tNode State: UP\n\tMaster State: Primary\n"
HA_SECONDARY = HA_PRIMARY.replace("Primary", "Secondary")
VS_UP = "1)\tvs1 (10.0.0.5:443) - SSL\tState: UP\n2)\tvs2 (10.0.0.6:443) - SSL\tState: UP\n"
VS_DOWN = VS_UP.replace("vs2 (10.0.0.6:443) - SSL\tState: UP", "vs2 (10.0.0.6:443) - SSL\tState: DOWN")

CFG_TEXT = ('set ns config -IPAddress 10.0.0.2\n'
            'add authentication ldapAction l1 -serverIP 10.1.1.1 '
            '-ldapBindDnPassword abc123 -encrypted -encryptmethod ENCMTHD_3\n'
            'add vpn vserver gw SSL 10.0.0.9 443\n'
            'set aaa parameter -sharedSecret "s3cr3t value"\n')


class FakeNS:
    """Scriptable appliance: records commands, can fail specific ones."""
    def __init__(self, ha=HA_PRIMARY, fail=(), break_health_after=None, raise_on=()):
        self.ha, self.fail, self.log = ha, set(fail), []
        self.raise_on = set(raise_on)
        self.break_health_after = break_health_after
        self.applied = 0

    def __call__(self, host, cmd):
        self.log.append(cmd)
        if cmd in self.raise_on:
            raise ns.NetscalerError("ssh timed out")
        if cmd in self.fail:
            return 0, "ERROR: boom\n", ""
        if cmd == "show ns version":
            return 0, VERSION, ""
        if cmd == "show ha node":
            return 0, self.ha, ""
        if cmd == "show ns runningConfig":
            return 0, CFG_TEXT, ""
        if cmd.startswith("show lb vserver"):
            broken = (self.break_health_after is not None
                      and self.applied >= self.break_health_after)
            return 0, (VS_DOWN if broken else VS_UP), ""
        if cmd.startswith(("show ", "create ", "save ")):
            return 0, " Done\n", ""
        if cmd.startswith(("set ", "add ", "enable ", "disable ")):
            self.applied += 1
        return 0, " Done\n", ""


def make_cfg(tmp, targets=("ns1.example",)):
    cfg = Config()
    cfg.state_dir = tmp
    cfg.netscaler_targets = list(targets)
    return cfg


def good_plan(host="ns1.example"):
    return ns.sanitize_plan({
        "fix_type": "mitigation", "summary": "s", "explanation": "e",
        "commands": ["disable ns feature AAA"],
        "rollback_commands": ["enable ns feature AAA"],
        "verification": "show ns feature", "confidence": 0.8, "risk": "low",
    }, host, "CVE-2025-0001")


class TimeoutFloorTests(unittest.TestCase):
    def test_single_floor(self):
        from vulnscanai.ai import AI_BACKPORT_TIMEOUT, AI_MIN_TIMEOUT, ai_timeout
        self.assertEqual(ai_timeout(30), AI_MIN_TIMEOUT)
        self.assertEqual(ai_timeout(600), 600)
        self.assertEqual(ai_timeout(30, AI_BACKPORT_TIMEOUT), AI_BACKPORT_TIMEOUT)
        self.assertEqual(ai_timeout(None), AI_MIN_TIMEOUT)


class ScreenTests(unittest.TestCase):
    def test_allows_config_verbs(self):
        for c in ('set ns httpProfile p1 -dropInvalReqs ENABLED', 'disable ns feature AAA',
                  'add responder policy p1 "HTTP.REQ.URL.CONTAINS(\\"/x\\") || HTTP.REQ.URL.CONTAINS(\\"/y\\")" DROP'):
            self.assertIsNone(ns.screen_ns_command(c), c)

    def test_blocks_dangerous(self):
        for c in ("shell rm -rf /", "reboot", "save ns config", "clear ns config -force",
                  "set ns param x; shell id", "set ns param x | sh", "set ns param `id`",
                  "set ns param $(id)", "set ns param x\nshell", "batch -f x",
                  "add system user evil pw", "set system user nsroot -password x",
                  "rm ns ip 10.0.0.1", "set ha node -hastatus STAYSECONDARY",
                  "add ns acl a ALLOW", "install ns update", "set responder policy p \"unbalanced",
                  "", "show ns version"):
            self.assertIsNotNone(ns.screen_ns_command(c), c)

    def test_host_validation(self):
        self.assertTrue(ns.valid_host("ns1.example"))
        self.assertTrue(ns.valid_host("10.1.2.3"))
        for bad in ("-oProxyCommand=x", "10.0.0.0/24", "a b", "", "x;y"):
            self.assertFalse(ns.valid_host(bad), bad)


class ParseTests(unittest.TestCase):
    def test_version_and_ha(self):
        v = ns.parse_version(VERSION)
        self.assertEqual((v["release"], v["build"]), ("13.1", "49.13"))
        self.assertEqual(ns.parse_ha_role(HA_PRIMARY), "primary")
        self.assertEqual(ns.parse_ha_role(HA_SECONDARY), "secondary")
        self.assertEqual(ns.parse_ha_role("garbage"), "unknown")

    def test_redaction(self):
        red, n = ns.redact_config(CFG_TEXT)
        self.assertNotIn("abc123", red)
        self.assertNotIn("s3cr3t", red)
        self.assertIn("10.1.1.1", red)
        self.assertGreaterEqual(n, 2)

    def test_redaction_positional_secrets(self):
        t = ("set system user nsroot 7a8b9c0d1e2f -encrypted -hashmethod sha512\n"
             "add ssl certKey ck -cert c.pem -passcrypt abcd1234 -encrypted\n"
             "add snmp community publicSecret GET\n")
        red, _ = ns.redact_config(t)
        for leak in ("7a8b9c0d1e2f", "abcd1234", "publicSecret"):
            self.assertNotIn(leak, red)

    def test_state_counts(self):
        self.assertEqual(ns.count_states(VS_DOWN), {"UP": 1, "DOWN": 1})


class PlanTests(unittest.TestCase):
    def test_good_plan_is_applicable(self):
        self.assertTrue(good_plan().auto_applicable)

    def test_unpaired_rollback_blocks(self):
        p = ns.sanitize_plan({"fix_type": "mitigation", "commands": ["disable ns feature AAA"],
                              "rollback_commands": []}, "h", "CVE-2025-1")
        self.assertFalse(p.auto_applicable)

    def test_unsafe_command_blocks(self):
        p = ns.sanitize_plan({"fix_type": "mitigation", "commands": ["shell id"],
                              "rollback_commands": ["set ns param x"]}, "h", "CVE-2025-1")
        self.assertFalse(p.auto_applicable)
        self.assertTrue(p.blocked)

    def test_firmware_upgrade_has_no_commands(self):
        p = ns.sanitize_plan({"fix_type": "firmware_upgrade", "commands": ["set ns param x"],
                              "rollback_commands": ["unset ns param x"]}, "h", "CVE-2025-1")
        self.assertEqual(p.commands, [])
        self.assertFalse(p.auto_applicable)

    def test_bad_verification_dropped(self):
        p = ns.sanitize_plan({"fix_type": "mitigation", "commands": ["disable ns feature AAA"],
                              "rollback_commands": ["enable ns feature AAA"],
                              "verification": "show ns version; shell"}, "h", "CVE-2025-1")
        self.assertIsNone(p.verification)


class ReviewFixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = make_cfg(self.tmp)
        _, self.rd = ns.new_run_dir(self.cfg, "ns1.example")

    def three(self):
        return ns.sanitize_plan({
            "fix_type": "mitigation",
            "commands": ["disable ns feature AAA", "disable ns feature LB", "disable ns feature CS"],
            "rollback_commands": ["enable ns feature AAA", "enable ns feature LB", "enable ns feature CS"],
        }, "ns1.example", "CVE-2025-1")

    def test_transport_error_mid_apply_rolls_back(self):
        fake = FakeNS(raise_on={"disable ns feature LB"})
        plan = self.three()
        self.assertFalse(ns.apply_plan(self.cfg, plan, self.rd, fake))   # no exception
        self.assertEqual(plan.state, "rolled-back")
        self.assertIn("enable ns feature AAA", fake.log)
        self.assertNotIn("save ns config", fake.log)

    def test_transport_error_during_save_is_failed_not_crash(self):
        fake = FakeNS(raise_on={"save ns config"})
        plan = good_plan()
        self.assertFalse(ns.apply_plan(self.cfg, plan, self.rd, fake))
        self.assertEqual(plan.state, "failed")

    def test_failed_verification_rolls_back_and_never_saves(self):
        fake = FakeNS(fail={"show ns feature"})
        plan = good_plan()                       # verification = show ns feature
        self.assertFalse(ns.apply_plan(self.cfg, plan, self.rd, fake))
        self.assertEqual(plan.state, "rolled-back")
        self.assertIn("enable ns feature AAA", fake.log)
        self.assertNotIn("save ns config", fake.log)

    def test_failed_state_can_be_rolled_back(self):
        plan = good_plan(); plan.run_id = os.path.basename(self.rd)
        self.assertFalse(ns.apply_plan(self.cfg, plan, self.rd, FakeNS(fail={"save ns config"})))
        self.assertEqual(plan.state, "failed")   # live but unsaved
        fake = FakeNS()
        p2, ok = ns.rollback_run(self.cfg, plan.run_id, fake)
        self.assertTrue(ok)
        self.assertEqual(p2.state, "rolled-back")
        self.assertEqual(fake.log[-1], "save ns config")

    def test_rolled_back_only_after_save_succeeds(self):
        plan = good_plan(); plan.run_id = os.path.basename(self.rd)
        self.assertTrue(ns.apply_plan(self.cfg, plan, self.rd, FakeNS()))
        p2, ok = ns.rollback_run(self.cfg, plan.run_id, FakeNS(fail={"save ns config"}))
        self.assertFalse(ok)
        self.assertEqual(p2.state, "unsaved")    # undone live, save pending
        fake = FakeNS()
        p3, ok = ns.rollback_run(self.cfg, plan.run_id, fake)    # retry = only the save
        self.assertTrue(ok)
        self.assertEqual(p3.state, "rolled-back")
        self.assertEqual(fake.log, ["save ns config"])

    def test_blocked_plan_is_not_exported(self):
        p = ns.sanitize_plan({"fix_type": "mitigation", "commands": ["shell id"],
                              "rollback_commands": ["set responder policy p x"]}, "h", "CVE-2025-1")
        with self.assertRaises(ns.NetscalerError):
            ns.export_batch(p, self.rd)
        self.assertFalse(os.path.exists(os.path.join(self.rd, "apply.batch")))

    def test_object_allow_list(self):
        for c in ("add ns pbr p1 ALLOW", "set aaa user admin -password x",
                  "add authentication ldapAction a", "add ns trafficDomain 5",
                  "rm ssl certKey ck", "set ns param -x 1"):
            self.assertIsNotNone(ns.screen_ns_command(c), c)
        for c in ("add responder policy p \"HTTP.REQ.URL.CONTAINS(\\\"/x\\\")\" DROP",
                  "bind lb vserver v1 -policyName p -priority 10", "disable ns feature AAA"):
            self.assertIsNone(ns.screen_ns_command(c), c)

    def test_escaped_quote_handling(self):
        # an escaped quote must not end the string early and expose the ';'
        self.assertIsNone(ns.screen_ns_command(
            'add responder policy p "a\\"; b" DROP'))
        self.assertIsNotNone(ns.screen_ns_command(
            'add responder policy p "a" ; shell DROP'))


class ConfigNotSharedTests(unittest.TestCase):
    class Stub:
        name, model = "stub", "m"
        def complete(self, system, user):
            return ('{"fix_type":"mitigation","commands":["set ns httpProfile p1 -x 1",'
                    '"disable ns feature AAA"],"rollback_commands":'
                    '["unset ns httpProfile p1 -x","enable ns feature AAA"]}')

    def test_set_blocked_without_config(self):
        p = ns.propose(self.Stub(), "h", "CVE-2025-1", {}, "primary", "adv", None)
        self.assertFalse(p.auto_applicable)

    def test_set_allowed_with_config(self):
        p = ns.propose(self.Stub(), "h", "CVE-2025-1", {}, "primary", "adv", "cfg")
        self.assertTrue(p.auto_applicable)


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = make_cfg(self.tmp)
        _, self.rd = ns.new_run_dir(self.cfg, "ns1.example")

    def test_success_saves_config_last(self):
        fake = FakeNS()
        plan = good_plan()
        self.assertTrue(ns.apply_plan(self.cfg, plan, self.rd, fake))
        self.assertEqual(plan.state, "applied")
        self.assertEqual(fake.log[-1], "save ns config")
        self.assertLess(fake.log.index("disable ns feature AAA"),
                        fake.log.index("save ns config"))
        self.assertTrue(os.path.isfile(os.path.join(self.rd, "running-config.before")))
        self.assertTrue(any(c.startswith("create system backup") for c in fake.log))

    def test_failed_command_rolls_back_and_never_saves(self):
        fake = FakeNS(fail={"disable ns feature AAA"})
        plan = good_plan()
        self.assertFalse(ns.apply_plan(self.cfg, plan, self.rd, fake))
        self.assertEqual(plan.state, "rolled-back")
        self.assertIn("enable ns feature AAA", fake.log)
        self.assertNotIn("save ns config", fake.log)

    def test_health_regression_rolls_back(self):
        fake = FakeNS(break_health_after=1)
        plan = good_plan()
        self.assertFalse(ns.apply_plan(self.cfg, plan, self.rd, fake))
        self.assertEqual(plan.state, "rolled-back")
        self.assertNotIn("save ns config", fake.log)

    def test_secondary_refused_nothing_changed(self):
        fake = FakeNS(ha=HA_SECONDARY)
        with self.assertRaises(ns.NetscalerError):
            ns.apply_plan(self.cfg, good_plan(), self.rd, fake)
        self.assertFalse(any(c.startswith(("disable", "set", "add")) for c in fake.log))

    def test_unauthorized_host_refused(self):
        cfg = make_cfg(self.tmp, targets=())
        fake = FakeNS()
        with self.assertRaises(ns.NetscalerError):
            ns.apply_plan(cfg, good_plan(), self.rd, fake)
        self.assertEqual(fake.log, [])

    def test_tampered_plan_rescreened(self):
        plan = good_plan()
        plan.commands = ["shell id"]
        fake = FakeNS()
        with self.assertRaises(ns.NetscalerError):
            ns.apply_plan(self.cfg, plan, self.rd, fake)
        self.assertEqual(fake.log, [])

    def test_dry_run_changes_nothing(self):
        fake = FakeNS()
        self.assertTrue(ns.apply_plan(self.cfg, good_plan(), self.rd, fake, dry_run=True))
        self.assertFalse(any(c.startswith(("disable", "create", "save")) for c in fake.log))

    def test_backup_failure_aborts_before_changes(self):
        class F(FakeNS):
            def __call__(s, h, c):
                if c.startswith("create system backup"):
                    s.log.append(c)
                    return 0, "ERROR: bad syntax\n", ""
                return super().__call__(h, c)
        fake = F()
        self.assertFalse(ns.apply_plan(self.cfg, good_plan(), self.rd, fake))
        self.assertNotIn("disable ns feature AAA", fake.log)

    def test_partial_apply_rolls_back_only_what_ran(self):
        fake = FakeNS(fail={"disable ns feature LB"})
        plan = ns.sanitize_plan({
            "fix_type": "mitigation",
            "commands": ["disable ns feature AAA", "disable ns feature LB",
                         "disable ns feature CS"],
            "rollback_commands": ["enable ns feature AAA", "enable ns feature LB",
                                  "enable ns feature CS"]}, "ns1.example", "CVE-2025-1")
        self.assertFalse(ns.apply_plan(self.cfg, plan, self.rd, fake))
        self.assertEqual(plan.state, "rolled-back")
        self.assertIn("enable ns feature AAA", fake.log)
        self.assertIn("enable ns feature LB", fake.log)     # best-effort (the failed one)
        self.assertNotIn("enable ns feature CS", fake.log)  # never ran -> never undone
        self.assertNotIn("disable ns feature CS", fake.log)
        self.assertNotIn("save ns config", fake.log)

    def test_rollback_continues_past_failing_inverse(self):
        fake = FakeNS(fail={"enable ns feature LB"}, break_health_after=2)
        plan = ns.sanitize_plan({
            "fix_type": "mitigation",
            "commands": ["disable ns feature AAA", "disable ns feature LB"],
            "rollback_commands": ["enable ns feature AAA", "enable ns feature LB"]},
            "ns1.example", "CVE-2025-1")
        self.assertFalse(ns.apply_plan(self.cfg, plan, self.rd, fake))
        self.assertEqual(plan.state, "failed")          # one inverse failed
        self.assertIn("enable ns feature AAA", fake.log)  # but the rest still ran

    def test_rollback_run_after_apply(self):
        fake = FakeNS()
        plan = good_plan()
        plan.run_id = os.path.basename(self.rd)
        self.assertTrue(ns.apply_plan(self.cfg, plan, self.rd, fake))
        p2, ok = ns.rollback_run(self.cfg, plan.run_id, fake)
        self.assertTrue(ok)
        self.assertEqual(p2.state, "rolled-back")
        self.assertEqual(fake.log[-1], "save ns config")

    def test_export_batch(self):
        a, r = ns.export_batch(good_plan(), self.rd)
        with open(a) as fa, open(r) as fr:
            self.assertIn("disable ns feature AAA", fa.read())
            self.assertIn("enable ns feature AAA", fr.read())

    def test_run_id_path_traversal_rejected(self):
        with self.assertRaises(ns.NetscalerError):
            ns.load_plan(self.cfg, "../../etc")


class CliTests(unittest.TestCase):
    """Drive `vulnscan-ai netscaler` option [2] end-to-end with a fake appliance."""
    def _run(self, answers, plan_json):
        from unittest import mock
        from vulnscanai import cli
        tmp = tempfile.mkdtemp()
        cfg = make_cfg(tmp)
        fake = FakeNS()

        class Stub:
            name, model = "local", "m"
            def available(self): return True
            def complete(self, s, u): return plan_json
        args = cli.build_parser().parse_args(
            ["netscaler", "--host", "ns1.example", "--cve", "CVE-2025-0001"])
        with mock.patch.object(ns, "make_runner", return_value=fake), \
                mock.patch.object(cli, "get_provider", return_value=Stub()), \
                mock.patch.object(cli, "_ns_advisory_text", return_value="adv"), \
                mock.patch("sys.stdin.isatty", return_value=True), \
                mock.patch("builtins.input", side_effect=answers):
            rc = cli.cmd_netscaler(cfg, args)
        return rc, fake, cfg

    PLAN = ('{"fix_type":"mitigation","commands":["disable ns feature AAA"],'
            '"rollback_commands":["enable ns feature AAA"],"confidence":0.9}')

    def test_apply_path(self):
        rc, fake, cfg = self._run(["y", "2", "ns1.example"], self.PLAN)
        self.assertEqual(rc, 0)
        self.assertEqual(fake.log[-1], "save ns config")
        self.assertTrue(os.path.isfile(os.path.join(cfg.state_dir, "audit.log")))
        self.assertEqual([p.state for p in ns.list_runs(cfg)], ["applied"])

    def test_wrong_hostname_confirmation_changes_nothing(self):
        rc, fake, _ = self._run(["y", "2", "nope"], self.PLAN)
        self.assertEqual(rc, 1)
        self.assertNotIn("disable ns feature AAA", fake.log)

    def test_export_choice_changes_nothing(self):
        rc, fake, _ = self._run(["y", "1"], self.PLAN)
        self.assertEqual(rc, 0)
        self.assertNotIn("disable ns feature AAA", fake.log)

    def test_blocked_plan_exports_and_applies_nothing(self):
        bad = ('{"fix_type":"mitigation","commands":["shell id"],'
               '"rollback_commands":["set responder policy p x"]}')
        rc, fake, cfg = self._run(["y"], bad)
        self.assertEqual(rc, 1)
        self.assertFalse(any(c.startswith(("shell", "set", "save", "create")) for c in fake.log))
        for d in os.listdir(os.path.join(cfg.state_dir, "netscaler")):
            self.assertFalse(os.path.exists(os.path.join(cfg.state_dir, "netscaler", d, "apply.batch")))

    def test_untested_warning_is_shown(self):
        import io
        from contextlib import redirect_stderr
        buf = io.StringIO()
        with redirect_stderr(buf):
            self._run(["n"], '{"fix_type":"none"}')
        self.assertIn("NOT been tested against a real appliance", buf.getvalue())

    def test_firmware_upgrade_only_never_applies(self):
        rc, fake, _ = self._run(["y"], '{"fix_type":"firmware_upgrade"}')
        self.assertEqual(rc, 0)
        self.assertFalse(any(c.startswith(("disable", "set", "create", "save"))
                             for c in fake.log))


if __name__ == "__main__":
    unittest.main()
