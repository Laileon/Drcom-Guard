"""通过 CLI 和离线替身覆盖判定、参数化、持久化与脱敏。"""

from contextlib import redirect_stderr
from datetime import date, timedelta
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import signal
import stat
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, quote, quote_plus, urlsplit

from drcom_guard.cli import main
from drcom_guard.config import ConfigError, load_credentials
from drcom_guard.platforms import Network
from drcom_guard.state import MIGRATION, Recorder, State, utc_time
from drcom_guard.transport import Response

FIXTURES = json.loads((Path(__file__).parent / "fixtures" / "portal-responses.json").read_text("utf-8"))
PORTAL = "192.0.2.42"
IP = "192.0.2.40"
MAC = "02:00:00:00:00:40"
ACCOUNT = "fixture-user+1"
PASSWORD = "Fixture! /+字%demo"
COOKIE = "fake-cookie-value"
OPAQUE = "fixture-opaque-ss5"
MS = "http://first.example.invalid/check"
MIUI = "http://second.example.invalid/check"
FOREIGN = "outside.example.invalid"
FIELD = "private_fixture_field"


def reply(status=200, body="", **headers):
    return Response(status, {name.replace("_", "-"): tuple(values) for name, values in headers.items()},
                    body.encode() if isinstance(body, str) else body, True)


class Clock:
    def __init__(self):
        self.now = 1767225600
        self.sleeps = []

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class FakePlatform:
    def __init__(self, state, log):
        self.config_state_dir = state
        self.config_log_dir = log
        self.snapshot = Network("default0", IP, MAC, True)
        self.interfaces = []

    def network(self, requested):
        self.interfaces.append(requested)
        return Network(requested or self.snapshot.interface, self.snapshot.ipv4, self.snapshot.mac,
                       self.snapshot.default_route)


class FakeTransport:
    def __init__(self, case, host=PORTAL, port=801, login_path="/eportal/portal/login"):
        self.case = case
        self.host = host
        self.port = port
        self.login_path = login_path
        self.calls = []
        self.submissions = []
        self.connections = []
        self.before_login = lambda: None
        self.landing = f"http://{host}:{port}/eportal?ticket={quote_plus(PASSWORD)}"
        self.probes_after = (reply(body="Microsoft Connect Test"), reply(204))
        self.probes_before = (reply(302, location=[self.landing]), reply(302, location=[self.landing]))
        self.probe_urls = (MS, MIUI)
        self.chk = reply(body=FIXTURES["chkstatus_offline"])
        self.root = FIXTURES["portal_root"]
        self.login = reply(body=FIXTURES["login_success"])

    def factory(self, ip, connect, total, *, interface):
        self.connections.append((ip, connect, total))
        self.round_submitted = False
        return self

    def get(self, url):
        self.calls.append(url)
        parsed = urlsplit(url)
        if url in self.probe_urls:
            outcomes = self.probes_after if self.round_submitted else self.probes_before
            return outcomes[self.probe_urls.index(url)]
        self.case.assertEqual(parsed.hostname, self.host)
        if parsed.path == self.login_path and parsed.query:
            self.case.assertEqual(parsed.port, self.port)
            self.before_login()
            self.round_submitted = True
            self.submissions.append(parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True))
            return self.login
        if parsed.path == "/drcom/chkstatus":
            self.case.assertEqual(parsed.query, "callback=dr1002")
            return self.chk
        if parsed.path == "/eportal":
            self.case.assertFalse(parsed.query)
            return reply(302, location=["/eportal/"])
        if parsed.path == "/eportal/":
            return reply(body=f'<title>Dr.COM</title><form><input name="DDDDD"><input name="{FIELD}"></form>',
                         set_cookie=[f"DrCOMSession={COOKIE}", "AnotherCookie=fixture-second-value"])
        if parsed.path == "/":
            return reply(body=self.root.encode("gb18030"))
        self.case.fail("unexpected portal request path")


class GuardTest(unittest.TestCase):
    def setUp(self):
        for name in ("getaddrinfo", "socket.connect", "socket.connect_ex"):
            deny = patch(f"socket.{name}", side_effect=AssertionError("real networking is forbidden"))
            deny.start()
            self.addCleanup(deny.stop)
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.config = self.root / "config.env"
        self.credentials = self.root / "credentials.env"
        self.state_dir = self.root / "state"
        self.log_dir = self.root / "logs"
        self.platform = FakePlatform(self.state_dir, self.log_dir)
        self.clock = Clock()
        self.configure()
        self.credential_text(f"CAMPUS_USER={ACCOUNT}\nCAMPUS_PASS='{PASSWORD}'\n")
        self.wire = FakeTransport(self)
        self.state = State(self.state_dir)

    def configure(self, host=PORTAL, extra=""):
        self.config.write_text(f"PORTAL_HOST={host}\nPROBE_MS_URL={MS}\nPROBE_MIUI_URL={MIUI}\nHTTP_RISK_ACCEPTED=yes\n" + extra,
                               encoding="utf-8")
        self.config.chmod(0o644)

    def credential_text(self, contents):
        self.credentials.write_text(contents, encoding="utf-8")
        self.credentials.chmod(0o600)

    def invoke(self, command="run", *extra, wire=None, **overrides):
        wire = wire or self.wire
        out, err = io.StringIO(), io.StringIO()
        kwargs = dict(platform=self.platform, transport_factory=wire.factory, clock=self.clock.time,
                      monotonic=self.clock.time, sleep=self.clock.sleep, output=out, errors=err)
        kwargs.update(overrides)
        argv = [command, "--config", str(self.config)]
        if command in {"run", "status"}:
            argv.extend(("--credentials", str(self.credentials)))
        if command == "run" and "--dry-run" not in extra and "--test-no-confirm" not in extra:
            argv.append("--yes")
        extra = tuple(arg for arg in extra if arg != "--test-no-confirm")
        with redirect_stderr(err):
            code = main([*argv, *extra], **kwargs)
        return code, out.getvalue(), err.getvalue()

    def expect(self, code, result, verdict, submitted, seconds=None, **kwargs):
        actual, stdout, stderr = self.invoke(**kwargs)
        self.assertEqual(actual, code)
        self.assertEqual(stderr, "")
        self.assertEqual(len(stdout.splitlines()), 1)
        fields = dict(item.split("=", 1) for item in stdout.split())
        self.assertEqual(fields["time"], utc_time(self.clock.time()))
        self.assertEqual(fields["result"], result)
        self.assertEqual(fields["probe"], verdict)
        self.assertEqual(fields["submitted"], str(int(submitted)))
        if seconds is not None:
            self.assertEqual(fields["backoff_seconds"], str(seconds))
        return fields, stdout

    def log(self):
        return next(self.log_dir.glob("*.log")).read_text("utf-8")

    def records(self, phase):
        return [record for line in self.log().splitlines() if line.startswith("{")
                if (record := json.loads(line))["phase"] == phase]

    def uncertain(self, before, chk, seconds=60):
        self.wire.probes_before, self.wire.chk = before, chk
        self.expect(21, "uncertain", "uncertain", False, seconds)
        self.assertFalse(self.wire.submissions)

    def test_exact_probe_matches_skip_status_and_login(self):
        self.wire.probes_before = self.wire.probes_after
        self.expect(0, "online", "online", False, 0)
        self.assertEqual(self.wire.calls, [MS, MIUI])
        self.assertEqual([record["http_status"] for record in self.records("probe")], ["200", "204"])
        self.uncertain((reply(body="Microsoft Connect Test\n"), reply(204)), self.wire.chk)
        self.uncertain((reply(body="Microsoft Connect Test"), reply(200, "204")), self.wire.chk)
        self.uncertain((Response(200, body=b"Microsoft Connect Test"), reply(204)), self.wire.chk)

    def test_double_timeout_and_mixed_precede_offline(self):
        timeout = Response(error="timeout")
        self.uncertain((timeout, timeout), self.wire.chk)
        self.assertEqual([record["conclusion"] for record in self.records("probe")], ["timeout", "timeout"])
        self.assertTrue(all(record["http_status"] == "000" for record in self.records("probe")))
        self.clock.sleep(15)
        self.uncertain((reply(body="Microsoft Connect Test"), reply(302, location=[self.wire.landing])),
                       self.wire.chk, 45)
        self.assertEqual(self.state.retry().failures, 0)
        self.wire.probes_before = (reply(302, location=[self.wire.landing]), timeout)
        self.expect(26, "login_deferred", "portal_redirect", False, 45)

    def test_foreign_duplicate_or_disguised_redirect_precedes_offline(self):
        for locations in (
            [f"http://{FOREIGN}/login?credential=fixture"],
            [f"http://{PORTAL}.example.invalid/eportal/"],
            [f"http://{PORTAL}@{FOREIGN}/eportal/"],
            [f"http://{PORTAL}:1801/eportal/"], [f"https://{PORTAL}/eportal/"],
            [f"http://{PORTAL}:0/eportal/"], [" http://" + PORTAL + "/eportal/"],
            [self.wire.landing, self.wire.landing], [],
        ):
            with self.subTest(locations=locations):
                self.uncertain((reply(302, location=locations), Response(error="timeout")), self.wire.chk)
                self.assertEqual(self.records("probe")[-2]["location_count"], len(locations))
        self.assertNotIn(FOREIGN, self.log())
        self.assertNotIn(sha256(FOREIGN.encode()).hexdigest(), self.log())

    def test_online_chkstatus_overrides_portal_redirect(self):
        self.uncertain(self.wire.probes_before, reply(body=FIXTURES["chkstatus_online"]))
        self.assertEqual(self.records("chkstatus")[0]["result"], 1)

    def test_chkstatus_requires_exact_complete_envelope_and_integer(self):
        generic = (reply(body="intercepted"), reply(body="intercepted"))
        for payload in (
            'dr1002({"result":"0"})', 'dr1002({"result":false})', 'dr1002({"result":true})',
            'dr1002({"result":0.0})', 'dr1002({"result":2})', 'wrong({"result":0})',
            '{"result":0}',
            'dr1002({"result":0}); runOther()', 'dr1002({"result":0,})',
            'dr1002({"result":0,"z":NaN})', 'dr1002({"result":0,"z":Infinity})',
        ):
            with self.subTest(payload=payload):
                self.uncertain(generic, reply(body=payload))
        self.uncertain(generic, Response(200, body=FIXTURES["chkstatus_offline"].encode()))
        self.uncertain(generic, reply(500, FIXTURES["chkstatus_offline"]))
        self.clock.sleep(60)
        self.wire.chk = reply(body=FIXTURES["chkstatus_offline"])
        self.expect(21, "uncertain", "uncertain", False)
        self.assertEqual(self.records("chkstatus")[-1]["terminal_fields"]["v46ip_version"], 4)

    def test_chkstatus_duplicate_non_decision_keys_and_matching_result(self):
        self.wire.probes_before = (reply(body="intercepted"), reply(body="intercepted"))
        self.wire.chk = reply(body=(
            'dr1002({"result":0,"olno":1,"olno":2,"ret_code":1,"ret_code":2,'
            f'"v46ip":"192.0.2.41","v46ip":"{IP}","nested":{{"key":1,"key":2}},"result":0}})'
        ))
        self.expect(21, "uncertain", "uncertain", False)
        status, = self.records("chkstatus")
        self.assertEqual(status["result"], 0)
        self.assertEqual(status["terminal_fields"]["v46ip_version"], 4)

    def test_chkstatus_conflicting_result_is_invalid(self):
        self.wire.probes_before = (reply(body="intercepted"), reply(body="intercepted"))
        for first in ("1", "false", "0.0"):
            with self.subTest(first=first):
                self.wire.chk = reply(body=f'dr1002({{"result":{first},"result":0}})')
                code, stdout, stderr = self.invoke("probe", "--json")
                self.assertEqual((code, stderr), (21, ""))
                self.assertEqual(json.loads(stdout)["chkstatus"],
                                 {"checked": True, "format_valid": False, "result": None})
                self.expect(21, "uncertain", "uncertain", False)
        self.assert_no_login()

    def test_network_not_ready_is_zero_requests(self):
        for snapshot in (Network("default0", None, MAC, True), Network("default0", IP, MAC, False)):
            self.platform.snapshot = snapshot
            self.expect(20, "network_not_ready", "not_probed", False, 0)
            self.assertFalse(self.wire.calls)
            self.assertFalse(self.wire.connections)

    def test_online_with_missing_mac_reports_online(self):
        self.platform.snapshot = Network("default0", IP, None, True)
        self.wire.probes_before = self.wire.probes_after
        self.credential_text(f"USER={ACCOUNT}\nPASS='{PASSWORD}'\n")
        fields, _ = self.expect(0, "online", "online", False, 0)
        self.assertEqual(fields["warning"], MIGRATION)
        self.assertEqual(self.wire.calls, [MS, MIUI])
        self.assertFalse(self.records("network")[0]["mac_present"])

    def test_online_with_invalid_credentials_reports_online_and_redacts_reflection(self):
        reflected = "fixture-reflected-password"
        self.credential_text(f"CAMPUS_USER={ACCOUNT}\nCAMPUS_PASS={reflected}\n")
        self.credentials.chmod(0o640)
        self.wire.probes_before = (
            reply(body="Microsoft Connect Test", set_cookie=[f"{reflected}=fixture-value"]),
            reply(204),
        )
        self.expect(0, "online", "online", False, 0)
        self.assertEqual(self.wire.calls, [MS, MIUI])
        self.assertTrue(reflected not in self.log())

    def test_offline_with_missing_mac_is_config_error_and_retry_unchanged(self):
        self.platform.snapshot = Network("default0", IP, None, True)
        self.state_dir.mkdir(mode=0o700)
        retry = self.state_dir / "retry"
        deadline = self.clock.time() + 120
        retry.write_text(f"2 {deadline}\n")
        retry.chmod(0o600)
        self.expect(26, "login_deferred", "portal_redirect", False, 120)
        self.clock.sleep(120)
        self.expect(24, "config_error", "invalid_interface_mac", False, 0)
        self.assertEqual(retry.read_text(), f"2 {deadline}\n")
        self.assertEqual(self.wire.calls[:2], [MS, MIUI])
        self.assertFalse(self.wire.submissions)

    def test_invalid_login_inputs_preserve_stopped_uncertain_and_deferred(self):
        self.platform.snapshot = Network("default0", IP, None, True)
        self.credentials.chmod(0o640)
        self.state_dir.mkdir(mode=0o700)
        self.state.write_stop("stop_password", self.clock.time())
        offline = self.wire.probes_before
        timeout = Response(error="timeout")
        self.wire.probes_before = (timeout, timeout)
        self.expect(23, "stopped", "uncertain", False, 0)
        (self.state_dir / "stop").unlink()
        self.expect(21, "uncertain", "uncertain", False, 60)
        self.assertEqual(self.state.retry().failures, 0)
        self.wire.probes_before = offline
        self.expect(26, "login_deferred", "portal_redirect", False, 60)
        self.assertFalse(self.wire.submissions)

    def test_login_parameters_durable_retry_and_success(self):
        def before():
            self.assertEqual(self.state.retry().failures, 1)
            self.assertEqual(self.state.retry().remaining(self.clock.time()), 60)
            self.assertEqual(len(list(self.log_dir.glob("evidence/*/portal.json"))), 1)
            argv = Path("/proc/self/cmdline").read_bytes()
            for secret in (ACCOUNT, PASSWORD, quote_plus(ACCOUNT), quote_plus(PASSWORD), quote(PASSWORD, safe="")):
                self.assertTrue(secret.encode() not in argv)
        self.wire.before_login = before
        self.expect(10, "login_success", "portal_redirect", True, 0)
        params, = self.wire.submissions
        nonce, = params.pop("v")
        self.assertRegex(nonce, r"^[0-9]{1,9}$")
        expected = {
            "callback": "dr1003", "login_method": "1", "user_account": ACCOUNT, "user_password": PASSWORD,
            "wlan_user_ip": IP, "wlan_user_ipv6": "", "wlan_user_mac": "020000000040", "wlan_ac_ip": "",
            "wlan_ac_name": "", "jsVersion": "4.X", "terminal_type": "1", "lang": "zh-cn",
        }
        self.assertTrue(params == {key: [value] for key, value in expected.items()})
        self.assertEqual(self.clock.sleeps, [2])
        self.assertEqual(self.state.retry().failures, 0)

    def test_ok_result_and_both_checks_online(self):
        self.wire.login = reply(body='dr1003({"result":"ok"});')
        self.expect(10, "login_success", "portal_redirect", True, 0)
        verification = self.state_dir / "verified.json"
        previous = verification.read_bytes()
        self.wire.probes_after = (reply(body="Microsoft Connect Test"), Response(error="timeout"))
        self.expect(22, "authenticated_unreachable", "portal_redirect", True, 58)
        self.assertEqual([record["conclusion"] for record in self.records("recheck")[-2:]], ["online", "timeout"])
        self.assertEqual(verification.read_bytes(), previous)

    def test_invalid_login_responses_fail_even_if_recheck_online(self):
        for response in (
            reply(body='dr1003({"result":"1"})'), reply(body='dr1003({"result":true})'),
            reply(body='wrong({"result":1})'),
            reply(body='dr1003({"result":1}); runOther()'), reply(body="Dr.COMWebLoginID_3.htm"),
            reply(body='dr1003({"result":0,"ret_code":7,"msg":"other"})'),
            reply(405, FIXTURES["login_success"]),
            Response(200, body=FIXTURES["login_success"].encode()),
        ):
            with self.subTest(response=response):
                self.wire.login = response
                self.expect(22, "login_failed", "portal_redirect", True)
                self.assertIsNone(self.state.stop())
                self.clock.sleep(900)
                (self.state_dir / "attempts.json").unlink()
        self.assertEqual(len(self.records("recheck")), 16)

    def test_login_duplicate_non_decision_keys_and_matching_decision_values(self):
        self.wire.login = reply(
            body='dr1003({"result":1,"result":1,"ret_code":0,"ret_code":0,'
                 f'"msg":"密码错误","msg":"success","ss5":"{OPAQUE}","ss5":"new-token"}})',
            set_cookie=[f"{OPAQUE}=test-cookie"],
        )
        self.expect(10, "login_success", "portal_redirect", True, 0)
        record, = self.records("login")
        self.assertEqual(record["msg_summary"], {"category": "other", "length": len("success")})
        self.assertEqual(record["cookie_names"], [])
        self.assertNotIn(OPAQUE, self.log())

    def test_login_conflicting_result_or_ret_code_is_invalid(self):
        for payload in (
            '{"result":0,"result":1}',
            '{"result":true,"result":1}',
            '{"result":1,"ret_code":4,"ret_code":0}',
            '{"result":0,"ret_code":4,"ret_code":1,"msg":"密码错误"}',
        ):
            with self.subTest(payload=payload):
                self.wire.login = reply(body=f"dr1003({payload})")
                self.expect(22, "login_failed", "portal_redirect", True)
                self.assertEqual(self.records("login")[-1]["conclusion"], "unknown")
                self.assertIsNone(self.state.stop())
                self.clock.sleep(900)
                (self.state_dir / "attempts.json").unlink()

    def test_stop_needs_matching_code_and_credential_message(self):
        for payload, reason in (
            (FIXTURES["login_failure"], "stop_password"),
            ('dr1003({"result":0,"ret_code":"4","msg":"账号不存在"})', "stop_account"),
        ):
            with self.subTest(reason=reason):
                self.wire.login = reply(body=payload)
                self.expect(22, "login_failed", "portal_redirect", True, 58)
                self.assertEqual(self.state.stop()["reason"], reason)
                self.assertEqual(len(self.records("recheck")) % 2, 0)
                self.expect(23, "stopped", "portal_redirect", False)
                self.wire.probes_before = self.wire.probes_after
                self.expect(0, "online", "online", False, 0)
                self.assertIsNotNone(self.state.stop())
                (self.state_dir / "stop").unlink()
                self.wire.probes_before = (reply(302, location=[self.wire.landing]), Response(error="timeout"))
        self.assertEqual(len(self.wire.submissions), 2)

    def test_captcha_unrelated_codes_and_messages_only_back_off(self):
        for code, message, category in (
            (7, "密码错误", "password"), (1, "请输入验证码", "captcha"),
            (False, "密码错误", "password"),
            (4, "unknown outcome", "other"), (1, quote_plus("密码输入错误").replace("%", "%25"), "other"),
        ):
            with self.subTest(code=code, category=category):
                self.wire.login = reply(body="dr1003(" + json.dumps({"result": 0, "ret_code": code, "msg": message}) + ")")
                self.expect(22, "login_failed", "portal_redirect", True)
                self.assertIsNone(self.state.stop())
                self.assertEqual(self.records("login")[-1]["msg_summary"]["category"], category)
                self.clock.sleep(900)
                (self.state_dir / "attempts.json").unlink()

    def test_password_and_account_messages_take_priority_over_captcha(self):
        for code, message, category in (
            (1, "验证码错误，密码错误", "password"),
            ("4", "请输入验证码，账号不存在", "account"),
        ):
            with self.subTest(category=category):
                self.wire.login = reply(body="dr1003(" + json.dumps({"result": 0, "ret_code": code, "msg": message}) + ")")
                self.expect(22, "login_failed", "portal_redirect", True)
                self.assertEqual(self.state.stop()["reason"], f"stop_{category}")
                self.assertEqual(self.records("login")[-1]["msg_summary"]["category"], category)
                (self.state_dir / "stop").unlink()
                self.clock.sleep(self.state.retry().remaining(self.clock.time()))

    def test_backoff_sequence_cap_expiry_and_clear(self):
        self.wire.login = reply(405)
        for index, delay in enumerate((60, 120, 300, 900, 900), start=1):
            with self.subTest(delay=delay, index=index):
                self.expect(22, "login_failed", "portal_redirect", True, delay - 2)
                self.assertEqual(self.state.retry().failures, min(index, 4))
                self.expect(26 if index < 5 else 23, "login_deferred" if index < 5 else "stopped",
                            "portal_redirect", False, delay - 2)
                self.assertEqual(len(self.wire.submissions), index)
                self.clock.sleep(delay - 2)
        self.assertEqual(self.state.stop()["reason"], "stop_repeated_failures")
        status = json.loads(self.invoke("status", "--json")[1])
        self.assertEqual(status["consecutive_failures"], 5)
        (self.state_dir / "stop").unlink()
        (self.state_dir / "attempts.json").unlink()
        self.wire.login = reply(body=FIXTURES["login_success"])
        self.expect(10, "login_success", "portal_redirect", True, 0)
        self.assertFalse((self.state_dir / "retry").exists())

    def test_concurrent_round_does_not_touch_transport_or_submit(self):
        entered, resume = threading.Event(), threading.Event()
        results = []

        def hold():
            entered.set()
            self.assertTrue(resume.wait(3))
        self.wire.before_login = hold
        first = threading.Thread(target=lambda: results.append(self.invoke("run")))
        first.start()
        try:
            self.assertTrue(entered.wait(3))
            other = FakeTransport(self)
            code, out, stderr = self.invoke("run", "--trigger-source", "timer", wire=other)
            self.assertEqual((code, stderr), (25, ""))
            self.assertIn("result=already_running probe=skipped submitted=0", out)
            self.assertIn("trigger_source=timer", out)
            self.assertFalse(other.calls or other.connections)
        finally:
            resume.set()
            first.join(3)
        self.assertFalse(first.is_alive())
        self.assertEqual(results[0][0], 10)
        self.assertEqual(len(self.wire.submissions), 1)
        self.assertEqual(self.state.read_summary().result, "login_success")
        self.assertEqual(self.state.read_summary().trigger_source, "manual")

    def test_runtime_timeout_keeps_attempt_and_retry(self):
        def expire():
            self.clock.sleep(145)
        self.wire.before_login = expire
        self.expect(24, "config_error", "runtime_timeout", True, 0)
        self.assertEqual(self.state.retry().failures, 1)
        self.assertEqual(self.state.read_summary().probe, "runtime_timeout")
        self.assertFalse(self.records("recheck"))

    def test_runtime_signal_interrupts_blocking_login(self):
        blocked = threading.Event()
        entered = threading.Event()

        def block():
            entered.set()
            signal.setitimer(signal.ITIMER_REAL, 0.02)
            blocked.wait(5)
        self.wire.before_login = block
        self.expect(24, "config_error", "runtime_timeout", True, 60, runtime_limit=10)
        self.assertTrue(entered.is_set())
        self.assertEqual(self.state.retry().failures, 1)
        self.assertFalse(self.records("recheck"))

    def test_login_redirect_is_not_fetched_before_retry_is_persisted(self):
        target = f"http://{PORTAL}:801/eportal/portal/login?user_password={quote_plus(PASSWORD)}"
        self.wire.probes_before = (reply(302, location=[target]), Response(error="timeout"))

        def before():
            self.assertEqual(self.state.retry().failures, 1)
        self.wire.before_login = before
        self.expect(10, "login_success", "portal_redirect", True, 0)
        chain, = self.log_dir.glob("evidence/run-*/portal.json")
        self.assertEqual(json.loads(chain.read_text())["hops"], [])
        self.assertTrue(target not in self.wire.calls)

    def test_retry_write_failure_blocks_login(self):
        with patch.object(State, "write_retry", side_effect=OSError("fixture state I/O failed")):
            self.expect(24, "config_error", "diagnostics_io", False, 0)
        self.assertFalse(self.wire.submissions)

    def test_evidence_structure_permissions_and_secret_reflections(self):
        raw_and_encoded = " ".join((ACCOUNT, PASSWORD, quote_plus(ACCOUNT), quote_plus(PASSWORD),
                                   quote(PASSWORD, safe=""), COOKIE, OPAQUE, MAC, "020000000040"))
        self.wire.login = reply(
            body="dr1003(" + json.dumps({"result": 0, "ret_code": 7, "msg": raw_and_encoded}) + ");",
            server=[PASSWORD], location=[f"http://{FOREIGN}/outside?token={quote_plus(PASSWORD)}"],
            set_cookie=[f"DrCOMSession={COOKIE}; HttpOnly", f"{ACCOUNT}=something", f"other={OPAQUE}",
                        "020000000040=fixture-another-value"],
        )
        code, stdout, stderr = self.invoke()
        self.assertEqual(code, 22)
        evidence, = self.log_dir.glob("evidence/run-*")
        self.assertEqual({item.name for item in evidence.iterdir()},
                         {"initial.json", "portal.json", "root-config.json", "network.json", "login.json", "recheck.json"})
        files = sorted(self.log_dir.rglob("*")) + sorted(self.state_dir.rglob("*"))
        output = stdout + stderr
        for item in (self.state_dir, self.log_dir, *files):
            self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o700 if item.is_dir() else 0o600)
            if item.is_file():
                output += item.read_text("utf-8")
        for sensitive in (ACCOUNT, PASSWORD, quote_plus(ACCOUNT), quote_plus(PASSWORD), quote(PASSWORD, safe=""),
                          COOKIE, OPAQUE, MAC, "020000000040", FOREIGN, FIELD, "?ticket=", "?token=", "?c=ACSetting"):
            self.assertTrue(sensitive not in output)
        self.assertIn("DrCOMSession", output)
        self.assertNotIn(sha256(FIELD.encode()).hexdigest(), output)
        self.assertNotIn(sha256(b"020000000040").hexdigest(), output)
        self.assertNotIn(sha256(FOREIGN.encode()).hexdigest(), output)
        self.assertIn('"query_or_fragment_omitted": true', output)
        chain = json.loads((evidence / "portal.json").read_text())
        self.assertEqual(len(chain["hops"]), 2)
        self.assertEqual(chain["final_url"], chain["hops"][-1]["url"])
        login = json.loads((evidence / "login.json").read_text())
        self.assertIn("user_password", login["parameter_names"])
        self.assertEqual(login["msg_summary"], {"category": "other", "length": len(raw_and_encoded)})
        root = json.loads((evidence / "root-config.json").read_text())
        self.assertEqual(root["config"]["authloginpath"], "matched")

    def test_domain_interface_profile_and_suffix_overrides(self):
        host = "portal.example.invalid"
        configure = ("INTERFACE=uplink17\nACCOUNT_SUFFIX=@cmcc\nLOGIN_PORT=8081\nLOGIN_PATH=/custom/login\n"
                     "LOGIN_METHOD=3\nJS_VERSION=5.1\nTERMINAL_TYPE=2\nAC_IP=192.0.2.5\nAC_NAME='Test AC'\n"
                     "CONNECT_TIMEOUT=3\nREQUEST_TIMEOUT=8\nSETTLE_SECONDS=0\nFLAP_THRESHOLD=4\n")
        self.configure(host, configure)
        self.wire = FakeTransport(self, host, 8081, "/custom/login")
        for initial, expected in ((ACCOUNT, ACCOUNT + "@cmcc"), (ACCOUNT + "@cmcc", ACCOUNT + "@cmcc"),
                                  (ACCOUNT + "@telecom", ACCOUNT + "@telecom")):
            self.credential_text(f"CAMPUS_USER={initial}\nCAMPUS_PASS={PASSWORD}\n")
            self.expect(10, "login_success", "portal_redirect", True, 0)
            params = self.wire.submissions[-1]
            self.assertTrue(params["user_account"] == [expected])
            self.assertEqual((params["login_method"], params["jsVersion"], params["terminal_type"],
                              params["wlan_ac_ip"], params["wlan_ac_name"]),
                             (["3"], ["5.1"], ["2"], ["192.0.2.5"], ["Test AC"]))
            self.assertEqual(self.platform.interfaces[-1], "uplink17")
            self.assertEqual(self.wire.connections[-1], (IP, 3, 8))
            parsed = [urlsplit(url) for url in self.wire.calls]
            self.assertTrue(any((part.hostname, part.port, part.path) == (host, 8081, "/custom/login")
                                for part in parsed))
        self.assertEqual(self.clock.sleeps, [0, 0, 0])

    def test_probe_expected_status_and_body_override(self):
        self.configure(extra="PROBE_MS_STATUS=201\nPROBE_MS_BODY='P0 fixture'\n"
                             "PROBE_MIUI_STATUS=202\nPROBE_MIUI_BODY='第二组'\n")
        self.wire.probes_before = (reply(201, "P0 fixture"), reply(202, "第二组"))
        self.expect(0, "online", "online", False, 0)
        self.assertEqual(self.wire.calls, [MS, MIUI])

    def test_bad_configs_are_rejected_without_values_or_requests(self):
        prefix = f"PORTAL_HOST={PORTAL}\n"
        for contents, reason in (
            ("", "invalid_PORTAL_HOST"),
            ("PORTAL_HOST=192.0.2.42:801\n", "invalid_PORTAL_HOST"),
            ("PORTAL_HOST=https://portal.example.invalid\n", "invalid_PORTAL_HOST"),
            (prefix + "PORTAL_HOST=portal.example.invalid\n", "duplicate_config_key_PORTAL_HOST"),
            (prefix + f"UNKNOWN={PASSWORD}\n", "unknown_config_key"),
            (prefix + "CONNECT_TIMEOUT=0\n", "invalid_CONNECT_TIMEOUT"),
            (prefix + "REQUEST_TIMEOUT=13\n", "invalid_REQUEST_TIMEOUT"),
            (prefix + "CONNECT_TIMEOUT=9\nREQUEST_TIMEOUT=8\n", "invalid_CONNECT_TIMEOUT"),
            (prefix + "SETTLE_SECONDS=6\n", "invalid_SETTLE_SECONDS"),
            (prefix + "PROFILE=other\n", "invalid_PROFILE"),
            (prefix + "LOGIN_PORT=0\n", "invalid_LOGIN_PORT"),
            (prefix + "LOGIN_PATH=//portal.example.invalid/x\n", "invalid_LOGIN_PATH"),
            (prefix + "PROBE_MS_URL=http://EXAMPLE.invalid/check\n"
             "PROBE_MIUI_URL=https://example.invalid./different\n", "probe_hosts_must_differ"),
        ):
            with self.subTest(reason=reason):
                self.config.write_text(contents, encoding="utf-8")
                _, stdout = self.expect(24, "config_error", reason, False, 0)
                self.assertTrue(PASSWORD not in stdout)
        self.config.chmod(0o664)
        self.expect(24, "config_error", "invalid_config_permissions", False, 0)
        self.config.unlink()
        self.expect(24, "config_error", "invalid_config_file", False, 0)
        self.assertFalse(self.wire.calls or self.wire.connections)

    def test_offline_with_invalid_credentials_fails_before_submission(self):
        self.credentials.chmod(0o640)
        self.expect(24, "config_error", "invalid_credentials_permissions", False, 0)
        target = self.credentials.rename(self.root / "credentials-target")
        target.chmod(0o600)
        self.credentials.symlink_to(target)
        self.expect(24, "config_error", "invalid_credentials_file", False, 0)
        self.credentials.unlink()
        for contents, label in (
            ("CAMPUS_USER=fixture\n", "invalid_CAMPUS_PASS"),
            (f"CAMPUS_USER=fixture\nCAMPUS_USER=fixture\nCAMPUS_PASS={PASSWORD}", "duplicate_credentials_key_CAMPUS_USER"),
            (f"CAMPUS_USER=fixture\nCAMPUS_PASS={PASSWORD}\nOTHER=value", "unknown_credentials_key"),
            (f"CAMPUS_USER=fixture\nUSER=other\nCAMPUS_PASS={PASSWORD}", "conflicting_CAMPUS_USER"),
            (f"CAMPUS_USER=fixture\nCAMPUS_PASS={PASSWORD}\nPASS=other", "conflicting_CAMPUS_PASS"),
            ("CAMPUS_USER=fixture\nCAMPUS_PASS=\x01value", "invalid_CAMPUS_PASS"),
            ("#" + "x" * 4096, "credentials_too_large"),
        ):
            with self.subTest(label=label):
                self.credential_text(contents)
                _, stdout = self.expect(24, "config_error", label, False, 0)
                self.assertTrue(PASSWORD not in stdout)
        self.credentials.unlink()
        os.mkfifo(self.credentials, 0o600)
        self.expect(24, "config_error", "invalid_credentials_file", False, 0)
        self.assertEqual(self.wire.calls[:2], [MS, MIUI])
        self.assertFalse(self.wire.submissions)
        self.assertFalse((self.state_dir / "retry").exists())

    def test_legacy_credentials_are_literal_and_warn(self):
        guard = self.root / "shell-must-not-run"
        literal = f"$(touch {guard})"
        for names in (f"USER={ACCOUNT}\nPASS='{literal}'\n",
                      f"USER={ACCOUNT}\nCAMPUS_USER={ACCOUNT}\nPASS='{literal}'\nCAMPUS_PASS='{literal}'\n"):
            self.credential_text(names)
            with patch.dict(os.environ, {"USER": "wrong-system-account", "PASS": "wrong-system-password"}):
                fields, _ = self.expect(10, "login_success", "portal_redirect", True, 0)
            self.assertEqual(fields["warning"], MIGRATION)
            self.assertTrue(self.wire.submissions[-1]["user_account"] == [ACCOUNT])
            self.assertTrue(self.wire.submissions[-1]["user_password"] == [literal])
        self.assertFalse(guard.exists())
        self.assertIn(MIGRATION, self.log())
        self.assertTrue(literal not in self.log())

    def test_credentials_owned_by_another_user_are_rejected(self):
        owner = os.geteuid()
        with patch("drcom_guard.config.os.geteuid", return_value=owner + 1):
            with self.assertRaisesRegex(ConfigError, "^invalid_credentials_permissions$"):
                load_credentials(self.credentials)

    def test_status_reads_local_files_without_credentials_or_network(self):
        self.wire.login = reply(body=FIXTURES["login_failure"])
        self.expect(22, "login_failed", "portal_redirect", True, 58)
        self.credentials.unlink()
        before = list(self.wire.calls), self.platform.interfaces[:]
        self.clock.sleep(5)
        code, stdout, stderr = self.invoke("status", "--json")
        self.assertEqual((code, stderr), (0, ""))
        result = json.loads(stdout)
        self.assertEqual(result["stop"]["reason"], "stop_password")
        self.assertTrue(result["stopped"])
        self.assertEqual((result["backoff_stage"], result["backoff_seconds"]), (1, 53))
        self.assertEqual(result["last_summary"]["result"], "login_failed")
        self.assertEqual(result["last_summary"]["submitted"], 1)
        code, stdout, stderr = self.invoke("status")
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("stopped=1 backoff_stage=1 backoff_seconds=53", stdout)
        self.assertIn("stop_reason=stop_password", stdout)
        self.assertEqual(before, (self.wire.calls, self.platform.interfaces))

    def test_directory_precedence_and_empty_status_create_nothing(self):
        configured_state, configured_log = self.root / "configured-state", self.root / "configured-log"
        self.configure(extra=f"STATE_DIR={configured_state}\nLOG_DIR={configured_log}\n")
        cli_state, cli_log = self.root / "cli-state", self.root / "cli-log"
        args = ["--state-dir", str(cli_state), "--log-dir", str(cli_log)]
        code, stdout, _ = self.invoke("status", "--json", *args)
        self.assertEqual(code, 0)
        self.assertIsNone(json.loads(stdout)["last_summary"])
        self.assertFalse(cli_state.exists() or cli_log.exists())
        self.assertEqual(self.invoke("run", *args)[0], 10)
        self.assertTrue((cli_state / "last.json").is_file())
        self.assertEqual(len(list(cli_log.glob("*.log"))), 1)
        self.assertFalse(configured_state.exists() or configured_log.exists())
        self.assertEqual(self.invoke()[0], 10)
        self.assertTrue((configured_state / "last.json").is_file())
        self.assertEqual(len(list(configured_log.glob("*.log"))), 1)

    def test_log_and_evidence_rotation(self):
        now = self.clock.time()
        recorder = Recorder(self.log_dir, now)
        recorder.prepare()
        today = date.fromisoformat(utc_time(now)[:10])
        stale = self.log_dir / f"drcom-guard-{today - timedelta(days=14)}.log"
        fresh = self.log_dir / f"drcom-guard-{today - timedelta(days=13)}.log"
        for item in (stale, fresh):
            item.touch()
        recorder.log_path.write_bytes(b"x" * (1024 * 1024))
        for index in range(36):
            recorder.start_evidence(now + index)
        self.assertEqual(len(list(self.log_dir.glob("evidence/run-*"))), 32)
        self.assertFalse(list(self.log_dir.glob(f"evidence/run-{today:%Y%m%d}T000000Z-*")))
        self.wire.probes_before = self.wire.probes_after
        self.expect(0, "online", "online", False, 0)
        self.assertFalse(stale.exists())
        self.assertTrue(fresh.exists())
        self.assertLess(recorder.log_path.stat().st_size, 1024 * 1024)
        self.assertEqual(recorder.log_path.with_suffix(".log.1").stat().st_size, 1024 * 1024)

    def test_unknown_argv_value_does_not_reach_stderr(self):
        code, stdout, stderr = self.invoke("run", "--unknown", PASSWORD)
        self.assertEqual(code, 24)
        self.assertEqual(stdout, "")
        self.assertIn("invalid_arguments", stderr)
        self.assertIn("Invalid arguments", stderr)

    def assert_no_login(self):
        self.assertFalse(self.wire.submissions)
        self.assertNotIn(self.wire.login_path, [urlsplit(url).path for url in self.wire.calls])

    def test_probe_ignores_missing_and_unreadable_credentials_without_writing(self):
        for credential_mode in (None, 0):
            with self.subTest(mode=credential_mode):
                if credential_mode is None:
                    self.credentials.unlink()
                else:
                    self.credential_text(f"CAMPUS_USER={ACCOUNT}\nCAMPUS_PASS={PASSWORD}\n")
                    self.credentials.chmod(credential_mode)
                    self.state_dir.mkdir()
                    self.log_dir.mkdir()
                with patch("drcom_guard.cli.load_credentials", side_effect=AssertionError("credentials read")), \
                     patch("drcom_guard.config.load_credentials", side_effect=AssertionError("credentials read")):
                    code, stdout, stderr = self.invoke("probe", "--json",
                                                       "--state-dir", str(self.state_dir),
                                                       "--log-dir", str(self.log_dir))
                self.assertEqual((code, stderr), (0, ""))
                report = json.loads(stdout)
                self.assertEqual(report["schema_version"], 1)
                self.assertEqual((report["conclusion"], report["confidence"]), ("drcom_eportal_offline", "high"))
                self.assertEqual(report["chkstatus"], {"checked": True, "format_valid": True, "result": 0})
                self.assertEqual(report["portal_host"], PORTAL)
                self.assertEqual(report["network"]["ipv4"], IP)
                self.assertTrue(report["network"]["mac_present"])
                self.assertNotIn("mac_sha256", report["network"])
                self.assertEqual(report["root_fields"]["unrecognized"], [])
                self.assertIn("authloginpath", report["root_fields"]["matched"])
                self.assertEqual(report["suggested_config"], {
                    "PORTAL_HOST": PORTAL, "INTERFACE": "default0", "PROFILE": "drcom-eportal", "LOGIN_PORT": 801,
                })
                for secret in (ACCOUNT, PASSWORD, COOKIE, OPAQUE, MAC, MAC.replace(":", "")):
                    self.assertNotIn(secret, stdout)
                self.assert_no_login()
                for directory in (self.state_dir, self.log_dir):
                    self.assertEqual(directory.exists(), credential_mode is not None)
                    self.assertEqual(list(directory.glob("*")), [])

    def test_probe_without_config_discovers_host_and_reports_bounded_overrides(self):
        self.wire.probe_urls = ("http://www.msftconnecttest.com/connecttest.txt",
                                "http://connect.rom.miui.com/generate_204")
        redirect = reply(302, location=[f"http://{PORTAL}:804/eportal/?ticket={quote_plus(PASSWORD)}"])
        self.wire.probes_before = (redirect, redirect)
        self.wire.root = ("<script>function loadConfig(){ authloginport=804; authuserfield='DDDDD';"
                          "authloginpath='/eportal/secret'; terminalidentity='2'; }</script>")
        out, err = io.StringIO(), io.StringIO()
        with patch("drcom_guard.probe.DEFAULT_CONFIG", self.root / "absent.env"):
            code = main(["probe", "--json"], output=out, errors=err, platform=self.platform,
                        transport_factory=self.wire.factory)
        self.assertEqual((code, err.getvalue()), (0, ""))
        report = json.loads(out.getvalue())
        self.assertIsNone(report["configured_portal_host"])
        self.assertEqual(report["discovered_portal_host"], PORTAL)
        self.assertEqual(report["probes"][0]["conclusion"], "portal_redirect")
        self.assertEqual(report["suggested_config"]["LOGIN_PORT"], 804)
        self.assertNotIn("LOGIN_PATH", report["suggested_config"])
        self.assertNotIn("/eportal/secret", out.getvalue())
        self.assertIn({"field": "authloginport", "status": "unrecognized"}, report["profile_differences"])
        self.assertIn("terminalidentity", report["root_fields"]["unrecognized"])
        self.assertIn("authsuccess", report["root_fields"]["missing"])
        self.assertEqual([urlsplit(url).path for url in self.wire.calls],
                         ["/connecttest.txt", "/generate_204", "/drcom/chkstatus", "/"])
        self.assert_no_login()
        self.assertFalse(self.state_dir.exists())
        self.assertFalse(self.log_dir.exists())

    def test_probe_conclusions_and_status_format(self):
        cases = (
            (self.wire.probes_after, self.wire.chk, 0, "online", None),
            ((reply(body="unknown"), reply(status=404)), reply(body="invalid"), 21, "not_drcom_or_unknown", None),
            ((reply(302, location=[self.wire.landing]), reply(body="unknown")),
             reply(body='dr1002({"result":"0"})'), 21, "not_drcom_or_unknown", False),
            ((reply(302, location=[self.wire.landing]), reply(204)), self.wire.chk, 21, "uncertain", True),
            ((Response(error="timeout"), Response(error="timeout")), self.wire.chk, 21, "uncertain", None),
        )
        self.config.write_text(f"PROBE_MS_URL={MS}\nPROBE_MIUI_URL={MIUI}\n", encoding="utf-8")
        self.wire.root = "<title>Unknown portal</title>"
        for responses, status, expected, conclusion, valid in cases:
            with self.subTest(conclusion=conclusion, valid=valid):
                self.wire.probes_before, self.wire.chk = responses, status
                code, text, stderr = self.invoke("probe", "--json")
                self.assertEqual((code, stderr), (expected, ""))
                data = json.loads(text)
                self.assertEqual(data["conclusion"], conclusion)
                self.assertEqual(data["chkstatus"]["format_valid"], valid)
                self.assertTrue(data["basis"])
                self.assert_no_login()
        self.wire.calls.clear()
        self.platform.snapshot = Network("default0", None, None, False)
        code, stdout, _ = self.invoke("probe")
        self.assertEqual(code, 20)
        self.assertIn("默认路由", stdout)
        self.assertEqual(self.wire.calls, [])

    def test_probe_online_checks_configured_portal_and_reports_root_fields(self):
        self.wire.probes_before = self.wire.probes_after
        self.wire.chk = reply(body=FIXTURES["chkstatus_online"])
        self.wire.root = "<script>authloginport=801; terminalidentity=2;</script>"
        with patch("drcom_guard.cli.load_credentials", side_effect=AssertionError("credentials read")):
            code, stdout, stderr = self.invoke("probe", "--json")
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertEqual((report["conclusion"], report["confidence"]), ("online", "high"))
        self.assertEqual(report["configured_portal_host"], PORTAL)
        self.assertEqual(report["chkstatus"], {"checked": True, "format_valid": True, "result": 1})
        self.assertTrue(report["root_checked"])
        self.assertEqual(report["root_fields"], {
            "matched": ["authloginport"],
            "unrecognized": ["terminalidentity"],
            "missing": ["authloginpath", "authloginparam", "authuserfield", "authpassfield",
                        "authsuccess", "authfail"],
        })
        self.assertCountEqual(report["profile_differences"], [
            {"field": name, "status": group}
            for group in ("missing", "unrecognized") for name in report["root_fields"][group]
        ])
        self.assertEqual([urlsplit(url).path for url in self.wire.calls],
                         ["/check", "/check", "/drcom/chkstatus", "/"])
        self.assert_no_login()
        self.assertFalse(self.state_dir.exists())
        self.assertFalse(self.log_dir.exists())

    def test_probe_online_reports_invalid_chkstatus_without_changing_conclusion(self):
        self.wire.probes_before = self.wire.probes_after
        self.wire.chk = reply(body='dr1002({"result":"0"})')
        code, stdout, stderr = self.invoke("probe", "--json")
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertEqual(report["conclusion"], "online")
        self.assertEqual(report["chkstatus"], {"checked": True, "format_valid": False, "result": None})
        self.assertTrue(report["root_checked"])
        self.assertEqual(report["profile_differences"], [{"field": "chkstatus", "status": "format_invalid"}])
        self.assert_no_login()

    def test_probe_never_follows_redirects_or_configured_login_probe_paths(self):
        self.configure(extra="LOGIN_PATH=/custom/login\n")
        self.wire.login_path = "/custom/login"
        self.wire.probes_before = (reply(302, location=[f"http://{PORTAL}/custom/login?user_password={quote(PASSWORD)}"]),
                                   reply(status=404))
        self.wire.root = ""
        self.assertEqual(self.invoke("probe", "--json")[0], 0)
        self.assert_no_login()
        self.wire.calls.clear()
        self.config.write_text(f"PORTAL_HOST={PORTAL}\nPROBE_MS_URL=http://{PORTAL}/custom/%6cogin\n"
                               "LOGIN_PATH=/custom/login\n", encoding="utf-8")
        for command, flag in (("probe", "--json"), ("run", "--dry-run")):
            self.assertEqual(self.invoke(command, flag)[0], 24)
        self.assertEqual(self.wire.calls, [])

    def test_dry_run_never_creates_a_file_or_submits(self):
        trials = (
            (self.wire.probes_before, 26, "dry_run_offline"),
            (self.wire.probes_after, 0, "online"),
            ((Response(error="timeout"), Response(error="timeout")), 21, "uncertain"),
        )
        for responses, expected, result in trials:
            with self.subTest(result=result):
                self.wire.probes_before = responses
                code, stdout, stderr = self.invoke("run", "--dry-run")
                self.assertEqual((code, stderr), (expected, ""))
                self.assertIn(f"result={result}", stdout)
                self.assertIn("submitted=0", stdout)
                self.assert_no_login()
                self.assertFalse(self.state_dir.exists())
                self.assertFalse(self.log_dir.exists())
        self.wire.calls.clear()
        self.platform.snapshot = Network("default0", None, None, False)
        self.assertEqual(self.invoke("run", "--dry-run")[0], 20)
        self.assertEqual(self.wire.calls, [])

    def test_dry_run_offline_without_credentials_or_mac(self):
        self.credentials.unlink()
        self.platform.snapshot = Network("default0", IP, None, True)
        with patch("drcom_guard.cli.load_credentials", side_effect=AssertionError("credentials read")):
            code, stdout, stderr = self.invoke("run", "--dry-run")
        self.assertEqual((code, stderr), (26, ""))
        self.assertIn("result=dry_run_offline", stdout)
        self.assertIn("submitted=0", stdout)
        self.assert_no_login()
        self.assertFalse(self.state_dir.exists())
        self.assertFalse(self.log_dir.exists())

    def test_run_offline_without_credentials_still_reports_config_error(self):
        self.credentials.unlink()
        self.expect(24, "config_error", "invalid_credentials_file", False, 0)
        self.assert_no_login()

    def test_dry_run_preserves_existing_stop_retry_summary_logs_and_modes(self):
        self.wire.login = reply(body=FIXTURES["login_failure"])
        self.expect(22, "login_failed", "portal_redirect", True)
        self.wire.submissions.clear()
        self.wire.calls.clear()

        def snapshot():
            return {item.relative_to(self.root): (stat.S_IMODE(item.stat().st_mode), item.stat().st_mtime_ns,
                                                 item.read_bytes() if item.is_file() else None)
                    for item in self.root.rglob("*")}

        original = snapshot()
        code, stdout, _ = self.invoke("run", "--dry-run")
        self.assertEqual(code, 23)
        self.assertIn("result=stopped", stdout)
        self.assertEqual(snapshot(), original)
        self.wire.probes_before = self.wire.probes_after
        self.assertEqual(self.invoke("run", "--dry-run")[0], 0)
        self.assertEqual(snapshot(), original)
        (self.state_dir / "stop").unlink()
        original = snapshot()
        self.wire.probes_before = (reply(302, location=[self.wire.landing]), reply(302, location=[self.wire.landing]))
        code, stdout, _ = self.invoke("run", "--dry-run")
        self.assertEqual(code, 26)
        self.assertIn("result=login_deferred", stdout)
        self.assert_no_login()
        self.assertEqual(snapshot(), original)

    def test_evidence_exports_redacted_recent_files_and_refuses_overwrite(self):
        reflected = f"{ACCOUNT} {PASSWORD} {COOKIE} {OPAQUE} {MAC}"
        self.wire.login = reply(body=f'dr1003({{"result":1,"msg":{json.dumps(reflected)}}})',
                                set_cookie=[f"DrCOMSession={COOKIE}"])
        self.expect(10, "login_success", "portal_redirect", True)
        self.clock.now += 86400
        self.expect(10, "login_success", "portal_redirect", True)
        verification = self.state_dir / "verified.json"
        fingerprint = self.state.read_summary().config_fingerprint
        self.assertEqual(stat.S_IMODE(verification.stat().st_mode), 0o600)
        self.assertEqual(json.loads(verification.read_bytes()), {
            "time": utc_time(self.clock.time()), "config_fingerprint": fingerprint,
        })
        recent = sorted((self.log_dir / "evidence").iterdir())[-1]
        decoy = recent / "credentials.env"
        decoy.write_bytes(self.credentials.read_bytes())
        decoy.chmod(0o600)
        decoy = recent / verification.name
        decoy.write_bytes(verification.read_bytes())
        decoy.chmod(0o600)
        bundle = self.root / "export.tar.gz"
        with patch("drcom_guard.cli.load_credentials", side_effect=AssertionError("credentials read")), \
             patch("drcom_guard.config.load_credentials", side_effect=AssertionError("credentials read")):
            code, stdout, stderr = self.invoke("evidence", "--bundle", str(bundle))
        self.assertEqual((code, stdout.strip(), stderr), (0, str(bundle), ""))
        self.assertEqual(stat.S_IMODE(bundle.stat().st_mode), 0o600)
        with tarfile.open(bundle) as archive:
            members = {item.name: archive.extractfile(item).read() for item in archive if item.isfile()}
        self.assertEqual(set(members), {
            "manifest.json", "status.json", f"logs/drcom-guard-{utc_time(self.clock.time())[:10]}.log",
            *(f"evidence/{recent.name}/{name}" for name in
              ("initial.json", "network.json", "portal.json", "root-config.json", "login.json", "recheck.json")),
        })
        status = json.loads(members["status.json"])
        status_output = self.invoke("status", "--json")[1]
        self.assertEqual(status, json.loads(status_output))
        self.assertIs(status["last_summary"]["config_fingerprint_present"], True)
        self.assertNotIn("config_fingerprint", status["last_summary"])
        self.assertRegex(fingerprint, r"^[0-9a-f]{64}$")
        self.assertNotIn(fingerprint, status_output)
        manifest = json.loads(members["manifest.json"])
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["generated_at"], utc_time(self.clock.time()))
        self.assertIn("version", manifest)
        for secret in (ACCOUNT, PASSWORD, quote_plus(PASSWORD), COOKIE, OPAQUE, MAC, MAC.replace(":", ""), fingerprint):
            self.assertNotIn(secret.encode("utf-8"), b"\n".join(members.values()))
        saved = bundle.read_bytes()
        code, _, stderr = self.invoke("evidence", "--bundle", str(bundle))
        self.assertEqual(code, 24)
        self.assertIn("bundle_exists", stderr)
        self.assertEqual(bundle.read_bytes(), saved)

    def test_evidence_without_records_creates_no_bundle_and_log_only_is_exportable(self):
        bundle = self.root / "export.tar.gz"
        code, _, stderr = self.invoke("evidence", "--bundle", str(bundle))
        self.assertEqual(code, 24)
        self.assertIn("no_evidence", stderr)
        self.assertFalse(bundle.exists())
        self.wire.probes_before = self.wire.probes_after
        self.expect(0, "online", "online", False)
        self.assertEqual(self.invoke("evidence", "--bundle", str(bundle))[0], 0)
        with tarfile.open(bundle) as archive:
            self.assertEqual(len(archive.getnames()), 3)

    def test_single_signals_and_certificate_failure_never_submit(self):
        redirects = self.wire.probes_before
        cases = (
            ((reply(body="intercept"), reply(body="intercept")), self.wire.chk, "missing_portal_redirect"),
            (redirects, reply(body="invalid reply"), "missing_chkstatus_offline"),
            ((redirects[0], Response(error="tls_certificate")), self.wire.chk, "tls_certificate"),
        )
        for probes, chk, detail in cases:
            with self.subTest(detail=detail):
                self.wire.probes_before, self.wire.chk = probes, chk
                fields, _ = self.expect(21, "uncertain", "uncertain", False)
                self.assertEqual(fields["detail"], detail)
        self.assert_no_login()

    def test_diagnosis_is_rechecked_after_capture(self):
        get = self.wire.get

        def recover_on_root(url):
            response = get(url)
            if urlsplit(url).path == "/":
                self.wire.probes_before = self.wire.probes_after
            return response

        with patch.object(self.wire, "get", side_effect=recover_on_root):
            self.expect(21, "uncertain", "network_changed", False)
        self.assert_no_login()
        self.assertFalse((self.state_dir / "attempts.json").exists())

    def test_interface_snapshot_changes_before_submission(self):
        original = self.platform.snapshot
        new = Network(original.interface, "192.0.2.41", original.mac, True)
        with patch.object(self.platform, "network", side_effect=[original, original, new]):
            self.expect(21, "uncertain", "network_changed", False)
        self.assert_no_login()

    def test_selected_wall_interface_without_default_route(self):
        result = Network("wall0", IP, MAC, False, route_mismatch=True)
        with patch.object(self.platform, "network", return_value=result):
            self.expect(20, "network_not_ready", "interface_route_mismatch", False)
        self.assertFalse(self.wire.calls)

    def test_flapping_cooldown_survives_online_round_and_wall_clock_rollback(self):
        self.configure(extra="FLAP_THRESHOLD=2\n")
        self.expect(10, "login_success", "portal_redirect", True, 0)
        self.expect(10, "login_success", "portal_redirect", True, 900)
        self.assertIn("Repeated reconnects", self.log())
        offline = self.wire.probes_before
        self.wire.probes_before = self.wire.probes_after
        self.expect(0, "online", "online", False, 900)
        self.wire.probes_before = offline
        self.clock.now -= 3600
        self.expect(26, "login_deferred", "portal_redirect", False, 900)
        data = json.loads(self.invoke("status", "--json")[1])
        self.assertEqual((data["backoff_reason"], data["backoff_seconds"]), ("flapping", 900))
        self.assertEqual(len(self.wire.submissions), 2)
        self.clock.now = self.state.retry().deadline
        self.expect(10, "login_success", "portal_redirect", True, 0)

    def test_config_version_and_http_consent_gate_submission(self):
        self.configure(extra="CONFIG_VERSION=2\n")
        self.expect(24, "config_error", "unsupported_CONFIG_VERSION", False)
        self.assertFalse(self.wire.calls)
        self.config.write_text(self.config.read_text().replace("CONFIG_VERSION=2", "CONFIG_VERSION=1")
                               .replace("HTTP_RISK_ACCEPTED=yes", "HTTP_RISK_ACCEPTED=no"))
        self.expect(24, "config_error", "http_risk_unconfirmed", False)
        self.config.write_text(self.config.read_text().replace("HTTP_RISK_ACCEPTED=no", "HTTP_RISK_ACCEPTED=yes"))
        code, stdout, _ = self.invoke("run", "--test-no-confirm")
        self.assertEqual(code, 24)
        self.assertIn("probe=confirmation_required", stdout)
        self.assert_no_login()

    def test_credential_outer_spaces_are_preserved(self):
        self.credential_text("CAMPUS_USER=fixture\nCAMPUS_PASS='  account secret  '\n")
        self.assertEqual(load_credentials(self.credentials).password, "  account secret  ")

    def test_login_response_redirect_is_never_followed(self):
        self.wire.login = reply(302, location=[f"http://{FOREIGN}/unexpected"])
        self.expect(22, "login_failed", "portal_redirect", True)
        self.assertEqual(len(self.wire.submissions), 1)
        self.assertFalse(any(urlsplit(url).hostname == FOREIGN for url in self.wire.calls))

    def test_login_socket_binding_failure_is_zero_submissions(self):
        get = self.wire.get

        def deny_login(url):
            if urlsplit(url).path == self.wire.login_path:
                return Response(error="route_unverified")
            return get(url)

        with patch.object(self.wire, "get", side_effect=deny_login):
            self.expect(21, "uncertain", "route_unverified", False)
        self.assert_no_login()
        self.assertEqual(self.state.attempts().consecutive_failures(), 0)

    def test_successful_summary_fingerprint_matches_only_effective_configuration(self):
        self.wire.probes_before = self.wire.probes_after
        self.expect(0, "online", "online", False)
        summary_path = self.state_dir / "last.json"
        raw_summary = summary_path.read_text()
        fingerprint = json.loads(raw_summary)["config_fingerprint"]
        self.assertRegex(fingerprint, r"^[0-9a-f]{64}$")
        self.assertEqual(stat.S_IMODE(summary_path.stat().st_mode), 0o600)

        original = self.config.read_text()
        self.config.write_text("# formatting only\n" + "\n".join(reversed(original.splitlines())) + "\n")
        self.credentials.unlink()
        code, output, stderr = self.invoke("status", "--json")
        self.assertEqual((code, stderr), (0, ""))
        status = json.loads(output)
        self.assertIs(status["config_fingerprint_match"], True)
        self.assertIs(status["login_chain_verified"], False)
        self.assertIs(status["summary_expired"], False)
        self.assertIs(status["last_summary"]["config_fingerprint_present"], True)
        self.assertNotIn("config_fingerprint", status["last_summary"])
        self.assertNotIn(fingerprint, output)
        for secret in (ACCOUNT, PASSWORD):
            self.assertNotIn(secret, raw_summary + output)

        self.configure(host=FOREIGN)
        status = json.loads(self.invoke("status", "--json")[1])
        self.assertEqual(status["last_summary"]["result"], "online")
        self.assertIs(status["config_fingerprint_match"], False)
        self.assertNotIn(FOREIGN, json.dumps(status))

    def test_login_verification_survives_online_until_configuration_changes(self):
        self.expect(10, "login_success", "portal_redirect", True, 0)
        verification = self.state_dir / "verified.json"
        saved = verification.read_bytes()
        verified_at = self.state.read_summary().time
        self.clock.now += 120
        self.wire.probes_before = self.wire.probes_after
        self.expect(0, "online", "online", False, 0)
        code, stdout, stderr = self.invoke("status", "--json")
        self.assertEqual((code, stderr), (0, ""))
        status = json.loads(stdout)
        self.assertEqual(status["last_summary"]["result"], "online")
        self.assertIs(status["login_chain_verified"], True)
        self.assertNotIn(verified_at, stdout)
        self.assertNotIn(json.loads(saved)["config_fingerprint"], stdout)
        self.assertEqual(verification.read_bytes(), saved)

        self.configure(extra="SETTLE_SECONDS=3\n")
        code, stdout, stderr = self.invoke("status", "--json")
        self.assertEqual((code, stderr), (0, ""))
        self.assertIs(json.loads(stdout)["login_chain_verified"], False)
        self.expect(0, "online", "online", False, 0)
        code, stdout, stderr = self.invoke("status", "--json")
        self.assertEqual((code, stderr), (0, ""))
        status = json.loads(stdout)
        self.assertIs(status["config_fingerprint_match"], True)
        self.assertIs(status["login_chain_verified"], False)
        self.assertEqual(verification.read_bytes(), saved)

    def test_login_success_summary_excludes_credentials_and_expires_at_24_hours(self):
        self.expect(10, "login_success", "portal_redirect", True, 0)
        self.assertRegex(self.state.read_summary().config_fingerprint, r"^[0-9a-f]{64}$")
        now = self.clock.now
        for age, expired in ((0, False), (86399, False), (86400, True), (-1, True)):
            with self.subTest(age=age):
                self.clock.now = now + age
                code, stdout, stderr = self.invoke("status", "--json")
                self.assertEqual((code, stderr), (0, ""))
                status = json.loads(stdout)
                self.assertEqual(status["summary_age_seconds"], age)
                self.assertIs(status["summary_expired"], expired)
                self.assertIs(status["config_fingerprint_match"], True)
                self.assertIs(status["login_chain_verified"], True)
                for secret in (ACCOUNT, PASSWORD):
                    self.assertNotIn(secret, stdout + (self.state_dir / "last.json").read_text())

    def test_status_reads_legacy_success_summary_without_fingerprint(self):
        self.wire.probes_before = self.wire.probes_after
        self.expect(0, "online", "online", False)
        path = self.state_dir / "last.json"
        data = json.loads(path.read_text())
        del data["config_fingerprint"]
        del data["trigger_source"]
        serialized = json.dumps(data)
        path.write_text(serialized)
        code, stdout, stderr = self.invoke("status", "--json")
        self.assertEqual((code, stderr), (0, ""))
        status = json.loads(stdout)
        self.assertEqual(status["last_summary"]["result"], "online")
        self.assertIs(status["last_summary"]["config_fingerprint_present"], False)
        self.assertNotIn("config_fingerprint", status["last_summary"])
        self.assertIsNone(status["last_summary"]["trigger_source"])
        self.assertIsNone(status["config_fingerprint_match"])
        self.assertEqual(path.read_text(), serialized)

    def test_summary_binds_loaded_configuration_if_file_changes_during_run(self):
        self.wire.probes_before = self.wire.probes_after
        get = self.wire.get

        def edit_config(url):
            self.configure(host=FOREIGN)
            return get(url)

        with patch.object(self.wire, "get", side_effect=edit_config):
            self.expect(0, "online", "online", False)
        self.assertIs(json.loads(self.invoke("status", "--json")[1])["config_fingerprint_match"], False)

    def test_trigger_source_is_visible_in_log_and_last_summary(self):
        self.wire.probes_before = self.wire.probes_after
        for source in ("manual", "timer"):
            with self.subTest(source=source):
                args = () if source == "manual" else ("--trigger-source", source)
                code, out, stderr = self.invoke("run", *args)
                self.assertEqual((code, stderr), (0, ""))
                self.assertIn(f"trigger_source={source}", out)
                self.assertIn(f"trigger_source={source}", self.log().splitlines()[-1])
                self.assertEqual(json.loads(self.invoke("status", "--json")[1])["last_summary"]["trigger_source"],
                                 source)
