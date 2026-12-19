"""用内存桩门户覆盖本地向导、真实 HTTP 解析和单轮认证边界。"""

from contextlib import nullcontext
from http.server import BaseHTTPRequestHandler
import io
from ipaddress import IPv4Address
import json
from pathlib import Path
import signal
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from drcom_guard.cli import main
from drcom_guard.config import load_credentials, read_env
from drcom_guard.platforms import Network
from drcom_guard.setup import ENABLE, RISK, SUBMIT, WRITE
from drcom_guard.setup_discovery import LOCAL_RANGES, address_result
from drcom_guard.setup_system import RUNUSER, SetupSystem, write_env
from drcom_guard.transport import HTTPTransport
from tests.test_guard import Clock
from tests.test_stub_portal import MemoryConnection

HOST = str(LOCAL_RANGES[-1].network_address + 42)
OTHER = str(LOCAL_RANGES[-1].network_address + 43)
PUBLIC = str(IPv4Address(0x08080404))
DOMAIN = "portal.example.test"
ACCOUNT = "setup-fixture"
PASSWORD = 'fictional "$/& password'


class SetupPortal(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        pass

    def do_GET(self):
        fixture = self.server.portal
        path = urlsplit(self.path).path
        host = self.headers["Host"].split(":")[0]
        fixture.requests.append((host, path))
        status, body, redirect = 200, b"", None
        if host in {"www.msftconnecttest.com", "connect.rom.miui.com"}:
            if fixture.online:
                status, body = (200, b"Microsoft Connect Test") if path == "/connecttest.txt" else (204, b"")
            else:
                status = 302
                target = fixture.redirects.get((fixture.interface, path), fixture.host)
                redirect = f"http://{target}/eportal/?opaque=fixture"
        elif path == "/drcom/chkstatus":
            body = b'dr1002({"result":0})' if fixture.chkstatus else b"unknown"
        elif path == "/":
            body = f"<title>{fixture.title}</title><script>authloginport=801</script>".encode()
        elif path == "/eportal/portal/login":
            fixture.submissions += 1
            if fixture.accept:
                fixture.online = True
                body = b'dr1003({"result":1})'
            else:
                body = b'dr1003({"result":0,"ret_code":1,"msg":"wrong password"})'
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        if redirect:
            self.send_header("Location", redirect)
        self.end_headers()
        self.wfile.write(body)


class FixtureLinux:
    def __init__(self, root):
        self.config_state_dir = root / "state"
        self.config_log_dir = root / "logs"
        self.interfaces = ["fixture0"]

    def default_interfaces(self):
        return self.interfaces

    def probe_network(self, interface, routes):
        return Network(interface, str(LOCAL_RANGES[0].network_address + 12 + routes.index(interface)),
                       "02:00:00:00:00:40", True)

    def network(self, interface):
        return self.probe_network(interface or self.interfaces[0], self.interfaces)


class ScriptedTerminal:
    def __init__(self, output, answers, secrets):
        self.output = output
        self.answers = answers
        self.secrets = secrets

    def interactive(self):
        return True

    def say(self, text):
        print(text, file=self.output)

    def ask(self, question):
        self.say(question)
        answer = next(self.answers)
        return answer() if callable(answer) else answer

    def secret(self, question):
        self.say(question)
        answer = next(self.secrets)
        return answer() if callable(answer) else answer


class FixtureSystem(SetupSystem):
    def __init__(self, fixture):
        self.fixture = fixture
        self.config = fixture.root / "config.env"
        self.password = fixture.root / "credentials.env"
        self.installs = 0
        self.enables = 0
        self.commands = []

    def locked(self):
        return nullcontext()

    def configuration(self):
        return read_env(self.config) if self.config.exists() else None

    def credentials(self):
        return load_credentials(self.password) if self.password.exists() else None

    def installed(self):
        return self.config.exists()

    def install(self, values, credentials, say):
        self.installs += 1
        self.config.unlink(missing_ok=True)
        self.password.unlink(missing_ok=True)
        write_env(self.config, values)
        write_env(self.password, {"CAMPUS_USER": credentials.user, "CAMPUS_PASS": credentials.password})

    def service(self, *args):
        self.commands.append(args)
        if args[0] == "run" and "--yes" in args and self.fixture.before_run:
            self.fixture.before_run()
        extra = ["--credentials", str(self.password)] if args[0] == "run" else []
        code, output = self.fixture.call([args[0], "--config", str(self.config), *extra, *args[1:]])
        return subprocess.CompletedProcess(args, code, output, "")

    def enable(self):
        self.enables += 1
        return True


class SetupTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.platform = FixtureLinux(self.root)
        self.clock = Clock()
        self.system = FixtureSystem(self)
        self.host = HOST
        self.title = "Fixture University"
        self.interface = ""
        self.redirects = {}
        self.requests = []
        self.submissions = 0
        self.accept = self.online = False
        self.chkstatus = True
        self.before_run = None
        patcher = patch("tests.test_stub_portal.PortalHandler", SetupPortal)
        patcher.start()
        self.addCleanup(patcher.stop)

    def transport(self, ip, connect, total, *, interface):
        self.interface = interface
        return HTTPTransport(ip, connect, total, interface=interface,
                             resolver=lambda *_args: [("127.0.0.1", 80)],
                             socket_factory=lambda *_args: MemoryConnection(self))

    def call(self, args):
        output, errors = io.StringIO(), io.StringIO()
        code = main(args, platform=self.platform, transport_factory=self.transport, output=output, errors=errors,
                    clock=self.clock.time, monotonic=self.clock.time, sleep=self.clock.sleep)
        return code, output.getvalue() + errors.getvalue()

    def wizard(self, *answers, secrets=(ACCOUNT, ACCOUNT, PASSWORD, PASSWORD), flags=()):
        with patch("drcom_guard.setup.Terminal", side_effect=lambda output: ScriptedTerminal(
            output, iter(answers), iter(secrets)
        )), patch("drcom_guard.setup.SetupSystem", return_value=self.system):
            return self.call(["setup", *flags])

    def manual(self, *answers):
        return self.wizard("M", HOST, "801", "/eportal/portal/login", "REVIEWED", HOST, *answers)

    def offline(self, *answers, **kwargs):
        return self.wizard("REVIEWED", self.host, *answers, **kwargs)

    def test_online_exit_and_wait_are_read_only(self):
        self.online = True
        code, output = self.wizard("Q", secrets=())
        self.assertEqual(code, 0)
        self.assertIn("无法自动发现门户", output)
        self.assertEqual([path for _, path in self.requests], ["/connecttest.txt", "/generate_204"])
        self.requests.clear()
        code, output = self.wizard("W", secrets=())
        self.assertEqual(code, 24)
        self.assertIn("超时", output)
        self.assertGreater(len(self.requests), 2)
        self.assertEqual({path for _, path in self.requests}, {"/connecttest.txt", "/generate_204"})
        self.assertEqual(self.submissions, 0)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_online_manual_default_keeps_timer_disabled(self):
        self.online = True
        code, output = self.manual("NONE", "ACCOUNT", RISK, WRITE, "")
        self.assertEqual(code, 0, output)
        self.assertIn("上网正常", output)
        self.assertIn("登录链路未验证", output)
        self.assertIn("[y/N]", output)
        self.assertIn("工具不做通知", output)
        self.assertNotIn("配置成功", output)
        self.assertNotIn("已保护", output)
        self.assertEqual(self.system.enables, 0)
        self.assertEqual(self.submissions, 0)
        self.assertIs(self.system.status()["login_chain_verified"], False)

    def test_online_timer_requires_exact_phrase(self):
        self.online = True
        code, output = self.manual("NONE", "ACCOUNT", RISK, WRITE, "y", "")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.system.enables, 0)
        code, output = self.manual("NONE", "ACCOUNT", RISK, "y", ENABLE)
        self.assertEqual(code, 0, output)
        self.assertEqual(self.system.enables, 1)
        self.assertEqual(self.submissions, 0)

    def test_manual_stays_zero_submission_if_network_goes_offline(self):
        self.online = True

        def write():
            self.online = False
            return WRITE

        code, output = self.manual("NONE", "ACCOUNT", RISK, write)
        self.assertEqual(code, 0, output)
        self.assertIn("登录链路未验证", output)
        self.assertEqual(self.submissions, 0)
        self.assertNotIn(("run", "--yes"), self.system.commands)

    def test_public_redirect_requires_external_switch(self):
        self.check_external(PUBLIC)

    def test_domain_redirect_requires_external_switch(self):
        self.check_external(DOMAIN)

    def check_external(self, host):
        self.host = host
        code, output = self.wizard(secrets=())
        self.assertEqual(code, 24, output)
        self.assertIn("DNS", output)
        self.assertNotIn(host, output)
        self.assertNotIn(host, [visited for visited, _ in self.requests])
        code, output = self.wizard("", secrets=(), flags=("--allow-external-portal",))
        self.assertEqual(code, 0, output)
        self.assertIn(f"http://{host}/eportal/", output)
        self.assertIn("DNS", output)
        self.assertEqual(self.submissions, 0)

    def test_default_address_ranges_are_explicit(self):
        for network in LOCAL_RANGES:
            self.assertEqual(address_result(str(network.network_address + 5), False), "allowed")
        for host in ("127.0.0.1", "169.254.0.1", "240.0.0.1", "224.0.0.1", "127.1"):
            self.assertEqual(address_result(host, True), "invalid_address")

    def test_probe_hosts_must_agree(self):
        self.redirects["fixture0", "/generate_204"] = OTHER
        code, output = self.wizard(secrets=())
        self.assertEqual(code, 24, output)
        self.assertIn("uncertain", output)
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(self.submissions, 0)

    def test_independent_rediscovery_must_agree(self):
        def checked():
            self.host = OTHER
            return "REVIEWED"

        code, output = self.wizard(checked, secrets=())
        self.assertEqual(code, 24, output)
        self.assertIn("复测结果变化", output)
        self.assertEqual(self.submissions, 0)

    def test_terminal_title_has_visible_length_limit(self):
        self.title = "\x1b[31mFixture\x1b[0m\x1b]hidden-window\x07&#27;[2J\u202e" + "Z" * 150
        code, output = self.wizard("", secrets=())
        self.assertEqual(code, 0, output)
        title = next(line for line in output.splitlines() if "Page title" in line)
        self.assertEqual(title.split("«")[1].rstrip("»"), "Fixture" + "Z" * 73)
        self.assertNotIn("\x1b", output)
        self.assertNotIn("opaque", output)
        self.assertNotIn("hidden-window", output)

    def test_non_tty_and_secret_arguments_rejected_before_discovery(self):
        self.assertEqual(self.call(["setup"])[0], 24)
        for flag in ("--password", "--yes"):
            self.assertEqual(self.call(["setup", flag])[0], 24)
        self.assertEqual(self.requests, [])

    def test_no_default_host_confirmation(self):
        code, output = self.wizard("REVIEWED", "", secrets=())
        self.assertEqual(code, 24, output)
        self.assertIn("门户主机未确认", output)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_wrong_password_submitted_once_and_redacted(self):
        code, output = self.offline("NONE", "ACCOUNT", RISK, WRITE, SUBMIT)
        self.assertEqual(code, 22, output)
        self.assertIn("login_failed password", output)
        self.assertEqual(self.submissions, 1)
        status = self.system.status()
        self.assertEqual(status["stop"]["reason"], "stop_password")
        self.assertEqual(status["consecutive_failures"], 1)
        self.assertIs(status["login_chain_verified"], False)
        contents = json.dumps(status) + "".join(path.read_text() for path in
                                                self.platform.config_log_dir.rglob("*") if path.is_file())
        for secret in (ACCOUNT, PASSWORD, "fictional"):
            self.assertNotIn(secret, contents)

    def test_uncertain_service_evidence_does_not_submit(self):
        self.before_run = lambda: setattr(self, "chkstatus", False)
        code, output = self.offline("NONE", "ACCOUNT", RISK, WRITE, SUBMIT)
        self.assertEqual(code, 21, output)
        self.assertIn("uncertain", output)
        self.assertEqual(self.submissions, 0)

    def test_suffix_ambiguity_zero_submission(self):
        for suffix, secrets in (("", ()), ("NONE", ("fixture@wrong",))):
            code, output = self.offline(suffix, secrets=secrets)
            self.assertEqual(code, 24, output)
            self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.submissions, 0)

    def test_interface_conflict_and_unconfirmed_selection_zero_submission(self):
        self.platform.interfaces.append("fixture1")
        self.redirects["fixture1", "/connecttest.txt"] = OTHER
        self.redirects["fixture1", "/generate_204"] = OTHER
        code, output = self.wizard(secrets=())
        self.assertEqual(code, 24, output)
        self.assertIn("各出口不一致", output)
        self.redirects.clear()
        code, output = self.offline("", secrets=())
        self.assertEqual(code, 24, output)
        self.assertIn("未确认当前默认出口", output)
        self.assertEqual(self.submissions, 0)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_agreeing_interfaces_still_require_explicit_selection(self):
        self.platform.interfaces.append("fixture1")
        code, output = self.offline("fixture0", "NONE", "ACCOUNT", "", WRITE)
        self.assertEqual(code, 0, output)
        self.assertEqual(self.system.configuration()["INTERFACE"], "fixture0")
        self.assertEqual(self.system.configuration()["HTTP_RISK_ACCEPTED"], "no")
        self.assertEqual(self.submissions, 0)

    def test_interrupt_before_write_leaves_no_residue(self):
        def interrupt():
            raise KeyboardInterrupt

        for answers, secrets in ((("NONE", "ACCOUNT"), (ACCOUNT, ACCOUNT, PASSWORD, interrupt)),
                                 (("NONE", "ACCOUNT", RISK, interrupt), (ACCOUNT, ACCOUNT, PASSWORD, PASSWORD))):
            code, output = self.offline(*answers, secrets=secrets)
            self.assertEqual(code, 130, output)
            self.assertEqual(self.submissions, 0)
            self.assertEqual(list(self.root.iterdir()), [])

    def test_repeat_is_idempotent_and_credential_change_invalidates_summary(self):
        self.accept = True
        code, output = self.offline("NONE", "ACCOUNT", RISK, WRITE, SUBMIT, "")
        self.assertEqual(code, 0, output)
        self.assertIn("登录链路已验证", output)
        self.assertIs(self.system.status()["login_chain_verified"], True)
        old = self.system.config.read_bytes(), self.system.password.read_bytes()
        code, output = self.manual("NONE", "ACCOUNT", RISK, "")
        self.assertEqual(code, 0, output)
        self.assertEqual((self.system.config.read_bytes(), self.system.password.read_bytes()), old)
        self.assertEqual(self.system.installs, 1)
        self.assertEqual(self.submissions, 1)
        code, output = self.wizard("M", HOST, "801", "/eportal/portal/login", "REVIEWED", HOST,
                                   "NONE", "ACCOUNT", "", WRITE,
                                   secrets=(ACCOUNT, ACCOUNT, PASSWORD + "other", PASSWORD + "other"))
        self.assertEqual(code, 0, output)
        self.assertIn("配置差异与备份", output)
        self.assertIs(self.system.status()["login_chain_verified"], False)
        self.assertIs(self.system.status()["config_fingerprint_match"], False)
        self.assertEqual(self.submissions, 1)

    def test_runuser_uses_service_identity(self):
        system = SetupSystem.__new__(SetupSystem)
        with patch("drcom_guard.setup_system.subprocess.run") as command:
            system.service("run", "--yes")
        self.assertEqual(command.call_args.args[0], [*RUNUSER, "run", "--yes"])
        self.assertEqual(command.call_args.args[0][1:4], ["-u", "drcom-guard", "--"])


class SetupPackagingTest(unittest.TestCase):
    def test_commit_interrupt_cleans_private_staging_and_reports_complete_write(self):
        system = SetupSystem.__new__(SetupSystem)
        system.packaging = Path("/unused")
        staged = []
        messages = []

        def commit(args, **options):
            self.assertTrue(options["start_new_session"])
            for name in ("--config-file", "--password-file"):
                path = Path(args[args.index(name) + 1])
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                staged.append(path.parent)
            signal.raise_signal(signal.SIGINT)
            return subprocess.CompletedProcess(args, 0, "", "")

        from drcom_guard.config import Credentials

        with patch("drcom_guard.setup_system.subprocess.run", side_effect=commit):
            with self.assertRaises(KeyboardInterrupt):
                system.install({"PORTAL_HOST": HOST}, Credentials(ACCOUNT, PASSWORD, False), messages.append)
        self.assertEqual(len(staged), 2)
        self.assertFalse(staged[0].exists())
        self.assertIn("文件已完整写入", messages[0])

    def test_prepared_config_install_and_backup_in_destdir(self):
        packaging = Path(__file__).resolve().parents[1] / "packaging/linux"
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "dest"
            config = root / "config.env"
            credentials = root / "credentials.env"
            write_env(config, {"PORTAL_HOST": HOST, "LOGIN_PORT": "801", "HTTP_RISK_ACCEPTED": "yes"})
            write_env(credentials, {"CAMPUS_USER": ACCOUNT, "CAMPUS_PASS": PASSWORD})
            command = ["/bin/sh", str(packaging / "install.sh"), "--destdir", str(target),
                       "--config-file", str(config), "--password-file", str(credentials)]
            for _ in range(2):
                result = subprocess.run(command, capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn(ACCOUNT, result.stdout + result.stderr)
                self.assertNotIn(PASSWORD, result.stdout + result.stderr)
            installed = target / "etc/drcom-guard"
            self.assertEqual(read_env(installed / "config.env"), read_env(config))
            self.assertEqual(load_credentials(installed / "credentials.env").password, PASSWORD)
            backup, = installed.glob("backup-*")
            self.assertEqual((backup / "credentials.env").stat().st_mode & 0o777, 0o600)
