"""在临时 Linux 目录验证安装、备份、卸载与单元文件。"""

import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

PACKAGING = Path(__file__).resolve().parents[1] / "packaging" / "linux"
FAKE_CREDENTIALS = "CAMPUS_USER='fixture-install'\nCAMPUS_PASS='仅测试 $!/+# fixture'\n"


class PackagingTest(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.home = Path(home.name)
        self.destination = self.home / "image with spaces"
        self.password_file = self.home / "input.env"
        self.password_file.write_text(FAKE_CREDENTIALS, encoding="utf-8")
        self.password_file.chmod(0o600)
        bin_dir = self.home / "fake-bin"
        bin_dir.mkdir()
        systemctl = bin_dir / "systemctl"
        systemctl.write_text('#!/bin/sh\ntouch "$TEST_SYSTEMCTL_MARKER"\nexit 98\n', encoding="utf-8")
        systemctl.chmod(0o755)
        self.marker = self.home / "systemctl-called"
        self.env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", TEST_SYSTEMCTL_MARKER=str(self.marker))
        self.addCleanup(lambda: self.assertFalse(self.marker.exists()))

    def script(self, name, *args):
        result = subprocess.run(["sh", str(PACKAGING / name), "--destdir", self.destination.name, *args],
                                cwd=self.home, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                env=self.env, timeout=20)
        self.assertNotIn("fixture-install", result.stdout + result.stderr)
        self.assertNotIn("仅测试", result.stdout + result.stderr)
        return result

    def install(self, *args, host="192.0.2.42", password_file=None):
        return self.script("install.sh", "--portal-host", host, "--interface", "fixture0",
                           "--account-suffix", "@fixture", "--password-file", str(password_file or self.password_file),
                           *args)

    def snapshot(self):
        return {item.relative_to(self.destination): (
            stat.S_IMODE(item.lstat().st_mode), item.lstat().st_mtime_ns,
            os.readlink(item) if item.is_symlink() else item.read_bytes() if item.is_file() else None,
        ) for item in self.destination.rglob("*")}

    def mode(self, path, expected):
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), expected, str(path))

    def test_shell_syntax_and_destdir_install_uninstall(self):
        for script in ("install.sh", "uninstall.sh"):
            result = subprocess.run(["sh", "-n", str(PACKAGING / script)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        installed = self.install()
        self.assertEqual(installed.returncode, 0, installed.stderr)
        config = self.destination / "etc/drcom-guard"
        self.mode(config / "config.env", 0o644)
        self.mode(config / "credentials.env", 0o600)
        self.assertEqual((config / "credentials.env").stat().st_uid, os.geteuid())
        self.assertEqual((config / "credentials.env").read_text("utf-8"), FAKE_CREDENTIALS)
        fields = (config / "config.env").read_text("utf-8")
        for text in ('PORTAL_HOST="192.0.2.42"', 'INTERFACE="fixture0"', 'ACCOUNT_SUFFIX="@fixture"',
                     'PROFILE="drcom-eportal"'):
            self.assertIn(text, fields)
        state = self.destination / "var/lib/drcom-guard"
        logs = self.destination / "var/log/drcom-guard"
        self.mode(state, 0o700)
        self.mode(logs, 0o700)
        (state / "test-state").touch()
        (logs / "test-log").touch()
        lib = self.destination / "usr/local/lib/drcom-guard"
        self.assertTrue((lib / "drcom_guard/cli.py").is_file())
        self.assertTrue((lib / "drcom_guard/profiles/drcom-eportal.json").is_file())
        wrapper = self.destination / "usr/local/bin/drcom-guard"
        self.mode(wrapper, 0o755)
        units = self.destination / "etc/systemd/system"
        service = units / "drcom-guard.service"
        timer = units / "drcom-guard.timer"
        self.mode(service, 0o644)
        self.mode(timer, 0o644)
        for line in ("Type=oneshot", "User=drcom-guard", "Group=drcom-guard",
                     "ExecStart=/usr/local/bin/drcom-guard run --yes --trigger-source timer", "NoNewPrivileges=yes",
                     "ProtectSystem=strict", "ReadWritePaths=/var/lib/drcom-guard /var/log/drcom-guard",
                     "PrivateTmp=yes"):
            self.assertIn(line, service.read_text("utf-8").splitlines())
        self.assertIn("SuccessExitStatus=10 20 21 25 26", service.read_text("utf-8").splitlines())
        self.assertIn("OnBootSec=2min", timer.read_text("utf-8").splitlines())
        self.assertIn("OnUnitActiveSec=2min", timer.read_text("utf-8").splitlines())
        self.assertEqual(set(units.iterdir()), {service, timer})
        uninstalled = self.script("uninstall.sh")
        self.assertEqual(uninstalled.returncode, 0, uninstalled.stderr)
        self.assertTrue((config / "credentials.env").is_file())
        self.assertTrue((state / "test-state").is_file())
        self.assertTrue((logs / "test-log").is_file())
        for path in (lib, wrapper, service, timer):
            self.assertFalse(path.exists())
        purged = self.script("uninstall.sh", "--purge")
        self.assertEqual(purged.returncode, 0, purged.stderr)
        for path in (config, state, logs):
            self.assertFalse(path.exists())

    def test_install_and_uninstall_dry_run_do_not_write(self):
        for result in (self.install("--dry-run"), self.script("uninstall.sh", "--dry-run", "--purge")):
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.destination.exists())
        installed = self.install("--no-systemd")
        self.assertEqual(installed.returncode, 0, installed.stderr)
        original = self.snapshot()
        for result in (self.install("--dry-run", host="192.0.2.43"),
                       self.script("uninstall.sh", "--dry-run", "--purge")):
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.snapshot(), original)

    def test_install_rejects_unsafe_credentials_and_backs_up_before_replace(self):
        self.password_file.chmod(0o644)
        self.assertNotEqual(self.install().returncode, 0)
        self.assertFalse(self.destination.exists())
        self.password_file.chmod(0o600)
        symlink = self.home / "link.env"
        symlink.symlink_to(self.password_file)
        self.assertNotEqual(self.install(password_file=symlink).returncode, 0)
        self.assertFalse(self.destination.exists())
        initial = self.install()
        self.assertEqual(initial.returncode, 0, initial.stderr)
        config = self.destination / "etc/drcom-guard"
        original = (config / "config.env").read_bytes()
        self.password_file.write_text(FAKE_CREDENTIALS.replace("fixture", "fixture-updated"), encoding="utf-8")
        updated = self.install(host="192.0.2.43")
        self.assertEqual(updated.returncode, 0, updated.stderr)
        backup, = config.glob("backup-*")
        self.assertRegex(backup.name, r"^backup-[0-9]{8}T[0-9]{6}Z-")
        self.assertIn(str(backup), updated.stdout)
        self.mode(backup, 0o700)
        self.mode(backup / "credentials.env", 0o600)
        self.assertEqual((backup / "credentials.env").read_text("utf-8"), FAKE_CREDENTIALS)
        self.assertEqual((backup / "config.env").read_bytes(), original)
        self.assertIn(b"192.0.2.43", (config / "config.env").read_bytes())
        self.assertNotEqual((config / "credentials.env").read_text("utf-8"), FAKE_CREDENTIALS)

    def test_upgrade_failure_reports_backup_and_preserves_config(self):
        self.assertEqual(self.install().returncode, 0)
        config = self.destination / "etc/drcom-guard"
        old_bytes = (config / "config.env").read_bytes()
        fake = self.home / "fake-bin" / "install"
        fake.write_text(
            '#!/bin/sh\nfor argument do\n'
            '    case "$argument" in */drcom_guard/cli.py) exit 91 ;; esac\n'
            'done\nexec /usr/bin/install "$@"\n', encoding="utf-8")
        fake.chmod(0o755)
        upgrade = self.install(host="192.0.2.43")
        self.assertEqual(upgrade.returncode, 91)
        self.assertIn("Upgrade failed", upgrade.stderr)
        self.assertIn("Staging mode, systemd untouched", upgrade.stderr)
        backup, = config.glob("backup-*")
        self.assertIn(str(backup), upgrade.stderr)
        self.assertEqual((config / "config.env").read_bytes(), old_bytes)
        self.assertEqual((backup / "config.env").read_bytes(), old_bytes)
        self.mode(backup / "credentials.env", 0o600)

    def test_temporary_install_has_schema_and_timer_confirmation_is_separate(self):
        self.assertEqual(self.install().returncode, 0)
        config = (self.destination / "etc/drcom-guard/config.env").read_text("utf-8")
        self.assertIn('CONFIG_VERSION="1"', config)
        self.assertIn('HTTP_RISK_ACCEPTED="no"', config)
        rejected = subprocess.run(["sh", str(PACKAGING / "enable-timer.sh")], input="\n",
                                  capture_output=True, text=True, env=self.env, timeout=10)
        self.assertEqual(rejected.returncode, 1)
        self.assertIn("[y/N]", rejected.stdout)

    def test_system_install_plan_includes_user_and_ownership_changes(self):
        result = subprocess.run(["sh", str(PACKAGING / "install.sh"), "--dry-run"],
                                capture_output=True, text=True, env=self.env, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("drcom-guard system user", result.stdout)
        self.assertIn("chown /var/lib/drcom-guard, /var/log/drcom-guard and "
                      "/etc/drcom-guard/credentials.env", result.stdout)

    def test_old_kernel_warning_does_not_block_install(self):
        uname = self.home / "fake-bin" / "uname"
        uname.write_text('#!/bin/sh\nprintf "%s\\n" "$TEST_KERNEL"\n', encoding="utf-8")
        uname.chmod(0o755)
        for release, warn in (("5.6.99-vendor", True), ("5.7.0", False), ("5.10.1", False)):
            with self.subTest(release=release):
                self.env["TEST_KERNEL"] = release
                result = self.install()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual("kernel older than 5.7" in result.stderr, warn)

    def test_timer_checks_last_summary_before_systemctl(self):
        binaries = self.home / "fake-bin"
        trace = self.home / "enable-trace"
        self.env["TEST_ENABLE_TRACE"] = str(trace)
        scripts = {
            "id": '#!/bin/sh\nprintf "0\\n"\n',
            "runuser": '#!/bin/sh\nprintf "%s\\n" "$*" >> "$TEST_ENABLE_TRACE"\n'
                       'printf "%s\\n" "$TEST_STATUS"\nexit "$TEST_STATUS_EXIT"\n',
            "systemctl": '#!/bin/sh\nprintf "%s\\n" "$*" >> "$TEST_ENABLE_TRACE"\n',
        }
        for name, script in scripts.items():
            binary = binaries / name
            binary.write_text(script, encoding="utf-8")
            binary.chmod(0o755)
        fresh = {"stopped": False, "last_summary": {"result": "online", "config_fingerprint_present": True},
                 "config_fingerprint_match": True, "summary_expired": False}
        cases = (
            ("not json", 0, "Verification status is invalid"),
            (dict(fresh, last_summary=None), 0, "did not verify connectivity"),
            (dict(fresh, last_summary={"result": "uncertain"}), 0, "did not verify connectivity"),
            (dict(fresh, stopped=True), 0, "instance is stopped"),
            (fresh, 24, "Cannot read verification status"),
            (dict(fresh, last_summary={"result": "online"}), 0, "has no configuration fingerprint"),
            (dict(fresh, last_summary=dict(fresh["last_summary"], config_fingerprint_present=False)),
             0, "has no configuration fingerprint"),
            (dict(fresh, last_summary=dict(fresh["last_summary"], config_fingerprint_present="true")),
             0, "has no configuration fingerprint"),
            (dict(fresh, config_fingerprint_match=False), 0, "differs from the verified configuration"),
            (dict(fresh, config_fingerprint_match=None), 0, "Cannot verify the current configuration fingerprint"),
            (dict(fresh, summary_expired=True), 0, "at least 24 hours old"),
            (dict(fresh, summary_expired=None), 0, "time cannot be verified"),
            (fresh, 0, None),
            (dict(fresh, last_summary=dict(fresh["last_summary"], result="login_success")), 0, None),
        )
        for payload, code, error in cases:
            with self.subTest(payload=payload, code=code):
                trace.unlink(missing_ok=True)
                encoded = payload if isinstance(payload, str) else json.dumps(payload)
                env = dict(self.env, TEST_STATUS=encoded, TEST_STATUS_EXIT=str(code))
                result = subprocess.run(["sh", str(PACKAGING / "enable-timer.sh"), "--yes"],
                                        capture_output=True, text=True, env=env, timeout=10)
                expected = ["-u drcom-guard -- /usr/local/bin/drcom-guard status --json"]
                if error is None:
                    expected += ["daemon-reload", "enable --now drcom-guard.timer"]
                    if payload["last_summary"]["result"] == "online":
                        self.assertEqual(len(result.stderr.splitlines()), 1)
                        self.assertIn("警告：online", result.stderr)
                        self.assertIn("Warning: online", result.stderr)
                    else:
                        self.assertEqual(result.stderr, "")
                else:
                    self.assertIn(error, result.stderr)
                    self.assertNotIn("Warning: online", result.stderr)
                    if code == 0:
                        self.assertIn("请先手动 run 和 probe", result.stderr)
                self.assertEqual(trace.read_text().splitlines(), expected)
                self.assertEqual(result.returncode, 0 if error is None else 1)
