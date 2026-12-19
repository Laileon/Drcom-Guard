"""通过现有 Linux 安装、运行和调度入口实施向导的已确认操作。"""

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import pwd
import signal
import subprocess
from tempfile import TemporaryDirectory

from .config import DEFAULT_CONFIG, DEFAULT_CREDENTIALS, load_credentials, read_env
from .state import PROBE_LABELS, RESULT_CODES

INSTALLED = "/usr/local/bin/drcom-guard"
RUNUSER = ["/usr/sbin/runuser", "-u", "drcom-guard", "--", INSTALLED]


class SetupError(Exception):
    """携带向导自己生成的提示。"""


@dataclass(frozen=True)
class RunResult:
    result: str
    detail: str = ""


def write_env(path, values):
    data = "".join(f'{key}="{value}"\n' for key, value in values.items()).encode("utf-8")
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(data)


class SetupSystem:
    def __init__(self):
        module = Path(__file__).resolve()
        self.packaging = next((root / "packaging/linux" for root in (module.parents[2], module.parents[1])
                               if (root / "packaging/linux/install.sh").is_file()), None)
        if self.packaging is None:
            raise SetupError("请从源码包运行 packaging/linux/setup.sh。 / Run packaging/linux/setup.sh from the source tree.")
        if os.geteuid() != 0:
            raise SetupError("安装系统文件需要管理员。请在本地终端用 sudo 运行向导。 / Run setup with sudo in a local terminal.")

    @contextmanager
    def locked(self):
        # 共用一个已存在的目录锁，两个向导不会同时改配置和核验。
        directory = os.open(DEFAULT_CONFIG.parent.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            try:
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SetupError("已有一个安装向导在运行。 / Another setup is running.") from None
            yield
        finally:
            os.close(directory)

    def configuration(self):
        if not DEFAULT_CONFIG.exists() and not DEFAULT_CONFIG.is_symlink():
            return None
        return read_env(DEFAULT_CONFIG)

    def credentials(self):
        if not DEFAULT_CREDENTIALS.exists() and not DEFAULT_CREDENTIALS.is_symlink():
            return None
        return load_credentials(DEFAULT_CREDENTIALS, owner=pwd.getpwnam("drcom-guard").pw_uid)

    def installed(self):
        return all(Path(path).is_file() for path in (
            INSTALLED, "/usr/local/lib/drcom-guard/drcom_guard/setup.py",
            "/etc/systemd/system/drcom-guard.service", "/etc/systemd/system/drcom-guard.timer",
        ))

    def install(self, values, credentials, say):
        with TemporaryDirectory(prefix="drcom-guard-setup.", dir="/tmp") as directory:
            stage = Path(directory)
            config = stage / "config.env"
            password = stage / "credentials.env"
            write_env(config, values)
            write_env(password, {"CAMPUS_USER": credentials.user, "CAMPUS_PASS": credentials.password})
            interrupted = False

            def defer_interrupt(_signal, _frame):
                nonlocal interrupted
                interrupted = True

            # 先让安装器提交或回滚整组文件，再响应 Ctrl-C，避免在两个 rename 间停住。
            previous = signal.signal(signal.SIGINT, defer_interrupt)
            try:
                completed = subprocess.run(
                    ["/bin/sh", str(self.packaging / "install.sh"), "--config-file", str(config),
                     "--password-file", str(password)], stdin=subprocess.DEVNULL, capture_output=True,
                    text=True, start_new_session=True, env={**os.environ, "TMPDIR": directory},
                )
            finally:
                signal.signal(signal.SIGINT, previous)
            for line in completed.stdout.splitlines():
                if line.startswith("备份位置 / Backup path: "):
                    say(line)
            if completed.returncode:
                raise SetupError("安装失败。已有实例须先停用旧 timer 和 service。请查看备份与手动安装说明。 / "
                                 "Installation failed. For upgrades, stop and disable old units and review the backup.")
            if interrupted:
                say("文件已完整写入。已取消后续核验和调度。 / Files were committed. Verification and scheduling cancelled.")
                raise KeyboardInterrupt

    def service(self, *args):
        return subprocess.run([*RUNUSER, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True)

    def status(self):
        completed = self.service("status", "--json")
        try:
            status = json.loads(completed.stdout)
            if completed.returncode == 0 and isinstance(status, dict):
                return status
        except ValueError:
            pass
        raise SetupError("无法读取服务用户状态。 / Cannot read service-user status.")

    def run(self, *options):
        completed = self.service("run", *options)
        fields = dict(token.split("=", 1) for token in completed.stdout.split() if "=" in token)
        result = fields.get("result")
        if result not in RESULT_CODES or RESULT_CODES[result] != completed.returncode:
            raise SetupError("无法读取服务用户单轮结果。 / Cannot read the service-user run result.")
        detail = fields.get("detail") or fields.get("probe")
        return RunResult(result, detail if detail in PROBE_LABELS else "")

    def online(self):
        completed = self.service("probe", "--json")
        try:
            report = json.loads(completed.stdout)
            return completed.returncode == 0 and report["conclusion"] == "online" and [
                row["conclusion"] for row in report["probes"]
            ] == ["online", "online"]
        except (ValueError, KeyError, TypeError):
            return False

    def enable(self):
        return subprocess.run(["/bin/sh", str(self.packaging / "enable-timer.sh"), "--yes"],
                              stdin=subprocess.DEVNULL).returncode == 0
