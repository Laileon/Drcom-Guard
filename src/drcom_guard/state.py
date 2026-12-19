"""管理单实例锁、退避、停机、登录验证和脱敏记录的轮转。"""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile

from .config import CONFIG_KEYS, CREDENTIAL_KEYS

DELAYS = (60, 120, 300, 900)
FAILURE_LIMIT = 5
STOP_REASONS = {"stop_password", "stop_account", "stop_repeated_failures"}
RESULT_CODES = {
    "online": 0, "login_success": 10, "network_not_ready": 20, "uncertain": 21,
    "login_failed": 22, "stopped": 23, "config_error": 24, "already_running": 25,
    "login_deferred": 26, "dry_run_offline": 26,
    "authenticated_unreachable": 22,
}
PROBE_LABELS = {
    "online", "not_probed", "uncertain", "portal_redirect", "chkstatus_offline", "skipped",
    "unsupported_platform", "runtime_timeout", "state_io", "diagnostics_io",
    "invalid_interface_ipv4", "invalid_interface_mac", "invalid_config_file",
    "invalid_config_permissions", "config_too_large", "unknown_config_key",
    "invalid_credentials_file", "invalid_credentials_permissions", "credentials_too_large",
    "unknown_credentials_key", "conflicting_CAMPUS_USER", "conflicting_CAMPUS_PASS",
    "probe_hosts_must_differ", "unsafe_probe_url", "invalid_retry_state", "invalid_stop_state",
    "invalid_summary_state", "no_evidence", "bundle_exists", "evidence_io", "invalid_attempt_history",
    "flapping", "authenticated_unreachable", "missing_portal_redirect", "missing_chkstatus_offline",
    "network_changed", "interface_route_mismatch", "route_unverified", "tls_certificate",
    "http_risk_unconfirmed", "confirmation_required", "unsupported_CONFIG_VERSION", *STOP_REASONS,
    *("invalid_" + key for key in CONFIG_KEYS | CREDENTIAL_KEYS),
    *("duplicate_config_key_" + key for key in CONFIG_KEYS),
    *("duplicate_credentials_key_" + key for key in CREDENTIAL_KEYS),
}
MIGRATION = "migrate_USER_PASS_to_CAMPUS_USER_CAMPUS_PASS"
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
VERIFICATION_TTL_SECONDS = 24 * 60 * 60
# 保留来源字段，让既有日志和 status 调用方继续区分手动核验与定时轮次。
TRIGGER_SOURCES = ("manual", "timer")
DAY_LOG = re.compile(r"drcom-guard-(\d{4}-\d{2}-\d{2})\.log")
EVIDENCE_NAME = re.compile(r"run-\d{8}T\d{6}Z-[a-zA-Z0-9_]+")


class StateError(OSError):
    """仅携带固定的状态诊断代码。"""


class LockBusy(StateError):
    """表示有另一轮持有同一状态目录的锁。"""


def utc_time(now):
    return datetime.fromtimestamp(now, timezone.utc).strftime(TIME_FORMAT)


def valid_time(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value):
        return False
    try:
        datetime.strptime(value, TIME_FORMAT)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class Retry:
    failures: int = 0
    deadline: int = 0
    reason: str | None = None

    def remaining(self, now):
        return min(DELAYS[-1], max(0, self.deadline - int(now)))

    def pause(self, now):
        return Retry(self.failures, int(now) + DELAYS[0])

    def advance(self, now):
        failures = min(len(DELAYS), self.failures + 1)
        return Retry(failures, int(now) + DELAYS[failures - 1])

    def flap(self, now):
        return Retry(len(DELAYS), int(now) + DELAYS[-1], "flapping")


@dataclass(frozen=True)
class Attempts:
    entries: tuple = ()

    def start(self, now):
        # 先记作未确认，进程中断也会计入连续失败。
        return Attempts((*self.entries[-31:], (int(now), False)))

    def confirm(self):
        return Attempts((*self.entries[:-1], (self.entries[-1][0], True)))

    def consecutive_failures(self):
        count = 0
        for _, confirmed in reversed(self.entries):
            if confirmed:
                break
            count += 1
        return count

    def recent_successes(self, now, window):
        # 时钟回拨时保留已记的成功，避免重启后立即重复提交。
        return sum(confirmed and stamp >= int(now) - window for stamp, confirmed in self.entries)


@dataclass(frozen=True)
class Summary:
    time: str
    result: str
    probe: str
    submitted: int
    backoff_seconds: int
    warning: str | None = None
    detail: str | None = None
    config_fingerprint: str | None = None
    trigger_source: str | None = None

    def line(self):
        values = asdict(self)
        values.pop("config_fingerprint")
        return " ".join(f"{key}={value}" for key, value in values.items() if value is not None)

    def public_dict(self):
        # 配置指纹可用于猜测门户地址，分享时只报告本地是否有指纹。
        values = asdict(self)
        values["config_fingerprint_present"] = values.pop("config_fingerprint") is not None
        return values


def private_directory(path):
    missing = []
    parent = path
    while not parent.exists() and parent != parent.parent:
        missing.append(parent)
        parent = parent.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.fstat(fd).st_uid != os.geteuid():
            raise StateError
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def private_file(path, flags, *, dir_fd=None):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise StateError
        if flags & (os.O_WRONLY | os.O_RDWR):
            os.fchmod(fd, 0o600)
        elif stat.S_IMODE(info.st_mode) != 0o600:
            raise StateError
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_local(path):
    try:
        fd = private_file(path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, encoding="utf-8") as source:
        data = source.read(4097)
    if len(data) > 4096:
        raise StateError
    return data


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path, content):
    # 新状态完整落盘后才可提交，断电后应读到旧的或完整的新状态。
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".state.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(content + "\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


class State:
    def __init__(self, directory):
        self.directory = directory

    @contextmanager
    def lock(self):
        import fcntl

        private_directory(self.directory)
        fd = private_file(self.directory / "run.lock", os.O_RDWR | os.O_CREAT)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise LockBusy from None
            yield
        finally:
            os.close(fd)

    def retry(self):
        data = read_local(self.directory / "retry")
        if data is None:
            return Retry()
        match = re.fullmatch(r"([0-4]) ([1-9][0-9]{0,10})(?: (flapping))?\n?", data)
        if not match:
            raise StateError("invalid_retry_state")
        return Retry(int(match[1]), int(match[2]), match[3])

    def write_retry(self, retry):
        path = self.directory / "retry"
        if retry.deadline:
            reason = f" {retry.reason}" if retry.reason else ""
            atomic_write(path, f"{retry.failures} {retry.deadline}{reason}")
        elif path.exists():
            path.unlink()
            sync_directory(self.directory)

    def stop(self):
        data = read_local(self.directory / "stop")
        if data is None:
            return None
        reason, _, when = data.rstrip("\n").partition(" ")
        if reason not in STOP_REASONS or not valid_time(when):
            raise StateError("invalid_stop_state")
        return {"reason": reason, "time": when}

    def write_stop(self, reason, now):
        atomic_write(self.directory / "stop", f"{reason} {utc_time(now)}")

    def attempts(self):
        raw = read_local(self.directory / "attempts.json")
        if raw is None:
            return Attempts()
        try:
            rows = json.loads(raw)
            if not isinstance(rows, list) or len(rows) > 32 or any(
                not isinstance(row, list) or len(row) != 2 or type(row[0]) is not int
                or row[0] < 0 or type(row[1]) is not bool for row in rows
            ):
                raise ValueError
        except (ValueError, RecursionError):
            raise StateError("invalid_attempt_history") from None
        return Attempts(tuple(map(tuple, rows)))

    def write_attempts(self, attempts):
        atomic_write(self.directory / "attempts.json", json.dumps(attempts.entries))

    def read_summary(self):
        raw = read_local(self.directory / "last.json")
        if raw is None:
            return None
        try:
            summary = Summary(**json.loads(raw))
            if (
                not valid_time(summary.time)
                or summary.result not in RESULT_CODES or summary.probe not in PROBE_LABELS
                or type(summary.submitted) is not int or summary.submitted not in {0, 1}
                or type(summary.backoff_seconds) is not int or summary.backoff_seconds < 0
                or summary.warning not in {None, MIGRATION}
                or summary.detail not in PROBE_LABELS | {None}
                or summary.trigger_source not in (*TRIGGER_SOURCES, None)
                or (summary.config_fingerprint is not None
                    and not re.fullmatch(r"[0-9a-f]{64}", summary.config_fingerprint))
            ):
                raise ValueError
        except (ValueError, TypeError, RecursionError):
            raise StateError("invalid_summary_state") from None
        return summary

    def write_summary(self, summary):
        atomic_write(self.directory / "last.json", json.dumps(asdict(summary)))

    def write_login_verification(self, time, config_fingerprint):
        record = {"time": time, "config_fingerprint": config_fingerprint}
        atomic_write(self.directory / "verified.json", json.dumps(record))

    def login_chain_verified(self, config_fingerprint):
        try:
            record = json.loads(read_local(self.directory / "verified.json") or "null")
        except (OSError, ValueError, RecursionError):
            # 验登记录损坏时视为未验证，仍需让用户查到停机与退避。
            return False
        return (isinstance(record, dict) and record.keys() == {"time", "config_fingerprint"}
                and record["config_fingerprint"] == config_fingerprint and valid_time(record["time"]))

    def snapshot(self, now, *, config=None):
        stopped = self.stop()
        retry = self.retry()
        summary = self.read_summary()
        fingerprint = config.fingerprint() if config is not None else None
        age = match = expired = None
        if summary is not None and summary.result in {"online", "login_success"}:
            # 墙钟回拨到核验时间之前时，旧摘要不能被误认作刚完成的核验。
            verified_at = datetime.strptime(summary.time, TIME_FORMAT).replace(tzinfo=timezone.utc).timestamp()
            age = int(now) - int(verified_at)
            expired = not 0 <= age < VERIFICATION_TTL_SECONDS
            if fingerprint is not None and summary.config_fingerprint is not None:
                match = summary.config_fingerprint == fingerprint
        return {
            "stopped": stopped is not None, "stop": stopped,
            "backoff_stage": retry.failures, "backoff_seconds": retry.remaining(now),
            "backoff_reason": retry.reason if retry.remaining(now) else None,
            "consecutive_failures": self.attempts().consecutive_failures(),
            "last_summary": summary.public_dict() if summary else None,
            "config_fingerprint_match": match,
            "login_chain_verified": fingerprint is not None and self.login_chain_verified(fingerprint),
            "summary_age_seconds": age,
            "summary_expired": expired,
        }, summary


class Recorder:
    def __init__(self, directory, now):
        self.directory = directory
        self.evidence = None
        self.log_path = directory / f"drcom-guard-{utc_time(now)[:10]}.log"

    def prepare(self):
        private_directory(self.directory)
        today = date.fromisoformat(DAY_LOG.fullmatch(self.log_path.name)[1])
        cutoff = today - timedelta(days=13)
        for item in self.directory.iterdir():
            match = DAY_LOG.fullmatch(item.name.removesuffix(".1"))
            if not match or not stat.S_ISREG(item.lstat().st_mode):
                continue
            try:
                old = date.fromisoformat(match[1]) < cutoff
            except ValueError:
                continue
            if old:
                item.unlink()
        fd = private_file(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
        rotate = os.fstat(fd).st_size >= 1024 * 1024
        os.close(fd)
        if rotate:
            # 同一天保留上一段，避免正要取证时清空全部日志。
            os.replace(self.log_path, self.log_path.with_suffix(".log.1"))
            os.close(private_file(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL))

    def append(self, line):
        fd = private_file(self.log_path, os.O_WRONLY | os.O_APPEND)
        with os.fdopen(fd, "a", encoding="utf-8") as output:
            output.write(line + "\n")

    def record(self, phase, data):
        self.append(json.dumps({"phase": phase, **data}, ensure_ascii=False))

    def start_evidence(self, now):
        root = self.directory / "evidence"
        private_directory(root)
        existing = sorted(item for item in root.iterdir()
                          if EVIDENCE_NAME.fullmatch(item.name) and stat.S_ISDIR(item.lstat().st_mode))
        for item in existing[:max(0, len(existing) - 31)]:
            shutil.rmtree(item)
        stamp = utc_time(now).replace("-", "").replace(":", "")
        self.evidence = Path(tempfile.mkdtemp(prefix=f"run-{stamp}-", dir=root))
        self.evidence.chmod(0o700)

    def save(self, name, data):
        path = self.evidence / name
        fd = private_file(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(data, output, ensure_ascii=False, indent=2)
            output.write("\n")
