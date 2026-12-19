"""将工具已经脱敏的最近记录与状态封装为私有诊断包。"""

from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import stat
import tarfile

from . import __version__
from .state import DAY_LOG, EVIDENCE_NAME, StateError, private_file, utc_time

EVIDENCE_FILES = ("initial.json", "network.json", "portal.json", "root-config.json", "login.json", "recheck.json")


@contextmanager
def open_directory(path, *, dir_fd=None):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=dir_fd)
    except FileNotFoundError:
        yield None
        return
    try:
        if os.fstat(fd).st_uid != os.geteuid():
            raise StateError("evidence_io")
        yield fd
    finally:
        os.close(fd)


def read_record(directory, name, limit):
    try:
        fd = private_file(name, os.O_RDONLY, dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise StateError("evidence_io")
    return data


def latest_records(log_dir):
    records = {}
    with open_directory(log_dir) as log:
        if log is None:
            return records
        days = []
        for name in os.listdir(log):
            if DAY_LOG.fullmatch(name):
                info = os.stat(name, dir_fd=log, follow_symlinks=False)
                if stat.S_ISREG(info.st_mode):
                    days.append(name)
        if days:
            name = max(days)
            data = read_record(log, name, 2 * 1024 * 1024)
            if data:
                # 正在追加的日志最后一行稍后才完整，导出只取完整行。
                complete = data[:data.rfind(b"\n") + 1]
                if complete:
                    records[f"logs/{name}"] = complete
        with open_directory("evidence", dir_fd=log) as evidence:
            if evidence is None:
                return records
            runs = []
            for name in os.listdir(evidence):
                if EVIDENCE_NAME.fullmatch(name):
                    info = os.stat(name, dir_fd=evidence, follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        runs.append((name[:20], info.st_mtime_ns, name))
            if runs:
                name = max(runs)[2]
                with open_directory(name, dir_fd=evidence) as run:
                    if run is not None:
                        # 只打包记录器生成的文件名，避免将目录里杂放的配置或凭据收入归档。
                        for member in EVIDENCE_FILES:
                            data = read_record(run, member, 128 * 1024)
                            if data and data.endswith(b"\n"):
                                records[f"evidence/{name}/{member}"] = data
    return records


def json_bytes(data):
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def export_bundle(path, state, log_dir, now, output, *, config=None):
    timestamp = utc_time(now)
    if path is None:
        path = Path(f"drcom-guard-evidence-{timestamp.replace('-', '').replace(':', '')}.tar.gz")
    records = latest_records(log_dir)
    if not records:
        raise StateError("no_evidence")
    status, _ = state.snapshot(now, config=config)
    records["status.json"] = json_bytes(status)
    records["manifest.json"] = json_bytes({
        "schema_version": 1, "version": __version__, "generated_at": timestamp,
        "redaction": ("仅含脱敏记录和固定状态字段，旧记录可能含地址。分享前请自行检查。 / "
                      "Redacted records and fixed status fields only. Older records may contain addresses. Review before sharing."),
        "files": sorted(records),
    })
    try:
        fd = private_file(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    except FileExistsError:
        raise StateError("bundle_exists") from None
    try:
        with os.fdopen(fd, "wb") as stream, tarfile.open(fileobj=stream, mode="w:gz") as bundle:
            for name, data in records.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                member.mode = 0o600
                member.mtime = int(now)
                bundle.addfile(member, io.BytesIO(data))
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    print(path, file=output)
    return 0
