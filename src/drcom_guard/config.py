"""从独立字面量文件读取配置与凭据，并校验门户档案及参数。"""

from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256
from importlib.resources import files
import ipaddress
import json
import os
from pathlib import Path
import re
import stat

from .transport import BODY_LIMIT, parse_url, valid_host, valid_reference

CONFIG_KEYS = {
    "CONFIG_VERSION", "CREDENTIAL_REVISION", "HTTP_RISK_ACCEPTED", "FLAP_WINDOW_SECONDS", "FLAP_THRESHOLD",
    "PORTAL_HOST", "INTERFACE", "ACCOUNT_SUFFIX", "PROFILE",
    "PROBE_MS_URL", "PROBE_MS_STATUS", "PROBE_MS_BODY",
    "PROBE_MIUI_URL", "PROBE_MIUI_STATUS", "PROBE_MIUI_BODY",
    "CONNECT_TIMEOUT", "REQUEST_TIMEOUT", "SETTLE_SECONDS", "STATE_DIR", "LOG_DIR",
    "LOGIN_PORT", "LOGIN_PATH", "LOGIN_METHOD", "JS_VERSION", "TERMINAL_TYPE", "AC_IP", "AC_NAME",
}
CREDENTIAL_KEYS = {"CAMPUS_USER", "CAMPUS_PASS", "USER", "PASS"}
DEFAULT_CONFIG = Path("/etc/drcom-guard/config.env")
DEFAULT_CREDENTIALS = Path("/etc/drcom-guard/credentials.env")
CONFIG_VERSION = 1


class ConfigError(ValueError):
    """仅携带适合输出的固定诊断代码。"""


@dataclass(frozen=True)
class Probe:
    name: str
    url: str = field(repr=False)
    status: int
    body: bytes = field(repr=False)


@dataclass(frozen=True)
class Profile:
    description: str
    login_port: int
    login_path: str
    login_method: str
    js_version: str
    terminal_type: str
    lang: str
    chkstatus_path: str
    chkstatus_callback: str
    login_callback: str
    success_marker: str
    failure_marker: str
    root_fields: dict[str, str]
    known_paths: tuple[str, ...]
    known_fields: tuple[str, ...]
    known_titles: tuple[str, ...]


@dataclass(frozen=True)
class Config:
    portal_host: str
    interface: str
    account_suffix: str = field(repr=False)
    profile: Profile
    probes: tuple[Probe, Probe]
    connect_timeout: int
    request_timeout: int
    settle_seconds: int
    state_dir: Path | None
    log_dir: Path | None
    ac_ip: str
    ac_name: str
    http_risk_accepted: bool
    flap_window: int
    flap_threshold: int
    credential_revision: str = ""

    def fingerprint(self):
        # 对生效字段做稳定的 SHA-256，包括档案、默认值与覆盖项，忽略注释和键顺序。
        # 输入只来自普通配置，凭据文件和账号、密码不参与，避免留下可用于猜测凭据的摘要。
        fields = asdict(self)
        if not self.credential_revision:
            fields.pop("credential_revision")
        for probe in fields["probes"]:
            probe["body"] = probe["body"].hex()
        for key in ("state_dir", "log_dir"):
            if fields[key] is not None:
                fields[key] = str(fields[key])
        encoded = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return sha256(b"drcom-guard-config-v1\0" + encoded).hexdigest()


@dataclass(frozen=True, repr=False)
class Credentials:
    user: str
    password: str
    legacy_names: bool


def read_env(path, *, credentials=False, credential_owner=None):
    kind = "credentials" if credentials else "config"
    limit = 4096 if credentials else 65536
    allowed = CREDENTIAL_KEYS if credentials else CONFIG_KEYS
    # 用同一打开的文件描述符检查权限与读取，避免路径置换和 FIFO 阻塞。
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            mode = stat.S_IMODE(info.st_mode)
            if not stat.S_ISREG(info.st_mode):
                raise ConfigError(f"invalid_{kind}_file")
            owner = os.geteuid() if credential_owner is None else credential_owner
            if credentials and (info.st_uid != owner or mode != 0o600):
                raise ConfigError("invalid_credentials_permissions")
            if not credentials and mode & 0o022:
                raise ConfigError("invalid_config_permissions")
            if info.st_size > limit:
                raise ConfigError(f"{kind}_too_large")
            data = source.read(limit + 1)
        if len(data) > limit:
            raise ConfigError(f"{kind}_too_large")
        contents = data.decode("utf-8")
    except (OSError, UnicodeError):
        raise ConfigError(f"invalid_{kind}_file") from None

    values = {}
    for line in contents.split("\n"):
        line = line.removesuffix("\r").lstrip(" \t")
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or key not in allowed:
            raise ConfigError(f"unknown_{kind}_key")
        if key in values:
            raise ConfigError(f"duplicate_{kind}_key_{key}")
        if value.startswith(("'", '"')):
            if len(value) < 2 or value[-1] != value[0]:
                raise ConfigError(f"invalid_{key}")
            value = value[1:-1]
        if re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", value):
            raise ConfigError(f"invalid_{key}")
        values[key] = value
    return values


def load_credentials(path, *, owner=None):
    values = read_env(path, credentials=True, credential_owner=owner)
    resolved = []
    for current, old in (("CAMPUS_USER", "USER"), ("CAMPUS_PASS", "PASS")):
        value = values.get(current, values.get(old))
        if not value or not value.strip():
            raise ConfigError(f"invalid_{current}")
        if current in values and old in values and values[current] != values[old]:
            raise ConfigError(f"conflicting_{current}")
        resolved.append(value)
    return Credentials(*resolved, legacy_names=bool(values.keys() & {"USER", "PASS"}))


def integer(values, key, default, low, high):
    raw = values.get(key, str(default))
    if not re.fullmatch(r"[0-9]{1,5}", raw) or not low <= int(raw) <= high:
        raise ConfigError(f"invalid_{key}")
    return int(raw)


def load_profile(values):
    if values.get("PROFILE", "drcom-eportal") != "drcom-eportal":
        raise ConfigError("invalid_PROFILE")
    try:
        raw = json.loads(files("drcom_guard").joinpath("profiles", "drcom-eportal.json").read_text("utf-8"))
        profile = Profile(**raw)
    except (OSError, ValueError, TypeError):
        raise ConfigError("invalid_PROFILE") from None
    path = values.get("LOGIN_PATH", profile.login_path)
    if (
        not valid_reference(path) or not path.startswith("/") or path.startswith("//")
        or "?" in path or "#" in path or len(path) > 1024
    ):
        raise ConfigError("invalid_LOGIN_PATH")
    method = values.get("LOGIN_METHOD", profile.login_method)
    terminal = values.get("TERMINAL_TYPE", profile.terminal_type)
    version = values.get("JS_VERSION", profile.js_version)
    for key, value, pattern in (
        ("LOGIN_METHOD", method, r"[0-9]{1,5}"),
        ("TERMINAL_TYPE", terminal, r"[0-9]{1,5}"),
        ("JS_VERSION", version, r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}"),
    ):
        if not re.fullmatch(pattern, value):
            raise ConfigError(f"invalid_{key}")
    # 覆盖登录路径时也替换档案里的旧端点，以免将它当作诊断页抓取。
    known_paths = tuple(path if known == profile.login_path else known for known in profile.known_paths)
    return replace(profile, login_path=path, login_method=method, terminal_type=terminal,
                   js_version=version, login_port=integer(values, "LOGIN_PORT", profile.login_port, 1, 65535),
                   known_paths=known_paths)


def load_config(path, *, allow_missing_host=False):
    return config_from_values(read_env(path), allow_missing_host=allow_missing_host)


def config_from_values(values, *, allow_missing_host=False):
    if integer(values, "CONFIG_VERSION", CONFIG_VERSION, 1, 99999) > CONFIG_VERSION:
        raise ConfigError("unsupported_CONFIG_VERSION")
    consent = values.get("HTTP_RISK_ACCEPTED", "no")
    if consent not in {"yes", "no"}:
        raise ConfigError("invalid_HTTP_RISK_ACCEPTED")
    revision = values.get("CREDENTIAL_REVISION", "")
    if revision and not re.fullmatch(r"[0-9a-f]{32}", revision):
        raise ConfigError("invalid_CREDENTIAL_REVISION")
    host = values.get("PORTAL_HOST", "")
    if not (allow_missing_host and not host) and not valid_host(host):
        raise ConfigError("invalid_PORTAL_HOST")
    interface = values.get("INTERFACE", "")
    if interface and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface):
        raise ConfigError("invalid_INTERFACE")
    suffix = values.get("ACCOUNT_SUFFIX", "")
    if suffix and not re.fullmatch(r"@[^@\s]{1,63}", suffix):
        raise ConfigError("invalid_ACCOUNT_SUFFIX")
    ac_ip = values.get("AC_IP", "")
    if ac_ip:
        try:
            ipaddress.IPv4Address(ac_ip)
        except ValueError:
            raise ConfigError("invalid_AC_IP") from None
    ac_name = values.get("AC_NAME", "")
    if len(ac_name.encode()) > 256:
        raise ConfigError("invalid_AC_NAME")

    probes, hosts = [], []
    for name, prefix, default_url, default_status, default_body in (
        ("microsoft", "PROBE_MS", "http://www.msftconnecttest.com/connecttest.txt", 200, "Microsoft Connect Test"),
        ("miui", "PROBE_MIUI", "http://connect.rom.miui.com/generate_204", 204, ""),
    ):
        url = values.get(f"{prefix}_URL", default_url)
        try:
            parsed = parse_url(url)
        except ValueError:
            raise ConfigError(f"invalid_{prefix}_URL") from None
        hosts.append(parsed.hostname.removesuffix("."))
        status = integer(values, f"{prefix}_STATUS", default_status, 200, 599)
        body = values.get(f"{prefix}_BODY", default_body).encode("utf-8")
        if len(body) > BODY_LIMIT:
            raise ConfigError(f"invalid_{prefix}_BODY")
        probes.append(Probe(name, url, status, body))
    if hosts[0] == hosts[1]:
        raise ConfigError("probe_hosts_must_differ")

    request = integer(values, "REQUEST_TIMEOUT", 10, 1, 12)
    connect = integer(values, "CONNECT_TIMEOUT", 4, 1, request)
    settle = integer(values, "SETTLE_SECONDS", 2, 0, 5)
    return Config(
        host.lower().removesuffix("."), interface, suffix, load_profile(values), tuple(probes),
        connect, request, settle, Path(values["STATE_DIR"]) if values.get("STATE_DIR") else None,
        Path(values["LOG_DIR"]) if values.get("LOG_DIR") else None, ac_ip, ac_name, consent == "yes",
        integer(values, "FLAP_WINDOW_SECONDS", 600, 60, 3600),
        integer(values, "FLAP_THRESHOLD", 3, 2, 10), revision,
    )
