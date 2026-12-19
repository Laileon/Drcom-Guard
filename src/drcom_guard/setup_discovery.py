"""为交互式安装逐接口收集只读证据，只返回可安全展示的门户候选。"""

from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, IPv4Network
import re

from .config import config_from_values, integer
from .platforms import Network
from .portal import Page, Portal, root_field_values
from .probe import read_root, validate_readonly_probes
from .transport import parse_url, valid_host

LOCAL_RANGES = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")))
INTERFACE = re.compile(r"[A-Za-z0-9_.:-]{1,15}")
LANDING_PATHS = {"/", "/eportal", "/eportal/"}
ESCAPES = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b[ -/]*[@-Z\\-_]"
)
CONTROL_ENTITY = re.compile(r"&#(?:([0-9]{1,7})|[xX]([0-9a-fA-F]{1,6}));?")


@dataclass(frozen=True)
class Candidate:
    host: str
    login_port: int
    login_path: str
    landing_port: int = 80
    landing_path: str = "/"
    title: str = field(default="", compare=False)

    @property
    def browser_url(self):
        authority = self.host if self.landing_port == 80 else f"{self.host}:{self.landing_port}"
        return f"http://{authority}{self.landing_path}"


@dataclass(frozen=True)
class Discovery:
    result: str
    networks: tuple[Network, ...] = ()
    candidate: Candidate | None = None


def address_result(host, allow_external):
    if not valid_host(host):
        return "invalid_address"
    try:
        address = IPv4Address(host)
    except ValueError:
        return "allowed" if allow_external else "external_address"
    if any(address in network for network in LOCAL_RANGES):
        return "allowed"
    if address.is_global and not (address.is_multicast or address.is_reserved):
        return "allowed" if allow_external else "external_address"
    return "invalid_address"


def visible_title(text):
    def control_character(match):
        decimal, hexadecimal = match.groups()
        number = int(decimal) if decimal is not None else int(hexadecimal, 16)
        return chr(number) if number < 32 or 127 <= number <= 159 else match[0]

    # HTMLParser 会丢掉某些控制字符的数字实体，先识别它们才能剥掉完整转义序列。
    page = Page()
    page.feed(CONTROL_ENTITY.sub(control_character, text))
    page.close()
    title = ESCAPES.sub("", "".join(page.title))
    return "".join(char for char in title if char.isprintable()).strip()[:80]


def inspect_interface(config, network, transport_factory, allow_external):
    if not network.default_route or not network.ipv4:
        return "network_not_ready", None
    ip = str(IPv4Address(network.ipv4))
    transport = transport_factory(ip, config.connect_timeout, config.request_timeout, interface=network.interface)
    portal = Portal(config, None, network, transport, None)
    rows = portal.probes("probe")
    outcomes = [meta["conclusion"] for meta, _ in rows]
    if outcomes == ["online", "online"]:
        return "online", None
    if outcomes != ["other_redirect", "other_redirect"] or not all(location for _, location in rows):
        return "uncertain", None
    # 跳转查询参数可以含终端身份，浏览器核对链接只采用档案中已知的落地路径。
    targets = []
    for _, location in rows:
        url = parse_url(location)
        host = url.hostname.removesuffix(".")
        path = url.path or "/"
        if url.scheme != "http" or path not in LANDING_PATHS or any(mac in host for mac in portal.mac_forms):
            return "uncertain", None
        targets.append((host, url.port or 80, path))
    if targets[0] != targets[1]:
        return "uncertain", None
    host, landing_port, landing_path = targets[0]
    result = address_result(host, allow_external)
    if result != "allowed":
        return result, None

    # 地址闸先于对候选地址的任何请求，格式证据只用于提名。
    portal = Portal(replace(config, portal_host=host), None, network, transport, None)
    if portal.chkstatus()["result"] != 0:
        return "uncertain", None
    _, text, private = read_root(portal)
    fields = root_field_values(text, {"authloginport"})
    ports = fields.get("authloginport", set())
    if len(ports) > 1 or ports.intersection(private):
        return "uncertain", None
    values = {"LOGIN_PORT": next(iter(ports))} if ports else {}
    port = integer(values, "LOGIN_PORT", config.profile.login_port, 1, 65535)
    if landing_port not in {80, port}:
        return "uncertain", None
    return "offline", Candidate(host, port, config.profile.login_path, landing_port, landing_path, visible_title(text))


def available_routes(platform):
    routes = tuple(dict.fromkeys(platform.default_interfaces()))
    if not all(INTERFACE.fullmatch(interface) for interface in routes):
        return ()
    return routes


def discover(platform, transport_factory, allow_external):
    config = config_from_values({}, allow_missing_host=True)
    validate_readonly_probes(config)
    routes = available_routes(platform)
    if not routes:
        return Discovery("network_not_ready")
    networks = tuple(platform.probe_network(interface, routes) for interface in routes)
    observations = [inspect_interface(config, network, transport_factory, allow_external) for network in networks]
    if routes != available_routes(platform) or networks != tuple(
        platform.probe_network(interface, routes) for interface in routes
    ):
        return Discovery("uncertain")
    result, candidate = observations[0]
    if any(observation != observations[0] for observation in observations[1:]):
        return Discovery("uncertain")
    return Discovery(result, networks, candidate)
