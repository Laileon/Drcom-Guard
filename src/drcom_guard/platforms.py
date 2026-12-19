"""为 Linux 读取 IPv4 默认路由与接口快照，并提供本地目录默认值。"""

from dataclasses import dataclass
from pathlib import Path
import socket
import struct
import sys


class PlatformError(OSError):
    """仅携带平台层固定诊断代码。"""


@dataclass(frozen=True)
class Network:
    interface: str
    ipv4: str | None
    mac: str | None
    default_route: bool
    route_mismatch: bool = False


class LinuxPlatform:
    config_state_dir = Path("/var/lib/drcom-guard")
    config_log_dir = Path("/var/log/drcom-guard")

    def __init__(self):
        if sys.platform != "linux":
            raise PlatformError("unsupported_platform")

    def default_interfaces(self):
        candidates = []
        with Path("/proc/net/route").open("r", encoding="ascii") as routes:
            next(routes, None)
            for line in routes:
                fields = line.split()
                if len(fields) < 8:
                    continue
                name, destination, _, flags, _, _, metric, mask = fields[:8]
                if destination == mask == "00000000" and int(flags, 16) & 1:
                    candidates.append((int(metric), name))
        return [name for _, name in sorted(candidates, key=lambda item: item[0])]

    def network(self, configured_interface):
        routes = self.default_interfaces()
        interface = configured_interface or (routes[0] if routes else "")
        if not routes:
            return Network(interface, None, None, False)
        if interface != routes[0]:
            return Network(interface, None, None, False, route_mismatch=True)
        return self.probe_network(interface, routes)

    def probe_network(self, interface, routes):
        import fcntl

        # 向导可逐一探测有默认路由的出口，普通 run 仍只接受首选出口。
        if interface not in routes:
            return Network(interface, None, None, False, route_mismatch=True)
        # 两个 ioctl 使用同一接口名，避免从不同接口组成登录身份。
        request = struct.pack("256s", interface.encode())
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as query:
            try:
                address = fcntl.ioctl(query.fileno(), 0x8915, request)  # SIOCGIFADDR
                ipv4 = socket.inet_ntoa(address[20:24])
            except OSError:
                return Network(interface, None, None, True)
            try:
                hardware = fcntl.ioctl(query.fileno(), 0x8927, request)  # SIOCGIFHWADDR
                family, raw_mac = struct.unpack_from("=H6s", hardware, 16)
                mac = raw_mac.hex(":") if family == 1 else None  # ARPHRD_ETHER
            except OSError:
                mac = None
        return Network(interface, ipv4, mac, True)
