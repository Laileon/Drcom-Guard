"""执行限时、限量、绑定源 IPv4 的单次 HTTP GET。"""

from dataclasses import dataclass, field
import ipaddress
import queue
import re
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

BODY_LIMIT = 32 * 1024
HEAD_LIMIT = 64 * 1024
TOKEN = rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
STATUS = rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?"
HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
HEX_LINE = re.compile(rb"[0-9a-fA-F]{1,16}(?:[ \t]*;[^\r\n]*)?")


def valid_host(host):
    if not host or not host.isascii():
        return False
    try:
        ipaddress.IPv4Address(host)
        return True
    except ipaddress.AddressValueError:
        domain = host.removesuffix(".")
        # 系统解析器可把短形式、八进制和十六进制名字当成 IPv4。
        try:
            socket.inet_aton(host)
        except OSError:
            pass
        else:
            return False
        return (
            0 < len(domain) <= 253
            and not domain.split(".")[-1].isdigit()
            and all(HOST_LABEL.fullmatch(label) for label in domain.split("."))
        )


def valid_reference(value):
    return bool(value) and not re.search(r"[^!-~]|\\|%(?![0-9A-Fa-f]{2})", value)


def parse_url(url):
    if not valid_reference(url):
        raise ValueError("invalid URL")
    parts = urlsplit(url)
    port = parts.port
    if (
        parts.scheme not in {"http", "https"}
        or not valid_host(parts.hostname)
        or parts.netloc.count(":") > 1
        or not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", parts.netloc)
        or (":" in parts.netloc and port in {None, 0})
    ):
        raise ValueError("invalid URL")
    return parts


@dataclass(frozen=True)
class Response:
    status: int | None = None
    headers: dict[str, tuple[str, ...]] = field(default_factory=dict, repr=False)
    body: bytes = field(default=b"", repr=False)
    complete: bool = False
    error: str | None = None
    elapsed: float = 0.0


class InvalidResponse(ValueError):
    """表示响应无法用一致的 HTTP 边界解释。"""


def remaining(deadline, clock):
    seconds = deadline - clock()
    if seconds <= 0:
        raise TimeoutError
    return seconds


def resolve_ipv4(host, port, deadline, clock):
    try:
        address = str(ipaddress.IPv4Address(host))
    except ipaddress.AddressValueError:
        pass
    else:
        return [(address, port)]

    # getaddrinfo 可能卡在 NSS 或 DNS。工作线程只解析，超时后没有能发请求的 socket。
    answer = queue.Queue(maxsize=1)

    def resolve():
        try:
            records = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
            answer.put(list(dict.fromkeys(record[4] for record in records)))
        except OSError:
            answer.put([])

    threading.Thread(target=resolve, daemon=True).start()
    try:
        return answer.get(timeout=remaining(deadline, clock))
    except queue.Empty:
        raise TimeoutError from None


class WireReader:
    def __init__(self, connection, deadline, clock):
        self.connection = connection
        self.deadline = deadline
        self.clock = clock
        self.buffer = bytearray()

    def receive(self):
        # 每次读取共享绝对截止时间，慢速分片无法把总超时续期。
        self.connection.settimeout(remaining(self.deadline, self.clock))
        data = self.connection.recv(4096)
        remaining(self.deadline, self.clock)
        self.buffer.extend(data)
        return bool(data)

    def line(self, limit):
        while True:
            end = self.buffer.find(b"\r\n")
            if 0 <= end and end + 2 <= limit:
                line = bytes(self.buffer[:end])
                del self.buffer[:end + 2]
                return line
            if end >= 0 or len(self.buffer) >= limit or not self.receive():
                raise InvalidResponse

    def read_headers(self, limit):
        headers = {}
        while True:
            line = self.line(limit)
            limit -= len(line) + 2
            if not line:
                return {name: tuple(values) for name, values in headers.items()}, limit
            name, _, value = line.partition(b":")
            if not re.fullmatch(TOKEN, name) or b":" not in line or re.search(rb"[\x00-\x08\x0a-\x1f\x7f]", value):
                raise InvalidResponse
            headers.setdefault(name.decode("ascii").lower(), []).append(value.decode("latin-1").strip(" \t"))

    def head(self):
        budget = HEAD_LIMIT
        # 登录判定只看最终响应，升级协议的 101 不能解释成正常 GET 响应。
        for _ in range(9):
            line = self.line(min(budget, 8192))
            match = re.fullmatch(STATUS, line)
            if not match:
                raise InvalidResponse
            status = int(match[1])
            headers, budget = self.read_headers(budget - len(line) - 2)
            if status >= 200:
                return status, headers
            if status == 101:
                break
        raise InvalidResponse

    def take(self, size, body):
        while size:
            if not self.buffer and not self.receive():
                raise InvalidResponse
            count = min(size, len(self.buffer))
            body.extend(self.buffer[:count])
            del self.buffer[:count]
            size -= count

    def read_body(self, status, headers, body):
        lengths = headers.get("content-length", ())
        transfers = headers.get("transfer-encoding", ())
        if lengths and (len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,15}", lengths[0]) or transfers):
            raise InvalidResponse
        length = int(lengths[0]) if lengths else None
        if status in {204, 304}:
            # 304 的长度可以描述原实体。204 只接受空正文，兼容常见的显式零长度。
            if transfers or (status == 204 and length not in {None, 0}):
                raise InvalidResponse
        elif transfers:
            if len(transfers) != 1 or transfers[0].lower() != "chunked":
                raise InvalidResponse
            while True:
                line = self.line(8192)
                if not HEX_LINE.fullmatch(line):
                    raise InvalidResponse
                size = int(line.split(b";", 1)[0].strip(), 16)
                if size == 0:
                    trailers, _ = self.read_headers(HEAD_LIMIT)
                    if trailers.keys() & {"content-length", "transfer-encoding", "location", "set-cookie"}:
                        raise InvalidResponse
                    break
                if size > BODY_LIMIT - len(body):
                    raise InvalidResponse
                self.take(size, body)
                if self.line(2):
                    raise InvalidResponse
        elif length is not None:
            if length > BODY_LIMIT:
                raise InvalidResponse
            self.take(length, body)
        else:
            while self.buffer or self.receive():
                if len(body) + len(self.buffer) > BODY_LIMIT:
                    raise InvalidResponse
                body.extend(self.buffer)
                self.buffer.clear()
            return

        # 门户可能忽略 Connection: close，已知正文边界时只检查已经读到的多余字节。
        if self.buffer:
            raise InvalidResponse


class RouteUnverified(OSError):
    """表示内核无法把 HTTP 连接限定在选定网卡。"""


class HTTPTransport:
    def __init__(self, source_ip, connect_timeout, request_timeout, *,
                 clock=time.monotonic, resolver=resolve_ipv4, socket_factory=socket.socket,
                 tls_context=None, interface=None):
        self.source_ip = str(ipaddress.IPv4Address(source_ip))
        self.connect_timeout = connect_timeout
        self.request_timeout = request_timeout
        self.clock = clock
        self.resolve = resolver
        self.socket_factory = socket_factory
        self.tls_context = tls_context
        self.interface = interface

    def connect(self, url, deadline):
        host = url.hostname
        port = url.port or (443 if url.scheme == "https" else 80)
        addresses = self.resolve(host, port, deadline, self.clock)
        for address in addresses:
            remaining(deadline, self.clock)
            connection = self.socket_factory(socket.AF_INET, socket.SOCK_STREAM)
            connected = False
            try:
                if self.interface:
                    try:
                        # 仅绑定源地址时，Linux 仍可能选择另一块网卡发包。
                        connection.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                                              self.interface.encode() + b"\0")
                    except (AttributeError, OSError):
                        raise RouteUnverified from None
                connection.bind((self.source_ip, 0))
                connection.settimeout(remaining(deadline, self.clock))
                connection.connect(address)
                if url.scheme == "https":
                    if self.tls_context is None:
                        # CLIENT 默认验证证书与主机名，也避免从环境开启 TLS 密钥日志。
                        self.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                        self.tls_context.load_default_certs()
                    connection.settimeout(remaining(deadline, self.clock))
                    connection = self.tls_context.wrap_socket(connection, server_hostname=host)
                remaining(deadline, self.clock)
                connected = True
                return connection
            except (TimeoutError, ssl.SSLCertVerificationError, RouteUnverified):
                raise
            except OSError:
                continue
            finally:
                if not connected:
                    connection.close()
        remaining(deadline, self.clock)
        raise OSError("connection unavailable")

    def get(self, url):
        started = self.clock()
        end = started + self.request_timeout
        status, headers, body = None, {}, bytearray()
        error = None
        try:
            parsed = parse_url(url)
            target = parsed.path or "/"
            if parsed.query:
                target += "?" + parsed.query
            request = (
                f"GET {target} HTTP/1.1\r\nHost: {parsed.netloc}\r\n"
                "Connection: close\r\nAccept-Encoding: identity\r\n\r\n"
            ).encode("ascii")
            with self.connect(parsed, min(end, started + self.connect_timeout)) as connection:
                connection.settimeout(remaining(end, self.clock))
                connection.sendall(request)
                reader = WireReader(connection, end, self.clock)
                status, headers = reader.head()
                reader.read_body(status, headers, body)
            remaining(end, self.clock)
        except TimeoutError:
            error = "timeout"
        except InvalidResponse:
            error = "incomplete_response"
        except ssl.SSLCertVerificationError:
            error = "tls_certificate"
        except RouteUnverified:
            error = "route_unverified"
        except (ValueError, OSError):
            # 请求目标及异常参数可能含登录密码，调用方只接收固定分类。
            error = "transport_error"
        return Response(status, headers, bytes(body), error is None, error, self.clock() - started)
