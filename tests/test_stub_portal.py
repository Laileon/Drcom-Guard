"""用标准库桩门户验证请求经过真实 HTTP 和 JSONP 解析后的保护状态。"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
import unittest
from urllib.parse import urlsplit

from drcom_guard.cli import main
from drcom_guard.platforms import Network
from drcom_guard.transport import HTTPTransport
from tests.test_guard import Clock, FakePlatform


class PortalHandler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        # 避免 HTTPServer 把查询参数写入测试输出。
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        portal = self.server.portal
        status, body, location = 200, b"", None
        if path in {"/probe-a", "/probe-b"}:
            if portal.online_checks:
                portal.online_checks -= 1
                body = b"Microsoft Connect Test" if path == "/probe-a" else b""
                status = 200 if path == "/probe-a" else 204
            else:
                status, location = 302, "http://127.0.0.1/eportal/"
        elif path == "/drcom/chkstatus":
            body = b'dr1002({"result":0})'
        elif path == "/eportal/portal/login":
            portal.submissions += 1
            if portal.accept:
                portal.online_checks = 2
                body = b'dr1003({"result":1})'
            else:
                body = b'dr1003({"result":0})'
        elif path not in {"/", "/eportal/"}:
            status = 404
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)


class MemoryConnection:
    """在禁止创建回环套接字时连接生产 HTTP 客户端与标准库处理器。"""

    def __init__(self, portal):
        self.server = SimpleNamespace(portal=portal)
        self.response = None

    def bind(self, _address):
        pass

    def setsockopt(self, *_args):
        pass

    def settimeout(self, _seconds):
        pass

    def connect(self, address):
        if address[0] != "127.0.0.1":
            raise AssertionError("non-loopback address")

    def sendall(self, request):
        result = io.BytesIO()
        stream = SimpleNamespace(makefile=lambda *_args: io.BytesIO(request), sendall=result.write)
        PortalHandler(stream, ("127.0.0.1", 0), self.server)
        result.seek(0)
        self.response = result

    def recv(self, limit):
        return self.response.read(limit)

    def close(self):
        if self.response is not None:
            self.response.close()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()


class StubPortalTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.platform = FakePlatform(root / "state with spaces", root / "logs")
        self.platform.snapshot = Network("lo", "127.0.0.1", "02:00:00:00:00:40", True)
        self.clock = Clock()
        self.portal = SimpleNamespace(accept=False, online_checks=0, submissions=0)
        self.socket_options = {}
        try:
            server = HTTPServer(("127.0.0.1", 0), PortalHandler)
        except PermissionError:
            # 保留完整的 HTTP 请求与应答字节，避免在禁止联网的沙箱跳过回归。
            self.port = 80
            self.socket_options["socket_factory"] = lambda *_args: MemoryConnection(self.portal)
        else:
            self.port = server.server_port
            server.portal = self.portal
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(server.server_close)
            self.addCleanup(thread.join)
            self.addCleanup(server.shutdown)
        self.config = root / "config.env"
        self.config.write_text(
            "PORTAL_HOST=127.0.0.1\nINTERFACE=lo\nHTTP_RISK_ACCEPTED=yes\n"
            f"PROBE_MS_URL=http://127.0.0.1:{self.port}/probe-a\n"
            f"PROBE_MIUI_URL=http://127.0.0.2:{self.port}/probe-b\n"
            f"LOGIN_PORT={self.port}\nSETTLE_SECONDS=0\nFLAP_THRESHOLD=2\n", encoding="utf-8",
        )
        self.config.chmod(0o644)
        self.credentials = root / "credentials.env"
        self.credentials.write_text("CAMPUS_USER=fixture\nCAMPUS_PASS=fixture-only\n", encoding="utf-8")
        self.credentials.chmod(0o600)

    def transport(self, ip, connect, total, *, interface):
        def local_only(host, _port, *_limits):
            self.assertIn(host, {"127.0.0.1", "127.0.0.2"})
            return [("127.0.0.1", self.port)]

        return HTTPTransport(ip, connect, total, resolver=local_only, interface=interface, **self.socket_options)

    def invoke(self, command, *args):
        output, errors = io.StringIO(), io.StringIO()
        code = main(
            [command, "--config", str(self.config), *args],
            platform=self.platform, transport_factory=self.transport, clock=self.clock.time,
            sleep=self.clock.sleep, output=output, errors=errors,
        )
        self.assertEqual(errors.getvalue(), "")
        return code, output.getvalue()

    def run_once(self, expected):
        code, output = self.invoke("run", "--yes", "--credentials", str(self.credentials))
        self.assertEqual(code, expected, output)
        return output

    def test_repeated_failures_stop_new_http_logins(self):
        for count in range(1, 6):
            self.run_once(22)
            self.assertEqual(self.portal.submissions, count)
            self.clock.sleep(900)
        self.assertIn("submitted=0", self.run_once(23))
        self.assertEqual(self.portal.submissions, 5)
        status = json.loads(self.invoke("status", "--json")[1])
        self.assertEqual(status["stop"]["reason"], "stop_repeated_failures")
        text = self.invoke("status")[1]
        self.assertIn(" stop_time=", text)
        self.assertIn("rm -- ", text)
        self.assertIn("attempts.json'", text)
        self.assertIn("/stop'", text)

    def test_successful_reconnects_pause_new_http_logins(self):
        self.portal.accept = True
        self.run_once(10)
        self.run_once(10)
        self.assertEqual(self.portal.submissions, 2)
        status = json.loads(self.invoke("status", "--json")[1])
        self.assertEqual(status["backoff_reason"], "flapping")
        self.assertEqual(status["backoff_seconds"], 900)
        self.assertIn("submitted=0", self.run_once(26))
        self.assertEqual(self.portal.submissions, 2)
