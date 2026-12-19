"""从字节帧到响应验证 HTTP 严格边界，全程使用假套接字。"""

from collections import deque
import os
import socket
import ssl
import unittest
from unittest.mock import Mock, patch

from drcom_guard.transport import BODY_LIMIT, HTTPTransport, parse_url, resolve_ipv4

HOST = "probe.example.invalid"
SOURCE = "192.0.2.10"
DESTINATION = "192.0.2.11"


class FakeSocket:
    def __init__(self, parts, clock, step=0, keep_open=False):
        self.parts = deque(parts)
        self.clock = clock
        self.step = step
        self.keep_open = keep_open
        self.timeouts = []
        self.bound = None
        self.endpoint = None
        self.sent = None
        self.closed = False

    def bind(self, address):
        self.bound = address

    def settimeout(self, seconds):
        self.timeouts.append(seconds)

    def connect(self, address):
        self.endpoint = address

    def sendall(self, payload):
        self.sent = payload

    def recv(self, limit):
        if not self.parts and self.keep_open:
            self.clock[0] += self.timeouts[-1]
            raise TimeoutError
        self.clock[0] += self.step
        data = self.parts.popleft() if self.parts else b""
        if len(data) > limit:
            self.parts.appendleft(data[limit:])
        return data[:limit]

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_exception):
        self.close()


def head(status=200, headers=b""):
    return f"HTTP/1.1 {status} Fixture\r\n".encode() + headers + b"\r\n"


class TransportTest(unittest.TestCase):
    def setUp(self):
        self.clock = [0]
        self.real_socket = patch("socket.socket.connect", side_effect=AssertionError("network forbidden"))
        self.real_socket.start()
        self.addCleanup(self.real_socket.stop)

    def transport(self, parts, *, step=0, tls=None, resolver=None, keep_open=False):
        self.fake = FakeSocket(parts, self.clock, step, keep_open)
        self.socket_factory = Mock(return_value=self.fake)
        self.resolver = resolver or Mock(side_effect=lambda host, port, *limits: [(DESTINATION, port)])
        return HTTPTransport(SOURCE, 2, 5, clock=lambda: self.clock[0], resolver=self.resolver,
                             socket_factory=self.socket_factory, tls_context=tls)

    def request(self, parts, **kwargs):
        return self.transport(parts, **kwargs).get(f"http://{HOST}/check")

    def test_multivalue_headers_and_no_redirect_proxy_or_cookie_forward(self):
        raw = head(302, b"Location: /fake\r\nLocation: http://target.example.invalid/\r\n"
                        b"Set-Cookie: one=fixture1\r\nSet-Cookie: two=fixture2\r\nContent-Length: 0\r\n")
        with patch.dict(os.environ, {"http_proxy": "http://proxy.example.invalid/", "HTTPS_PROXY": "http://proxy.invalid/"}):
            result = self.request([raw])
        self.assertTrue(result.complete)
        self.assertEqual(result.status, 302)
        self.assertEqual(result.headers["location"], ("/fake", "http://target.example.invalid/"))
        self.assertEqual(result.headers["set-cookie"], ("one=fixture1", "two=fixture2"))
        self.resolver.assert_called_once_with(HOST, 80, 2, self.resolver.call_args.args[3])
        self.socket_factory.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        self.assertEqual(self.fake.bound, (SOURCE, 0))
        self.assertEqual(self.fake.endpoint, (DESTINATION, 80))
        self.assertTrue(self.fake.closed)
        self.assertEqual(self.fake.sent, b"GET /check HTTP/1.1\r\nHost: probe.example.invalid\r\n"
                                        b"Connection: close\r\nAccept-Encoding: identity\r\n\r\n")

    def test_https_validates_original_domain_with_resolved_ipv4(self):
        tls = Mock()
        transport = self.transport([head(204)], tls=tls)
        tls.wrap_socket.return_value = self.fake
        result = transport.get(f"https://{HOST}:9443/check?ping=fixture#not-sent")
        self.assertTrue(result.complete)
        self.assertEqual(self.fake.endpoint, (DESTINATION, 9443))
        tls.wrap_socket.assert_called_once_with(self.fake, server_hostname=HOST)
        self.assertIn(b"Host: probe.example.invalid:9443\r\n", self.fake.sent)
        self.assertIn(b"GET /check?ping=fixture ", self.fake.sent)
        self.assertNotIn(b"not-sent", self.fake.sent)

    def test_default_tls_requires_certificate_and_host_validation(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        wrapper = Mock()
        transport = self.transport([head(204)])
        wrapper.wrap_socket.side_effect = ssl.SSLCertVerificationError("fixture")
        with patch("drcom_guard.transport.ssl.SSLContext", return_value=wrapper) as factory:
            result = transport.get(f"https://{HOST}/check")
        factory.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
        wrapper.load_default_certs.assert_called_once()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(result.error, "tls_certificate")
        self.assertFalse(result.complete)

    def test_connection_deadline_is_separate_and_includes_dns(self):
        def dns(*_):
            self.clock[0] = 2
            return [(DESTINATION, 80)]
        result = self.request([], resolver=dns)
        self.assertEqual((result.error, result.elapsed), ("timeout", 2))
        self.socket_factory.assert_not_called()

        self.clock[0] = 0
        transport = self.transport([head(200, b"Content-Length: 4\r\n"), b"body"], step=1)
        result = transport.get(f"http://{HOST}/")
        self.assertTrue(result.complete)
        self.assertEqual(result.elapsed, 2)
        self.assertEqual(self.fake.timeouts[:2], [2, 5])

    def test_request_deadline_covers_dribbling_body_and_headers(self):
        parts = [head(200, b"Content-Length: 8\r\n"), *([b"x"] * 8)]
        result = self.request(parts, step=1)
        self.assertEqual((result.error, result.status, result.elapsed), ("timeout", 200, 5))
        self.assertFalse(result.complete)
        self.assertLess(len(result.body), 8)
        self.assertEqual(self.fake.timeouts, [2, 5, 5, 4, 3, 2, 1])

        self.clock[0] = 0
        result = self.request([b"HTTP", b"/1.1", b" 20", b"0 OK", b"\r\n\r\n"], step=1)
        self.assertEqual((result.error, result.status), ("timeout", None))
        self.assertFalse(result.complete)

    def test_length_limit_truncation_and_length_conflicts(self):
        for headers, parts in (
            (b"Content-Length: 4\r\n", [b"xyz"]),
            (b"Content-Length: 3\r\n", [b"xyz" + b"extra"]),
            (b"Content-Length: 1\r\nContent-Length: 1\r\n", [b"x"]),
            (b"Content-Length: 1\r\nTransfer-Encoding: chunked\r\n", [b"x"]),
            (b"Content-Length: no\r\n", [b"x"]),
            (f"Content-Length: {BODY_LIMIT + 1}\r\n".encode(), [b"x"]),
            (b"", [b"x" * (BODY_LIMIT + 1)]),
        ):
            with self.subTest(headers=headers, length=sum(map(len, parts))):
                result = self.request([head(200, headers), *parts])
                self.assertEqual(result.error, "incomplete_response")
                self.assertFalse(result.complete)
                self.assertLessEqual(len(result.body), BODY_LIMIT)
        result = self.request([head(), b"x" * BODY_LIMIT])
        self.assertTrue(result.complete)
        self.assertEqual(len(result.body), BODY_LIMIT)

    def test_framed_responses_complete_while_connection_stays_open(self):
        for parts, body in (
            ([head(200, b"Content-Length: 4\r\n"), b"body"], b"body"),
            ([head(200, b"Transfer-Encoding: chunked\r\n"), b"4\r\nbody\r\n", b"0\r\n\r\n"], b"body"),
            ([head(204)], b""),
        ):
            with self.subTest(parts=parts):
                self.clock[0] = 0
                result = self.request(parts, step=1, keep_open=True)
                self.assertTrue(result.complete)
                self.assertEqual(result.body, body)
                self.assertLess(result.elapsed, 5)
        self.clock[0] = 0
        result = self.request([head(), b"body"], step=1, keep_open=True)
        self.assertEqual(result.error, "timeout")
        self.assertFalse(result.complete)

    def test_chunked_with_interim_message_and_trailers(self):
        first = head(100, b"Location: /ignore\r\n")
        final = head(200, b"Transfer-Encoding: chunked\r\n")
        result = self.request([first + final, b"3\r\nhel\r\n2;note=fixture\r\nlo\r\n",
                               b"0\r\nX-Fixture: value\r\n\r\n"])
        self.assertTrue(result.complete)
        self.assertEqual(result.body, b"hello")
        self.assertNotIn("location", result.headers)
        for fragments in (
            [b"4\r\nabc"], [b"4\r\nbody\r\n"], [b"X\r\nbody\r\n0\r\n\r\n"],
            [b"4\r\nbodyZZ0\r\n\r\n"], [b"0\r\nLocation: /ambiguous\r\n\r\n"],
            [b"0\r\n\r\nextra"], [f"{BODY_LIMIT + 1:x}\r\n".encode()],
        ):
            with self.subTest(fragments=fragments):
                self.assertFalse(self.request([final, *fragments]).complete)

    def test_204_with_body_already_buffered_or_declared_is_incomplete(self):
        self.assertTrue(self.request([head(204, b"Content-Length: 0\r\n")]).complete)
        self.assertFalse(self.request([head(204) + b"unexpected"]).complete)
        self.assertFalse(self.request([head(204, b"Content-Length: 1\r\n"), b"x"]).complete)

    def test_urls_reject_userinfo_non_ipv4_and_invalid_port_or_framing(self):
        for url in (
            "ftp://probe.example.invalid/", "http://user:pass@probe.example.invalid/",
            "http://probe.example.invalid:0/", "http://probe.example.invalid:65536/",
            "http://probe.example.invalid:/", "http://probe.example.invalid:abc/",
            "http://[::1]/", "http://192.0.2.042/", "http://0x7f000001/",
            "http://probe.example.invalid/foo bar", "http://probe.example.invalid/foo%zz",
            "http://probe.example.invalid\\@other.invalid/", "http://probe.example.invalid/\r\n",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    parse_url(url)
                transport = self.transport([])
                self.assertEqual(transport.get(url).error, "transport_error")
                self.socket_factory.assert_not_called()
        parts = parse_url(f"http://{DESTINATION}:801/path")
        self.assertEqual((parts.hostname, parts.port), (DESTINATION, 801))

    def test_resolver_requests_ipv4_only_and_deduplicates(self):
        address = (DESTINATION, 80)
        records = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", address)] * 2
        with patch("socket.getaddrinfo", return_value=records) as resolve:
            self.assertEqual(resolve_ipv4(HOST, 80, 2, lambda: 0), [address])
            resolve.assert_called_once_with(HOST, 80, socket.AF_INET, socket.SOCK_STREAM)
            self.assertEqual(resolve_ipv4(DESTINATION, 80, 2, lambda: 0), [address])
            self.assertEqual(resolve.call_count, 1)

    def test_device_binding_required_before_socket_connect(self):
        transport = self.transport([head(204)])
        transport.interface = "fixture0"
        self.fake.setsockopt = Mock(side_effect=PermissionError)
        result = transport.get(f"http://{HOST}/check")
        self.assertEqual(result.error, "route_unverified")
        self.assertIsNone(self.fake.endpoint)
        self.assertIsNone(self.fake.sent)
        self.assertTrue(self.fake.closed)
        self.fake.setsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"fixture0\0")
