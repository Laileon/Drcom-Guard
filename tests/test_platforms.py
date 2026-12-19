"""验证 Linux 路由和 ioctl 读取，所有接口信息来自离线替身。"""

from contextlib import redirect_stderr
import io
import runpy
import socket
import struct
import unittest
from unittest.mock import Mock, mock_open, patch

from drcom_guard.cli import main
from drcom_guard.platforms import LinuxPlatform, Network

ROUTES = """Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
fixture9 00000000 00000000 0000 0 0 1 00000000 0 0 0
fixture7 00000000 00000000 0003 0 0 90 00000000 0 0 0
fixture8 00000000 00000000 0003 0 0 25 00000000 0 0 0
fixture0 010200C0 00000000 0001 0 0 2 00FFFFFF 0 0 0
"""


class PlatformTest(unittest.TestCase):
    def test_selects_enabled_default_route_by_metric_or_explicit_interface(self):
        platform = LinuxPlatform()
        fake_fd = Mock()
        fake_fd.__enter__ = Mock(return_value=fake_fd)
        fake_fd.__exit__ = Mock(return_value=False)
        fake_fd.fileno.return_value = 12
        ipv4 = bytes(20) + bytes((192, 0, 2, 40)) + bytes(8)
        mac = bytes(16) + struct.pack("=H6s", 1, bytes.fromhex("020000000040")) + bytes(8)
        with (patch("pathlib.Path.open", mock_open(read_data=ROUTES)),
              patch("socket.socket", return_value=fake_fd) as constructor,
              patch("fcntl.ioctl", side_effect=[ipv4, mac]) as ioctl):
            self.assertEqual(platform.network(""), Network("fixture8", "192.0.2.40", "02:00:00:00:00:40", True))
            self.assertEqual(platform.network("fixture7"), Network("fixture7", None, None, False, True))
        self.assertEqual([call.args[1] for call in ioctl.call_args_list], [0x8915, 0x8927])
        names = [call.args[2].split(b"\0", 1)[0] for call in ioctl.call_args_list]
        self.assertEqual(names, [b"fixture8", b"fixture8"])
        self.assertEqual(constructor.call_args.args, (socket.AF_INET, socket.SOCK_DGRAM))

    def test_no_default_route_skips_ioctl_socket(self):
        with patch("pathlib.Path.open", mock_open(read_data="Iface\n")), patch("socket.socket") as constructor:
            self.assertEqual(LinuxPlatform().network("fixture7"), Network("fixture7", None, None, False))
        constructor.assert_not_called()

    def test_unsupported_platform_reports_explicit_error(self):
        run_output, status_errors = io.StringIO(), io.StringIO()
        with patch("sys.platform", "unsupported-fixture"), redirect_stderr(status_errors):
            self.assertEqual(main(["run"], output=run_output), 24)
            self.assertEqual(main(["status"]), 24)
        self.assertIn("probe=unsupported_platform", run_output.getvalue())
        self.assertIn("unsupported_platform", status_errors.getvalue())

    def test_python_39_is_rejected_before_importing_cli(self):
        with patch("sys.version_info", (3, 9, 0)), self.assertRaises(SystemExit) as raised:
            runpy.run_path("src/drcom_guard/__init__.py")
        self.assertIn("Python 3.10 or later", str(raised.exception))
