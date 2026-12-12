import subprocess
import time
import unittest
from unittest import mock

from test_scanner import FakeService

from portscanner import discovery
from portscanner.discovery import discover, icmp_ping, ping_command, probe, tcp_ping


def fake_run(stdout: bytes, returncode: int = 0):
    return mock.Mock(return_value=subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=b""))


class PingCommandTest(unittest.TestCase):
    def test_windows(self):
        self.assertEqual(ping_command("10.0.0.1", 0.5, "win32"), ["ping", "-n", "1", "-w", "500", "10.0.0.1"])

    def test_linux_rounds_timeout_up(self):
        self.assertEqual(ping_command("10.0.0.1", 0.5, "linux"), ["ping", "-c", "1", "-W", "1", "10.0.0.1"])

    def test_macos_ipv6_uses_ping6(self):
        self.assertEqual(ping_command("::1", 2, "darwin"), ["ping6", "-c", "1", "-t", "2", "::1"])


class IcmpPingTest(unittest.TestCase):
    def test_reply_with_ttl(self):
        out = "Réponse de 10.0.0.1 : octets=32 temps<1ms TTL=128".encode("cp1252")
        with mock.patch.object(discovery.subprocess, "run", fake_run(out)):
            self.assertTrue(icmp_ping("10.0.0.1"))

    def test_linux_reply(self):
        out = b"64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.04 ms"
        with mock.patch.object(discovery.subprocess, "run", fake_run(out)):
            self.assertTrue(icmp_ping("10.0.0.1"))

    def test_windows_unreachable_returns_zero_but_is_not_alive(self):
        # Windows renvoie 0 quand un routeur répond « hôte inaccessible »
        out = b"Reply from 10.0.0.254: Destination host unreachable."
        with mock.patch.object(discovery.subprocess, "run", fake_run(out, returncode=0)):
            self.assertFalse(icmp_ping("10.0.0.1"))

    def test_timeout(self):
        with mock.patch.object(discovery.subprocess, "run", fake_run(b"Request timed out.", 1)):
            self.assertFalse(icmp_ping("10.0.0.1"))

    def test_ping_missing(self):
        with mock.patch.object(discovery.subprocess, "run", side_effect=FileNotFoundError):
            self.assertFalse(icmp_ping("10.0.0.1"))


class TcpPingTest(unittest.TestCase):
    def test_open_port_means_alive(self):
        service = FakeService()
        try:
            self.assertTrue(tcp_ping("127.0.0.1", [service.port], timeout=0.5))
        finally:
            service.close()

    def _with_connect_code(self, code):
        sock = mock.MagicMock()
        sock.__enter__.return_value.connect_ex.return_value = code
        return mock.patch.object(discovery.socket, "socket", return_value=sock)

    def test_refused_port_means_alive(self):
        # Un RST (connexion refusée) prouve que la machine existe
        with self._with_connect_code(discovery.REFUSED_CODES.copy().pop()):
            self.assertTrue(tcp_ping("10.0.0.1", [80]))

    def test_silence_means_unknown(self):
        with self._with_connect_code(110):  # ETIMEDOUT
            self.assertFalse(tcp_ping("10.0.0.1", [80, 443]))


class DiscoverTest(unittest.TestCase):
    def test_probe_falls_back_to_tcp(self):
        with mock.patch.object(discovery, "icmp_ping", return_value=False), \
             mock.patch.object(discovery, "tcp_ping", return_value=True):
            self.assertEqual(probe("10.0.0.1"), "tcp")

    def test_probe_respects_methods(self):
        with mock.patch.object(discovery, "icmp_ping", return_value=False) as icmp, \
             mock.patch.object(discovery, "tcp_ping", return_value=True):
            self.assertIsNone(probe("10.0.0.1", methods=["icmp"]))
            icmp.assert_called_once()

    def test_discover_keeps_order_and_reports(self):
        alive = {"10.0.0.3": "icmp", "10.0.0.1": "tcp"}
        found, errors = [], []
        with mock.patch.object(discovery, "probe", side_effect=lambda ip, *a: alive.get(ip)):
            result = discover(
                ["10.0.0.1", "10.0.0.2", "10.0.0.3", "host.invalid"],
                on_host=lambda t, ip, m: found.append((ip, m)),
                on_error=lambda t, msg: errors.append(t),
            )
        self.assertEqual(result, ["10.0.0.1", "10.0.0.3"])
        self.assertEqual(sorted(found), [("10.0.0.1", "tcp"), ("10.0.0.3", "icmp")])
        self.assertEqual(errors, ["host.invalid"])

    def test_on_probe_counts_every_host_and_can_stop(self):
        ticks = []
        with mock.patch.object(discovery, "probe", return_value=None):
            discover(["10.0.0.1", "10.0.0.2", "10.0.0.3"], on_probe=lambda: ticks.append(1))
        self.assertEqual(len(ticks), 3)

        def stop():
            raise KeyboardInterrupt

        slow = lambda *_: time.sleep(0.01)  # noqa: E731
        with mock.patch.object(discovery, "probe", side_effect=slow) as probed, \
             self.assertRaises(KeyboardInterrupt):
            discover([f"10.0.{i // 250}.{i % 250 + 1}" for i in range(2000)], threads=2, on_probe=stop)
        self.assertLess(probed.call_count, 2000)  # les hôtes en attente sont abandonnés

    def test_invalid_method(self):
        with self.assertRaises(ValueError):
            discover(["10.0.0.1"], methods=["arp"])

    def test_real_loopback_is_alive(self):
        # Vrai test de bout en bout : 127.0.0.1 répond toujours au ping ICMP
        self.assertEqual(discover(["127.0.0.1"], methods=["icmp"], timeout=1), ["127.0.0.1"])


if __name__ == "__main__":
    unittest.main()
