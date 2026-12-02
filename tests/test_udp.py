import socket
import threading
import unittest

from portscanner.cli import main
from portscanner.scanner import (
    UDP_PAYLOADS,
    PortResult,
    ScanReport,
    scan_many,
    summarize_udp_reply,
    udp_scan_port,
)


class FakeUDPService:
    """Serveur UDP local. reply=None : service muet (ne répond jamais)."""

    def __init__(self, reply: bytes | None = b"PONG hello"):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.reply = reply
        self.received: list[bytes] = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            self.received.append(data)
            if self.reply is not None:
                self.sock.sendto(self.reply, addr)

    def close(self):
        self.sock.close()


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class UdpScanPortTest(unittest.TestCase):
    def test_reply_means_open(self):
        service = FakeUDPService()
        try:
            result = udp_scan_port("127.0.0.1", service.port, timeout=1)
        finally:
            service.close()
        self.assertEqual(result.state, "open")
        self.assertEqual(result.protocol, "udp")
        self.assertEqual(result.banner, "PONG hello")

    def test_icmp_unreachable_means_closed(self):
        # Le système renvoie ICMP « port unreachable » pour un port UDP sans écouteur
        self.assertEqual(udp_scan_port("127.0.0.1", free_udp_port(), timeout=1).state, "closed")

    def test_silence_means_open_filtered(self):
        service = FakeUDPService(reply=None)
        try:
            result = udp_scan_port("127.0.0.1", service.port, timeout=0.3)
        finally:
            service.close()
        self.assertEqual(result.state, "open|filtered")

    def test_no_banner_option(self):
        service = FakeUDPService()
        try:
            self.assertEqual(udp_scan_port("127.0.0.1", service.port, 1, banner=False).banner, "")
        finally:
            service.close()


class UdpHelpersTest(unittest.TestCase):
    def test_summary_text(self):
        # Les octets non imprimables en bordure sont retirés
        self.assertEqual(summarize_udp_reply(b"\x00\x01SSH-ish text reply\r\n"), "SSH-ish text reply")

    def test_summary_binary(self):
        self.assertEqual(summarize_udp_reply(bytes(range(40))), "[40 octets]")

    def test_payloads_are_protocol_requests(self):
        self.assertIn(b"version", UDP_PAYLOADS[53])        # DNS version.bind
        self.assertEqual(len(UDP_PAYLOADS[123]), 48)         # NTP
        self.assertIn(b"public", UDP_PAYLOADS[161])          # SNMP
        self.assertTrue(UDP_PAYLOADS[1900].startswith(b"M-SEARCH"))

    def test_report_keeps_open_filtered(self):
        report = ScanReport(target="x", ip="x", started_at=0)
        report.add(PortResult(53, "open|filtered", protocol="udp"))
        report.add(PortResult(161, "open", protocol="udp"))
        report.add(PortResult(9, "closed", protocol="udp"))
        self.assertEqual([p.port for p in report.interesting_ports], [53, 161])
        self.assertEqual(report.closed, 1)
        self.assertEqual(len(report.to_dict()["open_filtered_ports"]), 1)


class UdpScanManyTest(unittest.TestCase):
    def test_mixed_ports(self):
        talker, mute = FakeUDPService(), FakeUDPService(reply=None)
        try:
            closed = free_udp_port()
            report = scan_many(["127.0.0.1"], [talker.port, mute.port, closed],
                               threads=3, timeout=0.5, scan_type="udp")[0]
        finally:
            talker.close()
            mute.close()
        self.assertEqual(report.scan_type, "udp")
        self.assertEqual([p.port for p in report.open_ports], [talker.port])
        self.assertEqual([p.port for p in report.open_filtered_ports], [mute.port])
        self.assertEqual(report.closed, 1)

    def test_unknown_scan_type(self):
        with self.assertRaises(ValueError):
            scan_many(["127.0.0.1"], [53], scan_type="xmas")

    def test_cli_udp(self):
        service = FakeUDPService()
        try:
            code = main(["127.0.0.1", "-s", "udp", "-p", str(service.port), "--timeout", "0.5"])
        finally:
            service.close()
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
