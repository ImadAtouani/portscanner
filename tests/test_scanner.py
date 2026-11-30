import json
import socket
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from portscanner.cli import export
from portscanner.scanner import parse_ports, scan


class FakeService:
    """Petit serveur TCP local qui envoie une bannière, pour tester sans réseau."""

    def __init__(self, banner: bytes = b"SSH-2.0-FakeSSH_1.0\r\n"):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]
        self.banner = banner
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.sendall(self.banner)

    def close(self):
        self._stop = True
        self.sock.close()


def free_port() -> int:
    """Renvoie un port très probablement fermé."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ParsePortsTest(unittest.TestCase):
    def test_single_and_ranges(self):
        self.assertEqual(parse_ports("22,80,100-102"), [22, 80, 100, 101, 102])

    def test_dedup_and_reverse_range(self):
        self.assertEqual(parse_ports("5-3,4"), [3, 4, 5])

    def test_out_of_range(self):
        with self.assertRaises(ValueError):
            parse_ports("0,70000")


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.service = FakeService()

    def tearDown(self):
        self.service.close()

    def test_detects_open_port_and_banner(self):
        closed = free_port()
        report = scan("127.0.0.1", [self.service.port, closed], threads=4, timeout=0.5)
        self.assertEqual([r.port for r in report.open_ports], [self.service.port])
        self.assertEqual(report.open_ports[0].banner, "SSH-2.0-FakeSSH_1.0")

    def test_export_json(self):
        report = scan("127.0.0.1", [self.service.port], threads=1, timeout=0.5)
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "r.json"
            export(report, out)
            data = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(data["open_ports"][0]["port"], self.service.port)

    def test_unknown_host(self):
        with self.assertRaises(ValueError):
            scan("host.invalid", [80])


if __name__ == "__main__":
    unittest.main()
