import json
import socket
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from portscanner.cli import export
from portscanner.scanner import expand_targets, parse_ports, scan, scan_many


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
        self.assertEqual(data["hosts_scanned"], 1)
        self.assertEqual(data["hosts"][0]["open_ports"][0]["port"], self.service.port)

    def test_unknown_host(self):
        with self.assertRaises(ValueError):
            scan("host.invalid", [80])

    def test_counts_closed_and_open(self):
        report = scan("127.0.0.1", [self.service.port, free_port()], threads=2, timeout=0.5)
        self.assertEqual(len(report.open_ports), 1)
        self.assertEqual(report.closed + report.filtered, 1)


class ExpandTargetsTest(unittest.TestCase):
    def test_cidr_excludes_network_and_broadcast(self):
        self.assertEqual(expand_targets("192.168.1.0/30"), ["192.168.1.1", "192.168.1.2"])

    def test_single_host_cidr(self):
        self.assertEqual(expand_targets("10.0.0.5/32"), ["10.0.0.5"])

    def test_non_strict_cidr(self):
        # 192.168.1.77/30 est accepté et ramené au réseau 192.168.1.76/30
        self.assertEqual(expand_targets("192.168.1.77/30"), ["192.168.1.77", "192.168.1.78"])

    def test_mixed_list_and_dedup(self):
        self.assertEqual(
            expand_targets("example.com, 10.0.0.1, 10.0.0.0/30"),
            ["example.com", "10.0.0.1", "10.0.0.2"],
        )

    def test_invalid_cidr(self):
        with self.assertRaises(ValueError):
            expand_targets("10.0.0.0/33")

    def test_too_many_hosts(self):
        with self.assertRaises(ValueError):
            expand_targets("10.0.0.0/8")
        with self.assertRaises(ValueError):
            expand_targets("10.0.0.0/24", max_hosts=100)

    def test_empty(self):
        with self.assertRaises(ValueError):
            expand_targets(" , ")


class ScanManyTest(unittest.TestCase):
    def setUp(self):
        self.service = FakeService()

    def tearDown(self):
        self.service.close()

    def test_scans_each_host_of_a_network(self):
        # 127.0.0.0/30 -> 127.0.0.1 (notre faux service) et 127.0.0.2 (rien)
        reports = scan_many(expand_targets("127.0.0.0/30"), [self.service.port], threads=4, timeout=0.5)
        by_ip = {r.ip: r for r in reports}
        self.assertEqual(set(by_ip), {"127.0.0.1", "127.0.0.2"})
        self.assertEqual([p.port for p in by_ip["127.0.0.1"].open_ports], [self.service.port])
        self.assertEqual(by_ip["127.0.0.2"].open_ports, [])

    def test_unresolvable_targets_are_skipped(self):
        errors = []
        reports = scan_many(
            ["host.invalid", "127.0.0.1"], [self.service.port], threads=2, timeout=0.5,
            on_error=lambda target, msg: errors.append(target),
        )
        self.assertEqual([r.ip for r in reports], ["127.0.0.1"])
        self.assertEqual(errors, ["host.invalid"])

    def test_many_jobs_with_few_threads(self):
        # 40 tâches pour 2 threads (limite de 8 en vol) : vérifie que la file bornée traite tout
        ports = sorted({self.service.port} | {free_port() for _ in range(39)})
        report = scan_many(["127.0.0.1"], ports, threads=2, timeout=0.1, banner=False)[0]
        self.assertEqual(len(report.open_ports) + report.closed + report.filtered, len(ports))
        self.assertEqual([p.port for p in report.open_ports], [self.service.port])

    def test_exception_in_callback_cancels_pending_jobs(self):
        # L'application arrête un scan en levant une exception dans on_result
        calls = []

        def stop(_report, _result):
            calls.append(1)
            raise KeyboardInterrupt

        start = time.monotonic()
        with self.assertRaises(KeyboardInterrupt):
            scan_many(["127.0.0.1"], range(1, 20001), threads=4, timeout=0.2, banner=False, on_result=stop)
        self.assertEqual(len(calls), 1)
        self.assertLess(time.monotonic() - start, 5)  # 20 000 tests auraient pris bien plus


if __name__ == "__main__":
    unittest.main()
