import importlib.util
import sys
import unittest
from unittest import mock

from test_scanner import FakeService, free_port

from portscanner import syn
from portscanner.cli import main
from portscanner.scanner import scan_many

HAS_SCAPY = importlib.util.find_spec("scapy") is not None

if HAS_SCAPY:
    from scapy.layers.inet import ICMP, IP, TCP


@unittest.skipUnless(HAS_SCAPY, "Scapy non installé")
class ClassifyTest(unittest.TestCase):
    def test_no_answer(self):
        self.assertEqual(syn.classify(None), "filtered")

    def test_syn_ack(self):
        self.assertEqual(syn.classify(IP() / TCP(flags="SA")), "open")

    def test_rst(self):
        self.assertEqual(syn.classify(IP() / TCP(flags="RA")), "closed")

    def test_icmp_admin_prohibited(self):
        self.assertEqual(syn.classify(IP() / ICMP(type=3, code=13)), "filtered")


@unittest.skipUnless(HAS_SCAPY, "Scapy non installé")
class SynScanMockedTest(unittest.TestCase):
    """Le réseau est simulé : on vérifie la logique sans droits administrateur."""

    def fake_sr(self, packets, **kwargs):
        answered, unanswered = [], []
        for p in packets:  # Scapy développe dport=[...] en un paquet par port
            port = p[TCP].dport
            if port == 22:
                answered.append((p, IP(src="10.0.0.1") / TCP(sport=22, flags="SA", ack=4242)))
            elif port == 23:
                answered.append((p, IP(src="10.0.0.1") / TCP(sport=23, flags="RA")))
            else:
                unanswered.append(p)
        return answered, unanswered

    def test_scan_and_rst(self):
        results = []
        with mock.patch.object(syn, "check_requirements"), \
             mock.patch("scapy.sendrecv.sr", side_effect=self.fake_sr), \
             mock.patch("scapy.sendrecv.send") as send:
            syn.syn_scan(["10.0.0.1"], [22, 23, 24],
                         on_result=lambda ip, r: results.append((r.port, r.state)))

        self.assertEqual(sorted(results), [(22, "open"), (23, "closed"), (24, "filtered")])
        # La demi-connexion ouverte sur le port 22 est refermée par un RST
        rst = send.call_args[0][0]
        self.assertEqual((rst[TCP].dport, str(rst[TCP].flags), rst[TCP].seq), (22, "R", 4242))

    def test_through_scan_many(self):
        with mock.patch.object(syn, "check_requirements"), \
             mock.patch("scapy.sendrecv.sr", side_effect=self.fake_sr), \
             mock.patch("scapy.sendrecv.send"):
            report = scan_many(["10.0.0.1"], [22, 23, 24], scan_type="syn")[0]
        self.assertEqual([p.port for p in report.open_ports], [22])
        self.assertEqual((report.closed, report.filtered, report.scan_type), (1, 1, "syn"))


class RequirementsTest(unittest.TestCase):
    @unittest.skipUnless(HAS_SCAPY, "Scapy non installé")
    def test_needs_admin(self):
        with mock.patch.object(syn, "is_admin", return_value=False):
            with self.assertRaises(syn.SynScanError):
                syn.check_requirements()

    @unittest.skipUnless(HAS_SCAPY and sys.platform != "win32", "message propre à Linux/macOS")
    def test_container_hint(self):
        with mock.patch.object(syn, "is_admin", return_value=False), \
             mock.patch.object(syn, "in_container", return_value=True):
            with self.assertRaisesRegex(syn.SynScanError, "--user root"):
                syn.check_requirements()

    def test_cli_reports_missing_requirements(self):
        with mock.patch.object(syn, "check_requirements", side_effect=syn.SynScanError("droits")):
            self.assertEqual(main(["127.0.0.1", "-s", "syn", "-p", "80"]), 2)


@unittest.skipUnless(HAS_SCAPY and sys.platform.startswith("linux") and syn.is_admin(),
                     "Scan SYN réel : Linux + root uniquement (exécuté dans la CI avec sudo)")
class RealSynScanTest(unittest.TestCase):
    def test_loopback(self):
        service = FakeService()
        closed = free_port()
        try:
            report = scan_many(["127.0.0.1"], [service.port, closed], timeout=1, scan_type="syn")[0]
        finally:
            service.close()
        self.assertEqual([p.port for p in report.open_ports], [service.port])
        self.assertEqual(report.closed, 1)


if __name__ == "__main__":
    unittest.main()
