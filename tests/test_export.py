import csv
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from portscanner.cli import csv_safe, export, export_hosts_up
from portscanner.scanner import PortResult, ScanReport


class CsvInjectionTest(unittest.TestCase):
    def test_formula_prefixes_are_escaped(self):
        for evil in ("=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"):
            self.assertEqual(csv_safe(evil), "'" + evil)

    def test_normal_values_untouched(self):
        self.assertEqual(csv_safe("SSH-2.0-OpenSSH_9.6"), "SSH-2.0-OpenSSH_9.6")
        self.assertEqual(csv_safe(443), 443)

    def test_malicious_banner_is_neutralised_in_csv(self):
        # Une cible hostile renvoie une "bannière" qui est une formule Excel
        report = ScanReport(target="10.0.0.5", ip="10.0.0.5", started_at=0)
        report.add(PortResult(80, "open", service="http",
                              banner='=HYPERLINK("http://evil.example","clic")'))
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "r.csv"
            export(report, out)
            rows = list(csv.reader(out.read_text(encoding="utf-8").splitlines()))
        self.assertEqual(rows[1][-1], '\'=HYPERLINK("http://evil.example","clic")')

    def test_hosts_up_csv_escaped(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "h.csv"
            export_hosts_up([("=cmd", "10.0.0.1", "icmp")], out)
            rows = list(csv.reader(out.read_text(encoding="utf-8").splitlines()))
        self.assertEqual(rows[1], ["'=cmd", "10.0.0.1", "icmp"])


if __name__ == "__main__":
    unittest.main()
