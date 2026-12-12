import json
import socket
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

try:
    import tkinter as tk

    tk.Tk().destroy()
    HAS_DISPLAY = True
except (ImportError, tk.TclError):
    HAS_DISPLAY = False

if HAS_DISPLAY:
    from portscanner import app
    from portscanner.scanner import PortResult


def tcp_server() -> socket.socket:
    """Faux service local qui envoie une bannière, sur un port libre choisi par le système."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()

    def serve():
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            with client:
                client.sendall(b"SSH-2.0-Test\x1b[2J\r\n")

    threading.Thread(target=serve, daemon=True).start()
    return server


@unittest.skipUnless(HAS_DISPLAY, "Tkinter ou écran absent")
class AppTest(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.app = app.App(self.root)
        self.server = tcp_server()
        self.addCleanup(self.server.close)
        self.port = self.server.getsockname()[1]

    def wait_for(self, condition, seconds=20):
        deadline = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), deadline, "délai dépassé")
            self.root.update()
            time.sleep(0.01)

    def scan(self, ports, target="127.0.0.1"):
        self.app.target.set(target)
        self.app.ports.set(ports)
        self.app.timeout.set("0.5")
        self.app.start.invoke()
        self.wait_for(lambda: not self.app.running)

    def rows(self):
        return [self.app.tree.item(row, "values") for row in self.app.tree.get_children()]

    def test_finds_open_port_and_banner(self):
        self.scan(f"{self.port}")
        self.assertEqual(len(self.rows()), 1)
        host, port, state, _service, banner = self.rows()[0]
        self.assertEqual((host, port, state), ("127.0.0.1", f"{self.port}/tcp", "open"))
        self.assertIn("SSH-2.0-Test", banner)
        self.assertNotIn("\x1b", banner)  # séquence terminal neutralisée
        self.assertTrue(self.app.status["text"].startswith("Terminé"))
        self.assertEqual(self.app.export_button["state"], "normal")

    def test_rows_are_sorted_by_port(self):
        second = tcp_server()
        self.addCleanup(second.close)
        ports = sorted([self.port, second.getsockname()[1]])
        self.scan(f"{ports[1]},{ports[0]}")
        self.assertEqual([r[1] for r in self.rows()], [f"{p}/tcp" for p in ports])

    def test_export_json_and_csv(self):
        self.scan(f"{self.port}")
        with TemporaryDirectory() as tmp:
            for name in ("rapport.json", "rapport.csv"):
                path = Path(tmp) / name
                with mock.patch("portscanner.app.filedialog.asksaveasfilename", return_value=str(path)):
                    self.app.export_button.invoke()
                self.assertTrue(path.exists())
                self.assertIn("enregistré", self.app.summary["text"])
            data = json.loads((Path(tmp) / "rapport.json").read_text(encoding="utf-8"))
            self.assertEqual(data["hosts"][0]["open_ports"][0]["port"], self.port)

    def test_invalid_input_does_not_start(self):
        for ports, timeout in (("80-", "1"), ("80", "abc"), ("80", "0")):
            self.app.ports.set(ports)
            self.app.timeout.set(timeout)
            self.app.start.invoke()
            self.assertFalse(self.app.running)
            self.assertEqual(self.app.status["fg"], app.RED)

    def test_outside_target_needs_confirmation(self):
        with mock.patch("portscanner.app.messagebox.askyesno", return_value=False) as ask, \
                mock.patch("portscanner.app.scan_many") as scan:
            self.app.target.set("8.8.8.8")
            self.app.start.invoke()
        ask.assert_called_once()
        scan.assert_not_called()
        self.assertFalse(self.app.running)

    def test_local_target_is_not_questioned(self):
        with mock.patch("portscanner.app.messagebox.askyesno") as ask:
            self.scan(f"{self.port}", target="localhost,127.0.0.1")
        ask.assert_not_called()

    def test_stop_keeps_partial_results(self):
        # Faux test de port lent (20 ms) : 20 000 tests prendraient plusieurs secondes
        def slow_port(ip, port, timeout, banner):
            time.sleep(0.02)
            return PortResult(port, "open" if port % 500 == 0 else "closed")

        with mock.patch("portscanner.scanner.scan_port", slow_port):
            self.app.target.set("127.0.0.1")
            self.app.ports.set("1-20000")
            self.app.start.invoke()
            self.wait_for(lambda: self.rows())
            self.app.start.invoke()  # « Arrêter »
            self.wait_for(lambda: not self.app.running)
        self.assertIn("arrêté", self.app.status["text"])
        self.assertLess(self.app.done, 20000)
        self.assertEqual(self.app.start["text"], "Scanner")
        # Le rapport exportable contient exactement les ports affichés
        found = [f"{p.port}/tcp" for r in self.app.reports for p in r.open_ports]
        self.assertEqual(sorted(found), sorted(row[1] for row in self.rows()))
        self.assertGreater(len(found), 0)

    def test_late_events_are_ignored(self):
        self.app.events.put((self.app.scan_id + 99, "finished", [], 0, "Erreur : ancien scan"))
        self.scan(f"{self.port}")
        self.assertTrue(self.app.status["text"].startswith("Terminé"))

    def test_udp_switches_default_ports_only(self):
        self.app.scan_type.set("udp")
        self.assertEqual(self.app.ports.get(), app.TOP_UDP_PORTS)
        self.app.ports.set("53")
        self.app.scan_type.set("connect")
        self.assertEqual(self.app.ports.get(), "53")

    def test_discovery_then_scan(self):
        self.app.discover.set(True)
        self.scan(f"{self.port}")
        self.assertEqual(len(self.rows()), 1)

    def test_fits_on_a_small_screen(self):
        for scale in (0.75, 1.0):  # 0,75 : macOS, qui annonce 72 dpi
            self.app.scale = scale
            with mock.patch.object(self.root, "winfo_screenheight", return_value=768):
                self.assertEqual(self.app.rows(), 8)
            with mock.patch.object(self.root, "winfo_screenheight", return_value=1080):
                self.assertEqual(self.app.rows(), app.ROWS)


class IsLocalTest(unittest.TestCase):
    @unittest.skipUnless(HAS_DISPLAY, "Tkinter ou écran absent")
    def test_is_local(self):
        for target in ("127.0.0.1", "localhost", "192.168.1.0/24", "10.0.0.5", "::1", "fe80::1"):
            self.assertTrue(app.is_local(target), target)
        for target in ("8.8.8.8", "scanme.nmap.org", "1.0.0.0/8"):
            self.assertFalse(app.is_local(target), target)


if __name__ == "__main__":
    unittest.main()
