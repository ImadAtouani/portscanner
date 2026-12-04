import contextlib
import io
import unittest
from unittest import mock

from test_scanner import FakeService

from portscanner import output
from portscanner.cli import main
from portscanner.output import PlainOutput, make_output, printable
from portscanner.scanner import PortResult, ScanReport

EVIL_BANNER = "SSH-2.0\x1b[2J\x1b]0;pwned\x07[link=http://evil.example]clic[/link]"


def sample_report() -> ScanReport:
    report = ScanReport(target="10.0.0.5", ip="10.0.0.5", started_at=0)
    report.add(PortResult(22, "open", service="ssh", banner=EVIL_BANNER))
    report.add(PortResult(53, "open|filtered", service="domain", protocol="udp"))
    report.add(PortResult(23, "closed"))
    report.add(PortResult(25, "filtered"))
    return report


class PrintableTest(unittest.TestCase):
    def test_control_characters_are_escaped(self):
        self.assertEqual(printable("a\x1b[31mb\x07\r\n"), "a\\x1b[31mb\\x07\\x0d\\x0a")

    def test_normal_text_untouched(self):
        self.assertEqual(printable("SSH-2.0-OpenSSH_9.6 é"), "SSH-2.0-OpenSSH_9.6 é")

    def test_unicode_control(self):
        self.assertEqual(printable("x‮y"), "x\\u202ey")  # inversion droite-à-gauche


class PlainOutputTest(unittest.TestCase):
    def test_summary_has_no_escape_sequences(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            PlainOutput().summary([sample_report()], 1.5)
        text = buf.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertIn("\\x1b[2J", text)  # la séquence est visible, pas exécutée
        self.assertIn("1 ouvert(s), 1 open|filtered, 1 fermé(s), 1 filtré(s)", text)


@unittest.skipUnless(output.HAS_RICH, "rich non installé")
class RichOutputTest(unittest.TestCase):
    def render(self, action) -> str:
        from rich.console import Console

        buf = io.StringIO()
        console = Console(file=buf, force_terminal=True, color_system="truecolor", width=120, no_color=False)
        action(output.RichOutput(console, console))
        return buf.getvalue()

    def test_states_are_colored(self):
        text = self.render(lambda out: out.summary([sample_report()], 1.0))
        self.assertIn("\x1b[1;32mopen", text)    # vert gras
        self.assertIn("\x1b[33mopen|filtered", text)  # jaune
        self.assertIn("10.0.0.5", text)

    def test_banner_cannot_inject_terminal_sequences(self):
        text = self.render(lambda out: out.host(sample_report()))
        self.assertNotIn("\x1b[2J", text)  # effacement d'écran neutralisé
        self.assertNotIn("\x1b]0;", text)  # changement de titre du terminal neutralisé
        self.assertIn("\\x1b[2J", text)

    def test_banner_is_not_rich_markup(self):
        text = self.render(lambda out: out.host(sample_report()))
        self.assertIn("[link=http://evil.example]clic[/link]", text)  # affiché tel quel
        self.assertNotIn("\x1b]8;", text)  # aucun hyperlien OSC 8 créé

    def test_live_port_line(self):
        text = self.render(lambda out: out.port_found("10.0.0.5", PortResult(80, "open", banner="[bold]x")))
        self.assertIn("[bold]x", text)

    def test_progress_advances(self):
        def scan(out):
            with out.progress(3, "Scan...") as advance:
                for _ in range(3):
                    advance()

        self.assertIn("3/3", self.render(scan))


class MakeOutputTest(unittest.TestCase):
    def test_no_color_flag(self):
        self.assertIs(type(make_output(color=False)), PlainOutput)

    def test_without_rich(self):
        with mock.patch.object(output, "HAS_RICH", False):
            self.assertIs(type(make_output(color=True)), PlainOutput)

    @unittest.skipUnless(output.HAS_RICH, "rich non installé")
    def test_redirected_output_is_plain(self):
        # Sous unittest, stdout n'est pas un terminal : texte brut, comme dans un fichier
        self.assertIs(type(make_output(color=True)), PlainOutput)

    @unittest.skipUnless(output.HAS_RICH, "rich non installé")
    def test_no_color_env(self):
        with mock.patch.dict("os.environ", {"NO_COLOR": "1", "FORCE_COLOR": ""}), \
             mock.patch("rich.console.Console.is_terminal", new_callable=mock.PropertyMock,
                        return_value=True):
            self.assertIs(type(make_output(color=True)), PlainOutput)


class CliColorTest(unittest.TestCase):
    def test_no_color_option(self):
        service = FakeService()
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                code = main(["127.0.0.1", "-p", str(service.port), "--no-color", "-v"])
        finally:
            service.close()
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b[", buf.getvalue())
        self.assertIn("SSH-2.0-FakeSSH_1.0", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
