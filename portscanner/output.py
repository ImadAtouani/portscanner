"""Affichage console : couleurs, tableaux et barre de progression avec `rich`, texte brut sinon.

`rich` est une dépendance optionnelle (`pip install "portscanner[color]"`). Sans elle,
avec `--no-color`, avec la variable NO_COLOR ou quand la sortie est redirigée vers
un fichier, le scanner affiche le même contenu en texte brut.

Sécurité : bannières et noms d'hôtes viennent du réseau. Ils ne sont jamais
interprétés comme du balisage rich (`[link=...]`) et leurs caractères de contrôle
sont neutralisés : une bannière contenant des séquences d'échappement ANSI
pourrait sinon effacer l'écran, déplacer le curseur ou réécrire des lignes
déjà affichées dans le terminal de l'auditeur.
"""

from __future__ import annotations

import ipaddress
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from .scanner import PortResult, ScanReport

try:
    from rich.console import Console
    from rich.progress import (
        BarColumn,
        MofNCompleteColumn,
        Progress,
        SpinnerColumn,
        TextColumn,
        TimeElapsedColumn,
        TimeRemainingColumn,
    )
    from rich.table import Table
    from rich.text import Text

    HAS_RICH = True
except ImportError:  # dépendance optionnelle absente : affichage texte brut
    HAS_RICH = False

STATE_STYLES = {"open": "bold green", "open|filtered": "yellow", "closed": "red", "filtered": "dim"}
FoundHost = tuple[str, str, str]  # (cible, ip, méthode)


def printable(text: str) -> str:
    """Rend visibles les caractères de contrôle (ESC, BEL, CR...) au lieu de les envoyer au terminal."""
    out = []
    for char in text:
        if char.isprintable():
            out.append(char)
        else:
            code = ord(char)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
    return "".join(out)


def sort_key(ip: str):
    """Tri numérique des IP (10.0.0.2 avant 10.0.0.10)."""
    try:
        addr = ipaddress.ip_address(ip)
        return (addr.version, int(addr))
    except ValueError:
        return (99, 0)


def host_label(target: str, ip: str) -> str:
    return printable(ip if target == ip else f"{target} ({ip})")


def totals(reports: list[ScanReport]) -> dict[str, int]:
    return {
        "hosts": len(reports),
        "hosts_up": sum(1 for r in reports if r.interesting_ports),
        "open": sum(len(r.open_ports) for r in reports),
        "open_filtered": sum(len(r.open_filtered_ports) for r in reports),
        "closed": sum(r.closed for r in reports),
        "filtered": sum(r.filtered for r in reports),
    }


OPEN_FILTERED_NOTE = "open|filtered : aucune réponse UDP — service muet ou paquet bloqué par un pare-feu."


class PlainOutput:
    """Sortie texte, sans couleur ni dépendance."""

    color = False

    def disclaimer(self, text: str) -> None:
        print(text)

    def info(self, text: str) -> None:
        print(text)

    def error(self, text: str) -> None:
        print(f"Erreur : {text}", file=sys.stderr)

    def warning(self, text: str) -> None:
        print(f"[!] {text}", file=sys.stderr)

    def port_found(self, ip: str, result: PortResult) -> None:
        print(f"[+] {ip}:{result.port}/{result.protocol} ouvert {printable(result.banner)}")

    def host_found(self, ip: str, method: str) -> None:
        print(f"[+] {ip} actif ({method})")

    def host(self, report: ScanReport) -> None:
        print(f"\n── {host_label(report.target, report.ip)}")
        print(f"{'PORT':<10}{'ÉTAT':<15}{'SERVICE':<14}BANNIÈRE")
        for r in report.interesting_ports:
            print(f"{f'{r.port}/{r.protocol}':<10}{r.state:<15}{r.service:<14}{printable(r.banner)}")

    def summary(self, reports: list[ScanReport], duration: float) -> None:
        for report in sorted((r for r in reports if r.interesting_ports), key=lambda r: sort_key(r.ip)):
            self.host(report)
        t = totals(reports)
        if not t["hosts_up"]:
            print("\nAucun port ouvert trouvé.")
        extra = f"{t['open_filtered']} open|filtered, " if t["open_filtered"] else ""
        print(
            f"\n{t['hosts']} hôte(s) scanné(s), {t['hosts_up']} avec des ports ouverts — "
            f"{t['open']} ouvert(s), {extra}{t['closed']} fermé(s), {t['filtered']} filtré(s) "
            f"en {duration:.2f}s"
        )
        if t["open_filtered"]:
            print(f"ℹ  {OPEN_FILTERED_NOTE}")

    def hosts_up(self, found: list[FoundHost]) -> None:
        if not found:
            return
        print(f"\n{'HÔTE':<40}MÉTHODE")
        for target, ip, method in sorted(found, key=lambda f: sort_key(f[1])):
            print(f"{host_label(target, ip):<40}{method}")

    @contextmanager
    def status(self, text: str) -> Iterator[None]:
        print(text)
        yield

    @contextmanager
    def progress(self, total: int, text: str) -> Iterator[Callable[[], None]]:
        print(text)
        yield lambda: None


class RichOutput(PlainOutput):
    """Sortie colorée : tableaux par hôte, états colorés, barre de progression."""

    color = True

    def __init__(self, console: Console | None = None, err_console: Console | None = None) -> None:
        self.console = console or Console(highlight=False)
        self.err = err_console or Console(stderr=True, highlight=False)

    def _print(self, *parts: tuple[str, str] | str, err: bool = False) -> None:
        # Text.assemble : le texte n'est jamais interprété comme du balisage rich
        (self.err if err else self.console).print(Text.assemble(*parts))

    def disclaimer(self, text: str) -> None:
        self._print((text, "bold yellow"))

    def info(self, text: str) -> None:
        self._print((text, "cyan"))

    def error(self, text: str) -> None:
        self._print(("Erreur : ", "bold red"), printable(text), err=True)

    def warning(self, text: str) -> None:
        self._print(("[!] ", "yellow"), printable(text), err=True)

    def port_found(self, ip: str, result: PortResult) -> None:
        self._print(("[+] ", "bold green"), f"{ip}:", (f"{result.port}/{result.protocol}", "bold"),
                    " ouvert ", (printable(result.banner), "cyan"))

    def host_found(self, ip: str, method: str) -> None:
        self._print(("[+] ", "bold green"), (ip, "bold"), f" actif ({method})")

    def host(self, report: ScanReport) -> None:
        table = Table(title=Text(host_label(report.target, report.ip), style="bold magenta"),
                      title_justify="left", header_style="bold", box=None, pad_edge=False)
        table.add_column("PORT", style="bold", no_wrap=True)
        table.add_column("ÉTAT", no_wrap=True)
        table.add_column("SERVICE", style="blue", no_wrap=True)
        table.add_column("BANNIÈRE", style="cyan", overflow="fold")
        for r in report.interesting_ports:
            table.add_row(f"{r.port}/{r.protocol}", Text(r.state, style=STATE_STYLES.get(r.state, "")),
                          Text(r.service), Text(printable(r.banner)))
        self.console.print()
        self.console.print(table)

    def summary(self, reports: list[ScanReport], duration: float) -> None:
        for report in sorted((r for r in reports if r.interesting_ports), key=lambda r: sort_key(r.ip)):
            self.host(report)
        t = totals(reports)
        self.console.print()
        if not t["hosts_up"]:
            self._print(("Aucun port ouvert trouvé.", "yellow"))
        parts: list[tuple[str, str] | str] = [
            (f"{t['hosts']}", "bold"), " hôte(s) scanné(s), ", (f"{t['hosts_up']}", "bold"),
            " avec des ports ouverts — ", (f"{t['open']} ouvert(s)", "bold green"), ", ",
        ]
        if t["open_filtered"]:
            parts += [(f"{t['open_filtered']} open|filtered", "yellow"), ", "]
        parts += [(f"{t['closed']} fermé(s)", "red"), ", ", (f"{t['filtered']} filtré(s)", "dim"),
                  f" en {duration:.2f}s"]
        self._print(*parts)
        if t["open_filtered"]:
            self._print(("ℹ  ", "yellow"), (OPEN_FILTERED_NOTE, "dim"))

    def hosts_up(self, found: list[FoundHost]) -> None:
        if not found:
            return
        table = Table(header_style="bold", box=None, pad_edge=False)
        table.add_column("HÔTE", style="bold green")
        table.add_column("MÉTHODE", style="cyan")
        for target, ip, method in sorted(found, key=lambda f: sort_key(f[1])):
            table.add_row(Text(host_label(target, ip)), Text(method))
        self.console.print()
        self.console.print(table)

    @contextmanager
    def status(self, text: str) -> Iterator[None]:
        if not self.console.is_terminal:
            self.info(text)
            yield
            return
        with self.console.status(Text(text, style="cyan")):
            yield

    @contextmanager
    def progress(self, total: int, text: str) -> Iterator[Callable[[], None]]:
        self.info(text)
        if not self.console.is_terminal:  # sortie redirigée : pas de barre animée
            yield lambda: None
            return
        progress = Progress(
            SpinnerColumn(), TextColumn("[cyan]Scan"), BarColumn(), MofNCompleteColumn(),
            TextColumn("•"), TimeElapsedColumn(), TextColumn("• reste"), TimeRemainingColumn(),
            console=self.console, transient=True,  # la barre disparaît à la fin du scan
        )
        with progress:
            task = progress.add_task("scan", total=total)
            yield lambda: progress.advance(task)


def make_output(color: bool = True) -> PlainOutput:
    """Sortie rich si elle est demandée, installée et utile (terminal sans NO_COLOR)."""
    if not (color and HAS_RICH):
        return PlainOutput()
    console = Console(highlight=False)
    if console.no_color or not console.is_terminal:
        return PlainOutput()  # redirection vers un fichier, NO_COLOR : texte brut identique à avant
    return RichOutput(console)
