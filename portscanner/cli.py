"""Interface en ligne de commande du scanner."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import ScanReport, parse_ports, scan

TOP_PORTS = "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080"

DISCLAIMER = (
    "⚠  N'utilisez cet outil que sur des systèmes dont vous êtes propriétaire "
    "ou pour lesquels vous avez une autorisation écrite."
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="portscanner",
        description="Scanner de ports TCP multithreadé avec récupération de bannières.",
    )
    p.add_argument("target", help="Hôte ou adresse IP à scanner (ex : 127.0.0.1)")
    p.add_argument("-p", "--ports", default=TOP_PORTS,
                   help="Ports à scanner : '22,80,443' ou '1-1024' (défaut : top 20)")
    p.add_argument("-t", "--threads", type=int, default=100, help="Nombre de threads (défaut : 100)")
    p.add_argument("--timeout", type=float, default=1.0, help="Timeout par port en secondes (défaut : 1.0)")
    p.add_argument("--no-banner", action="store_true", help="Ne pas récupérer les bannières")
    p.add_argument("-o", "--output", type=Path, help="Fichier d'export (.json ou .csv)")
    p.add_argument("-v", "--verbose", action="store_true", help="Afficher les ports ouverts en temps réel")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def print_report(report: ScanReport) -> None:
    print(f"\nRésultats pour {report.target} ({report.ip}) — {report.duration:.2f}s\n")
    if not report.open_ports:
        print("Aucun port ouvert trouvé.")
        return
    print(f"{'PORT':<8}{'ÉTAT':<8}{'SERVICE':<14}BANNIÈRE")
    print("-" * 60)
    for r in report.open_ports:
        print(f"{r.port:<8}{r.state:<8}{r.service:<14}{r.banner}")
    closed = sum(1 for r in report.results if r.state == "closed")
    filtered = sum(1 for r in report.results if r.state == "filtered")
    print(f"\n{len(report.open_ports)} ouvert(s), {closed} fermé(s), {filtered} filtré(s)")


def export(report: ScanReport, path: Path) -> None:
    suffix = path.suffix.lower()
    if suffix == ".json":
        path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    elif suffix == ".csv":
        with path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["target", "ip", "port", "state", "service", "banner"])
            for r in report.open_ports:
                writer.writerow([report.target, report.ip, r.port, r.state, r.service, r.banner])
    else:
        raise ValueError("Format d'export non supporté (utilisez .json ou .csv)")
    print(f"Rapport exporté vers {path}")


def safe_console() -> None:
    """Évite un crash si la console ne sait pas afficher un caractère (ex : cp1252 sous Windows).

    Les bannières viennent du réseau et peuvent contenir n'importe quoi :
    les caractères non affichables sont remplacés par '?' au lieu de planter.
    """
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")


def main(argv: list[str] | None = None) -> int:
    safe_console()
    args = build_parser().parse_args(argv)
    print(DISCLAIMER)

    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2

    def live(result):
        if args.verbose and result.state == "open":
            print(f"[+] {result.port}/tcp ouvert {result.banner}")

    print(f"Scan de {len(ports)} port(s) sur {args.target} avec {args.threads} threads...")
    try:
        report = scan(args.target, ports, threads=args.threads, timeout=args.timeout,
                      banner=not args.no_banner, on_result=live)
    except ValueError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nScan interrompu.", file=sys.stderr)
        return 130

    print_report(report)
    if args.output:
        try:
            export(report, args.output)
        except ValueError as exc:
            print(f"Erreur : {exc}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
