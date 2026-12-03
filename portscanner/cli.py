"""Interface en ligne de commande du scanner."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import sys
import time
from pathlib import Path

from . import __version__
from .discovery import METHODS, discover
from .scanner import ENGINES, SCAN_TYPES, PortResult, ScanReport, expand_targets, parse_ports, scan_many

TOP_PORTS = "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080"
TOP_UDP_PORTS = "53,67,68,69,123,137,138,161,162,500,514,520,1900,4500,5353"
# Concurrence par défaut : un thread coûte bien plus cher qu'une coroutine asyncio.
DEFAULT_CONCURRENCY = {"threads": 100, "asyncio": 500}

DISCLAIMER = (
    "⚠  N'utilisez cet outil que sur des systèmes dont vous êtes propriétaire "
    "ou pour lesquels vous avez une autorisation écrite."
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="portscanner",
        description="Scanner de ports TCP/UDP (threads ou asyncio) avec récupération de bannières.",
    )
    p.add_argument(
        "target",
        help="Cible(s) : hôte, IP, réseau CIDR (ex : 192.168.1.0/24) "
             "ou liste séparée par des virgules",
    )
    p.add_argument("-s", "--scan-type", choices=SCAN_TYPES, default="connect",
                   help="connect : TCP complet (défaut) ; syn : half-open avec Scapy "
                        "(droits admin) ; udp : sondes UDP")
    p.add_argument("-p", "--ports", default=None,
                   help="Ports à scanner : '22,80,443' ou '1-1024' "
                        "(défaut : top 20 TCP, ou top 15 UDP avec -s udp)")
    p.add_argument("-e", "--engine", choices=ENGINES, default="threads",
                   help="Moteur de concurrence des scans connect/udp : threads (défaut) ou asyncio")
    p.add_argument("-t", "--threads", type=int, default=None,
                   help="Concurrence : nombre de threads, ou de connexions simultanées avec "
                        "--engine asyncio (défaut : 100 threads / 500 en asyncio)")
    p.add_argument("--timeout", type=float, default=1.0, help="Timeout par port en secondes (défaut : 1.0)")
    p.add_argument("--no-banner", action="store_true", help="Ne pas récupérer les bannières")
    p.add_argument("-o", "--output", type=Path, help="Fichier d'export (.json ou .csv)")
    p.add_argument("-v", "--verbose", action="store_true", help="Afficher les ports ouverts en temps réel")

    d = p.add_argument_group("découverte d'hôtes (ping sweep)")
    d.add_argument("-d", "--discover", action="store_true",
                   help="Détecter d'abord les hôtes actifs et ne scanner que ceux-là")
    d.add_argument("--ping-only", action="store_true",
                   help="Lister les hôtes actifs sans scanner leurs ports")
    d.add_argument("--discover-method", default="icmp,tcp",
                   help="Méthodes, dans l'ordre d'essai : icmp, tcp ou icmp,tcp (défaut)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def print_host(report: ScanReport) -> None:
    name = report.ip if report.target == report.ip else f"{report.target} ({report.ip})"
    print(f"\n── {name}")
    print(f"{'PORT':<10}{'ÉTAT':<15}{'SERVICE':<14}BANNIÈRE")
    for r in report.interesting_ports:
        print(f"{f'{r.port}/{r.protocol}':<10}{r.state:<15}{r.service:<14}{r.banner}")


def print_summary(reports: list[ScanReport], duration: float) -> None:
    up = [r for r in reports if r.interesting_ports]
    for report in sorted(up, key=lambda r: _sort_key(r.ip)):
        print_host(report)
    if not up:
        print("\nAucun port ouvert trouvé.")
    total_open = sum(len(r.open_ports) for r in reports)
    open_filtered = sum(len(r.open_filtered_ports) for r in reports)
    closed = sum(r.closed for r in reports)
    filtered = sum(r.filtered for r in reports)
    extra = f"{open_filtered} open|filtered, " if open_filtered else ""
    print(
        f"\n{len(reports)} hôte(s) scanné(s), {len(up)} avec des ports ouverts — "
        f"{total_open} ouvert(s), {extra}{closed} fermé(s), {filtered} filtré(s) en {duration:.2f}s"
    )
    if open_filtered:
        print("ℹ  open|filtered : aucune réponse UDP — service muet ou paquet bloqué par un pare-feu.")


def _sort_key(ip: str):
    """Tri numérique des IP (10.0.0.2 avant 10.0.0.10)."""
    try:
        addr = ipaddress.ip_address(ip)
        return (addr.version, int(addr))
    except ValueError:
        return (99, 0)


FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value) -> str | int:
    """Neutralise l'injection de formules dans les tableurs (CSV injection).

    Les bannières et noms d'hôtes viennent du réseau : une cible malveillante peut
    renvoyer « =HYPERLINK(...) » qu'Excel/LibreOffice exécuterait comme une
    formule à l'ouverture du CSV. On préfixe ces cellules d'une apostrophe.
    """
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


def export(reports: ScanReport | list[ScanReport], path: Path) -> None:
    if isinstance(reports, ScanReport):
        reports = [reports]
    suffix = path.suffix.lower()
    if suffix == ".json":
        data = {
            "tool": f"portscanner {__version__}",
            "hosts_scanned": len(reports),
            "hosts": [r.to_dict() for r in sorted(reports, key=lambda r: _sort_key(r.ip))],
        }
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    elif suffix == ".csv":
        with path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["target", "ip", "port", "protocol", "state", "service", "banner"])
            for report in sorted(reports, key=lambda r: _sort_key(r.ip)):
                for r in report.interesting_ports:
                    writer.writerow([csv_safe(v) for v in (report.target, report.ip, r.port, r.protocol,
                                                           r.state, r.service, r.banner)])
    else:
        raise ValueError("Format d'export non supporté (utilisez .json ou .csv)")
    print(f"Rapport exporté vers {path}")


def print_hosts_up(found: list[tuple[str, str, str]]) -> None:
    if not found:
        return
    print(f"\n{'HÔTE':<40}MÉTHODE")
    for target, ip, method in sorted(found, key=lambda f: _sort_key(f[1])):
        name = ip if target == ip else f"{target} ({ip})"
        print(f"{name:<40}{method}")


def export_hosts_up(found: list[tuple[str, str, str]], path: Path) -> None:
    rows = sorted(found, key=lambda f: _sort_key(f[1]))
    suffix = path.suffix.lower()
    if suffix == ".json":
        data = {
            "tool": f"portscanner {__version__}",
            "hosts_up": [{"target": t, "ip": ip, "method": m} for t, ip, m in rows],
        }
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    elif suffix == ".csv":
        with path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["target", "ip", "method"])
            writer.writerows([csv_safe(v) for v in row] for row in rows)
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

    default_ports = TOP_UDP_PORTS if args.scan_type == "udp" else TOP_PORTS
    threads = args.threads if args.threads is not None else DEFAULT_CONCURRENCY[args.engine]
    try:
        if threads < 1:
            raise ValueError("-t/--threads doit être au moins 1")
        if args.engine == "asyncio" and args.scan_type == "syn":
            raise ValueError("le scan SYN a son propre envoi en rafale : --engine ne s'applique "
                             "qu'aux scans connect et udp")
        ports = parse_ports(args.ports or default_ports)
        targets = expand_targets(args.target)
        methods = [m.strip() for m in args.discover_method.split(",") if m.strip()]
        if not methods or set(methods) - set(METHODS):
            raise ValueError(f"--discover-method accepte : {', '.join(METHODS)}")
        if args.scan_type == "syn" and not args.ping_only:
            from .syn import check_requirements

            check_requirements()  # échoue tout de suite si Scapy ou les droits manquent
    except (ValueError, RuntimeError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2

    def live(report: ScanReport, result: PortResult) -> None:
        if args.verbose and result.state == "open":
            print(f"[+] {report.ip}:{result.port}/{result.protocol} ouvert {result.banner}")

    def on_error(target: str, message: str) -> None:
        print(f"[!] {message} — cible ignorée", file=sys.stderr)

    if args.discover or args.ping_only:
        found: list[tuple[str, str, str]] = []

        def on_host(target: str, ip: str, method: str) -> None:
            found.append((target, ip, method))
            if args.verbose:
                print(f"[+] {ip} actif ({method})")

        print(f"Découverte d'hôtes sur {len(targets)} cible(s) via {'+'.join(methods)}...")
        start = time.perf_counter()
        try:
            targets = discover(targets, threads=threads, timeout=args.timeout,
                               methods=methods, on_host=on_host, on_error=on_error)
        except ValueError as exc:
            print(f"Erreur : {exc}", file=sys.stderr)
            return 2
        except KeyboardInterrupt:
            print("\nScan interrompu.", file=sys.stderr)
            return 130
        print(f"{len(targets)} hôte(s) actif(s) trouvé(s) en {time.perf_counter() - start:.2f}s")

        if args.ping_only:
            print_hosts_up(found)
            if args.output:
                try:
                    export_hosts_up(found, args.output)
                except ValueError as exc:
                    print(f"Erreur : {exc}", file=sys.stderr)
                    return 2
            return 0
        if not targets:
            print("Aucun hôte actif : rien à scanner.")
            return 0

    if args.scan_type == "syn":
        how = "via Scapy (SYN)"
    elif args.engine == "asyncio":
        from .async_scanner import max_concurrency

        effective = max_concurrency(threads)
        how = f"avec asyncio ({effective} connexions simultanées)"
        if effective < threads:
            how += f" — réduit depuis {threads} à cause de la limite de fichiers ouverts (ulimit -n)"
    else:
        how = f"avec {threads} threads"
    print(
        f"Scan {args.scan_type.upper()} de {len(ports)} port(s) sur {len(targets)} cible(s) "
        f"(jusqu'à {len(ports) * len(targets)} tests) {how}..."
    )
    start = time.perf_counter()
    try:
        reports = scan_many(targets, ports, threads=threads, timeout=args.timeout,
                            banner=not args.no_banner, on_result=live, on_error=on_error,
                            scan_type=args.scan_type, engine=args.engine)
    except RuntimeError as exc:  # SynScanError, erreurs Scapy
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nScan interrompu.", file=sys.stderr)
        return 130

    if not reports:
        print("Erreur : aucune cible n'a pu être résolue.", file=sys.stderr)
        return 2

    print_summary(reports, time.perf_counter() - start)
    if args.output:
        try:
            export(reports, args.output)
        except ValueError as exc:
            print(f"Erreur : {exc}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
