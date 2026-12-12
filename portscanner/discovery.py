"""Découverte d'hôtes (ping sweep) : quelles machines sont allumées ?

Deux techniques complémentaires, sans droits administrateur :

- **ICMP** : on appelle la commande système `ping` (envoyer de l'ICMP brut
  demanderait des droits root/admin). Beaucoup de pare-feu (dont celui de
  Windows par défaut) bloquent l'ICMP, d'où la seconde technique.
- **TCP ping** : on tente une connexion sur quelques ports courants. Un port
  ouvert (SYN/ACK) **ou fermé** (RST, « connexion refusée ») prouve que la
  machine existe : seul un silence total (timeout) ne permet pas de conclure.
"""

from __future__ import annotations

import math
import socket
import subprocess
import sys
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed

from .scanner import REFUSED_CODES, resolve

DEFAULT_TCP_PORTS = (80, 443, 22, 445, 3389)
METHODS = ("icmp", "tcp")


def ping_command(ip: str, timeout: float, platform: str | None = None) -> list[str]:
    """Construit la commande `ping` adaptée au système (1 seul paquet)."""
    platform = platform or sys.platform
    seconds = str(max(1, math.ceil(timeout)))
    if platform.startswith("win"):
        return ["ping", "-n", "1", "-w", str(max(1, int(timeout * 1000))), ip]
    if platform == "darwin":
        # Sous macOS, l'IPv6 passe par `ping6` et -t est le délai global en secondes
        return ["ping6" if ":" in ip else "ping", "-c", "1", "-t", seconds, ip]
    return ["ping", "-c", "1", "-W", seconds, ip]


def icmp_ping(ip: str, timeout: float = 1.0) -> bool:
    """True si la machine répond à un ping ICMP.

    On cherche « TTL= » dans la sortie plutôt que de se fier au code de retour :
    sous Windows, « Impossible de joindre l'hôte de destination » (renvoyé par
    un routeur) donne un code 0 alors que la cible n'a jamais répondu.
    « TTL= » n'apparaît que dans une vraie réponse, quelle que soit la langue.
    """
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)  # pas de fenêtre console sous Windows
    try:
        proc = subprocess.run(
            ping_command(ip, timeout),
            capture_output=True,
            timeout=timeout + 2,
            creationflags=flags,
        )
    except (OSError, subprocess.TimeoutExpired):  # `ping` absent ou bloqué
        return False
    output = proc.stdout.decode(errors="replace").lower()
    return proc.returncode == 0 and "ttl=" in output


def tcp_ping(ip: str, ports: Iterable[int] = DEFAULT_TCP_PORTS, timeout: float = 1.0) -> bool:
    """True si un des ports répond, qu'il soit ouvert ou fermé."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    for port in ports:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            try:
                code = sock.connect_ex((ip, port))
            except OSError:
                continue
            if code == 0 or code in REFUSED_CODES:
                return True
    return False


def probe(
    ip: str,
    timeout: float = 1.0,
    methods: Iterable[str] = METHODS,
    tcp_ports: Iterable[int] = DEFAULT_TCP_PORTS,
) -> str | None:
    """Renvoie la méthode qui a détecté l'hôte ("icmp" / "tcp"), ou None s'il semble éteint."""
    for method in methods:
        if method == "icmp" and icmp_ping(ip, timeout):
            return "icmp"
        if method == "tcp" and tcp_ping(ip, tcp_ports, timeout):
            return "tcp"
    return None


def discover(
    targets: Iterable[str],
    threads: int = 64,
    timeout: float = 1.0,
    methods: Iterable[str] = METHODS,
    tcp_ports: Iterable[int] = DEFAULT_TCP_PORTS,
    on_host: Callable[[str, str, str], None] | None = None,
    on_error: Callable[[str, str], None] | None = None,
    on_probe: Callable[[], None] | None = None,
) -> list[str]:
    """Ping sweep parallèle. Renvoie les cibles actives, dans l'ordre d'origine.

    `on_host(cible, ip, méthode)` est appelé dès qu'un hôte actif est trouvé,
    `on_probe()` après chaque hôte testé, actif ou non (barre de progression).
    """
    methods = tuple(methods)
    unknown = set(methods) - set(METHODS)
    if unknown or not methods:
        raise ValueError(f"Méthodes de découverte valides : {', '.join(METHODS)}")
    tcp_ports = tuple(tcp_ports)
    targets = list(targets)

    resolved: dict[str, str] = {}
    for target in targets:
        try:
            resolved[target] = resolve(target)
        except ValueError as exc:
            if on_error:
                on_error(target, str(exc))

    alive: set[str] = set()
    # Chaque ping ICMP lance un processus : on limite le parallélisme.
    with ThreadPoolExecutor(max_workers=max(1, min(threads, 64))) as pool:
        futures = {
            pool.submit(probe, ip, timeout, methods, tcp_ports): (target, ip)
            for target, ip in resolved.items()
        }
        try:
            for future in as_completed(futures):
                target, ip = futures[future]
                method = future.result()
                if method:
                    alive.add(target)
                    if on_host:
                        on_host(target, ip, method)
                if on_probe:
                    on_probe()
        except BaseException:  # arrêt demandé : les hôtes pas encore testés sont abandonnés
            pool.shutdown(wait=False, cancel_futures=True)
            raise

    return [t for t in targets if t in alive]
