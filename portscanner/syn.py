"""Scan SYN (« half-open » / « stealth ») avec Scapy.

Au lieu d'établir une connexion TCP complète (SYN → SYN/ACK → ACK), on
fabrique nous-mêmes le paquet SYN et on lit la réponse brute :

    SYN/ACK  → port ouvert   (on répond aussitôt RST : la connexion n'est jamais établie)
    RST      → port fermé
    ICMP « destination unreachable » (type 3, codes 1, 2, 3, 9, 10, 13) → filtré
    rien     → filtré        (paquet jeté par un pare-feu)

Avantages : plus rapide (un seul aller-retour, envoi en rafale) et
l'application cible ne voit jamais de connexion, donc ne la journalise pas.
Contrainte : forger des paquets bruts exige les droits root/administrateur
(et Npcap sous Windows).
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
import random
import sys
from collections.abc import Callable, Iterable

from .scanner import PortResult, guess_service

# Codes ICMP « destination unreachable » qui signifient « filtré » (comme Nmap)
ICMP_FILTERED_CODES = {1, 2, 3, 9, 10, 13}
BATCH_SIZE = 1024  # ports envoyés par rafale


class SynScanError(RuntimeError):
    """Scan SYN impossible (Scapy absent, droits insuffisants...)."""


def is_admin() -> bool:
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return os.geteuid() == 0


def in_container() -> bool:
    """Vrai sous Docker (fichier /.dockerenv) : il n'y a pas de sudo, il faut --user root."""
    return os.path.exists("/.dockerenv")


def check_requirements() -> None:
    """Vérifie que le scan SYN est possible, avec un message d'erreur utile sinon."""
    try:
        import scapy  # noqa: F401
    except ImportError as exc:
        raise SynScanError(
            "Le scan SYN nécessite Scapy : pip install \"portscanner[syn]\" (ou pip install scapy)"
        ) from exc
    if not is_admin():
        if os.name == "nt":
            hint = "lancez le terminal en tant qu'administrateur (et installez Npcap : https://npcap.com)"
        elif in_container():
            hint = "relancez le conteneur avec --user root (docker run --user root ...)"
        else:
            hint = "relancez avec sudo"
        raise SynScanError(f"Le scan SYN forge des paquets bruts et exige des droits élevés : {hint}.")


def classify(response) -> str:
    """Traduit la réponse Scapy (ou None) à un SYN en état de port."""
    if response is None:
        return "filtered"
    from scapy.layers.inet import ICMP, TCP
    from scapy.layers.inet6 import ICMPv6DestUnreach

    if response.haslayer(TCP):
        flags = int(response[TCP].flags)
        if flags & 0x12 == 0x12:  # SYN + ACK
            return "open"
        if flags & 0x04:  # RST
            return "closed"
    if response.haslayer(ICMP):
        icmp = response[ICMP]
        if icmp.type == 3 and icmp.code in ICMP_FILTERED_CODES:
            return "filtered"
    if response.haslayer(ICMPv6DestUnreach):
        return "filtered"
    return "filtered"


def _use_loopback_socket(ips: list[str]) -> None:
    """Sous Linux, Scapy ne capte pas les réponses sur l'interface loopback
    avec sa socket par défaut : on bascule sur une socket raw L3."""
    if sys.platform.startswith("linux") and any(ipaddress.ip_address(ip).is_loopback for ip in ips):
        from scapy.config import conf
        from scapy.supersocket import L3RawSocket

        conf.L3socket = L3RawSocket


def syn_scan(
    ips: Iterable[str],
    ports: Iterable[int],
    timeout: float = 1.0,
    retries: int = 1,
    on_result: Callable[[str, PortResult], None] | None = None,
) -> None:
    """Scan SYN de `ports` sur chaque IP ; `on_result(ip, résultat)` pour chaque port."""
    check_requirements()
    from scapy.layers.inet import IP, TCP
    from scapy.layers.inet6 import IPv6
    from scapy.sendrecv import send, sr

    ips, ports = list(ips), list(ports)
    _use_loopback_socket(ips)

    for ip in ips:
        layer3 = IPv6 if ":" in ip else IP
        sport = random.randint(40000, 60000)  # port source fixe pour ce lot : réponses faciles à apparier
        for i in range(0, len(ports), BATCH_SIZE):
            batch = ports[i:i + BATCH_SIZE]
            packets = layer3(dst=ip) / TCP(sport=sport, dport=batch, flags="S")
            answered, unanswered = sr(packets, timeout=timeout, retry=retries, verbose=0)

            for sent, received in answered:
                port = sent[TCP].dport
                state = classify(received)
                if state == "open":
                    # On referme poliment la demi-connexion : RST au lieu d'ACK
                    send(layer3(dst=ip) / TCP(sport=sport, dport=port, flags="R",
                                              seq=received[TCP].ack), verbose=0)
                result = PortResult(port, state, service=guess_service(port) if state == "open" else "")
                if on_result:
                    on_result(ip, result)
            for sent in unanswered:
                if on_result:
                    on_result(ip, PortResult(sent[TCP].dport, "filtered"))
