"""Moteur asyncio : scans connect et UDP dans une seule boucle d'événements.

Avec des threads, chaque connexion en attente occupe un thread du système
(pile mémoire, ordonnancement par l'OS). Avec asyncio, une connexion en
attente n'est qu'un objet Python enregistré auprès de la boucle d'événements :
un seul thread surveille des milliers de sockets à la fois.

La concurrence est bornée par un nombre fixe de « workers » (coroutines) qui
consomment un même générateur de tâches : comme pour la file bornée du moteur
à threads, la mémoire reste constante même pour 16 millions de tests.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable, Iterable

from .scanner import (
    HTTP_PORTS,
    HTTP_PROBE,
    REFUSED_CODES,
    UDP_PAYLOADS,
    PortResult,
    banner_text,
    guess_service,
    summarize_udp_reply,
)

# asyncio.TimeoutError n'est un alias de TimeoutError qu'à partir de Python 3.11.
TIMEOUTS = (asyncio.TimeoutError, TimeoutError)
FD_MARGIN = 64  # descripteurs gardés pour le reste du programme (stdout, fichiers...)


def max_concurrency(requested: int) -> int:
    """Nombre de connexions simultanées réellement possible.

    Sous Linux/macOS, chaque socket consomme un descripteur de fichier et la
    limite par défaut (`ulimit -n`) est souvent de 256 ou 1024. On tente de
    relever la limite « soft » jusqu'à la limite « hard » ; si ce n'est pas
    assez, on réduit la concurrence plutôt que de transformer des erreurs
    EMFILE (« too many open files ») en faux ports filtrés.
    """
    try:
        import resource
    except ImportError:  # Windows : pas de limite de ce type
        return requested
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    needed = requested + FD_MARGIN
    if soft != resource.RLIM_INFINITY and soft < needed:
        target = needed if hard == resource.RLIM_INFINITY else min(needed, hard)
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
            soft = target
        except (ValueError, OSError):  # macOS refuse parfois au-delà de OPEN_MAX
            pass
    if soft == resource.RLIM_INFINITY:
        return requested
    return max(1, min(requested, soft - FD_MARGIN))


def _is_refused(exc: OSError) -> bool:
    return isinstance(exc, ConnectionRefusedError) or exc.errno in REFUSED_CODES


# Windows (boucle Proactor) remonte l'ICMP « port unreachable » en OSError
# avec winerror ERROR_PORT_UNREACHABLE, et non en ConnectionResetError.
ERROR_PORT_UNREACHABLE = 1234


def _udp_port_closed(exc: BaseException) -> bool:
    return isinstance(exc, (ConnectionRefusedError, ConnectionResetError)) or (
        getattr(exc, "winerror", None) == ERROR_PORT_UNREACHABLE
    )


async def async_scan_port(ip: str, port: int, timeout: float, banner: bool = True) -> PortResult:
    """Équivalent asynchrone de `scanner.scan_port` (connexion TCP complète)."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except TIMEOUTS:
        return PortResult(port, "filtered")
    except OSError as exc:
        return PortResult(port, "closed" if _is_refused(exc) else "filtered")

    result = PortResult(port, "open", service=guess_service(port))
    try:
        if banner:
            if port in HTTP_PORTS:
                writer.write(HTTP_PROBE)
                await asyncio.wait_for(writer.drain(), timeout)
            result.banner = banner_text(await asyncio.wait_for(reader.read(1024), timeout))
    except (OSError, *TIMEOUTS):
        pass  # service muet ou connexion coupée : le port reste ouvert, sans bannière
    finally:
        writer.close()
        with contextlib.suppress(OSError, *TIMEOUTS):
            await asyncio.wait_for(writer.wait_closed(), timeout)
    return result


class _UDPProbe(asyncio.DatagramProtocol):
    """Attend la première réponse (datagramme ou erreur ICMP remontée par l'OS)."""

    def __init__(self) -> None:
        self.answer: asyncio.Future = asyncio.get_running_loop().create_future()

    def _settle(self, kind: str, value) -> None:
        if not self.answer.done():
            self.answer.set_result((kind, value))

    def datagram_received(self, data: bytes, addr) -> None:
        self._settle("data", data)

    def error_received(self, exc: Exception) -> None:
        self._settle("error", exc)

    def connection_lost(self, exc: Exception | None) -> None:
        self._settle("error", exc or ConnectionError("socket fermée"))


async def async_udp_scan_port(ip: str, port: int, timeout: float, banner: bool = True) -> PortResult:
    """Équivalent asynchrone de `scanner.udp_scan_port` (mêmes règles d'interprétation)."""
    loop = asyncio.get_running_loop()
    try:
        # remote_addr => socket UDP « connectée » : l'OS remonte l'ICMP port unreachable
        transport, probe = await loop.create_datagram_endpoint(_UDPProbe, remote_addr=(ip, port))
    except OSError:
        return PortResult(port, "filtered", protocol="udp")
    try:
        transport.sendto(UDP_PAYLOADS.get(port, b"\x00"))
        kind, value = await asyncio.wait_for(probe.answer, timeout)
    except TIMEOUTS:
        return PortResult(port, "open|filtered", service=guess_service(port, "udp"), protocol="udp")
    finally:
        transport.close()

    if kind == "error":
        return PortResult(port, "closed" if _udp_port_closed(value) else "filtered", protocol="udp")
    result = PortResult(port, "open", service=guess_service(port, "udp"), protocol="udp")
    if banner:
        result.banner = summarize_udp_reply(value)
    return result


async def run_scan(
    ips: Iterable[str],
    ports: Iterable[int],
    concurrency: int = 500,
    timeout: float = 1.0,
    banner: bool = True,
    scan_type: str = "connect",
    on_result: Callable[[str, PortResult], None] | None = None,
) -> None:
    """Scanne chaque couple (ip, port) avec au plus `concurrency` sondes simultanées."""
    if scan_type not in ("connect", "udp"):
        raise ValueError(f"Le moteur asyncio gère les scans connect et udp, pas '{scan_type}'")
    ips, ports = list(ips), list(ports)
    total = len(ips) * len(ports)
    if total == 0:
        return
    probe = async_udp_scan_port if scan_type == "udp" else async_scan_port
    jobs = ((ip, port) for ip in ips for port in ports)  # générateur partagé, jamais matérialisé

    async def worker() -> None:
        # Pas d'await pendant next(jobs) : un seul worker avance le générateur à la fois.
        for ip, port in jobs:
            result = await probe(ip, port, timeout, banner)
            if on_result:
                on_result(ip, result)

    workers = min(max_concurrency(max(1, concurrency)), total)
    await asyncio.gather(*(worker() for _ in range(workers)))
