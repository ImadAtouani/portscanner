"""Cœur du scanner : scans TCP connect / UDP multithreadés + récupération de bannières.

Le moteur asyncio équivalent est dans `async_scanner.py`.
"""

from __future__ import annotations

import errno
import ipaddress
import socket
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, as_completed, wait
from dataclasses import asdict, dataclass, field

# Garde-fou : un /16 au maximum (65 534 hôtes) pour éviter les scans démesurés.
MAX_HOSTS = 65534

# Requêtes envoyées pour "provoquer" une bannière sur les services silencieux.
HTTP_PORTS = {80, 8000, 8008, 8080, 8888}
HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"

# Complète la base système (incomplète sous Windows notamment).
COMMON_SERVICES = {
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 8888: "http-alt", 27017: "mongodb",
}

# "Connexion refusée" : ECONNREFUSED (Linux/macOS) et WSAECONNREFUSED (Windows).
REFUSED_CODES = {errno.ECONNREFUSED, 10061}


SCAN_TYPES = ("connect", "syn", "udp")
# Moteurs de concurrence pour les scans connect et UDP (le scan SYN a son propre envoi en rafale).
ENGINES = ("threads", "asyncio")

# Charges utiles UDP : un service UDP ne répond souvent qu'à une requête valide
# de son protocole. Un datagramme vide resterait sans réponse (open|filtered).
UDP_PAYLOADS = {
    # DNS : requête standard pour "version.bind" (classe CHAOS, type TXT)
    53: bytes.fromhex("13370100000100000000000007" "76657273696f6e0462696e640000100003"),
    # NTP : requête client (LI=0, VN=3, Mode=3), 48 octets
    123: b"\x1b" + b"\x00" * 47,
    # NetBIOS : requête de statut de nom "*"
    137: bytes.fromhex("80f00010000100000000000020" + "43" "4b" + "41" * 30 + "0000210001"),
    # SNMP v1 : GetRequest sysDescr.0 avec la communauté "public"
    #   SEQUENCE { version=0, community="public",
    #     GetRequest { id=1, error=0, index=0, [ sysDescr.0 (1.3.6.1.2.1.1.1.0) = NULL ] } }
    161: bytes.fromhex("3029 020100 04067075626c6963 a01c 020400000001 020100 020100"
                       "300e 300c 06082b06010201010100 0500"),
    # SSDP (UPnP) : M-SEARCH
    1900: b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
          b'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n',
}


@dataclass
class PortResult:
    port: int
    state: str  # "open" | "closed" | "filtered" | "open|filtered" (UDP)
    service: str = ""
    banner: str = ""
    protocol: str = "tcp"


@dataclass
class ScanReport:
    """Résultat du scan d'un hôte.

    Seuls les ports ouverts (et open|filtered en UDP) sont conservés ; les
    fermés/filtrés sont simplement comptés, pour que la mémoire reste faible
    même sur un /16 avec 1000 ports.
    """

    target: str
    ip: str
    started_at: float
    duration: float = 0.0
    open_ports: list[PortResult] = field(default_factory=list)
    open_filtered_ports: list[PortResult] = field(default_factory=list)
    closed: int = 0
    filtered: int = 0
    scan_type: str = "connect"

    def add(self, result: PortResult) -> None:
        if result.state == "open":
            self.open_ports.append(result)
            self.open_ports.sort(key=lambda r: r.port)
        elif result.state == "open|filtered":
            self.open_filtered_ports.append(result)
            self.open_filtered_ports.sort(key=lambda r: r.port)
        elif result.state == "closed":
            self.closed += 1
        else:
            self.filtered += 1

    @property
    def interesting_ports(self) -> list[PortResult]:
        """Ports à afficher : ouverts puis open|filtered, triés par numéro."""
        return sorted(self.open_ports + self.open_filtered_ports, key=lambda r: r.port)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "ip": self.ip,
            "scan_type": self.scan_type,
            "started_at": self.started_at,
            "duration": round(self.duration, 3),
            "closed": self.closed,
            "filtered": self.filtered,
            "open_ports": [asdict(r) for r in self.open_ports],
            "open_filtered_ports": [asdict(r) for r in self.open_filtered_ports],
        }


def parse_ports(spec: str) -> list[int]:
    """Transforme "22,80,1000-1010" en liste triée de ports uniques."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    invalid = [p for p in ports if not 1 <= p <= 65535]
    if invalid:
        raise ValueError(f"Ports hors de la plage 1-65535 : {sorted(invalid)[:5]}")
    return sorted(ports)


def guess_service(port: int, protocol: str = "tcp") -> str:
    try:
        return socket.getservbyport(port, protocol)
    except OSError:
        return COMMON_SERVICES.get(port, "unknown") if protocol == "tcp" else "unknown"


def summarize_udp_reply(data: bytes) -> str:
    """Résumé lisible d'une réponse UDP (souvent binaire)."""
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:80])
    # Si la réponse est presque entièrement binaire, on ne montre que sa taille
    printable = sum(c != "." for c in text)
    if printable < len(text) // 2:
        return f"[{len(data)} octets]"
    return text.strip(".").strip()[:80] or f"[{len(data)} octets]"


def udp_scan_port(ip: str, port: int, timeout: float, banner: bool = True) -> PortResult:
    """Sonde un port UDP sans privilèges, avec une socket UDP « connectée ».

    - une réponse UDP                       → open
    - ICMP « port unreachable » renvoyé     → closed
      (l'OS le remonte comme ConnectionRefusedError sous Linux/macOS et
      ConnectionResetError, WSAECONNRESET, sous Windows)
    - aucune réponse avant le timeout       → open|filtered
      (impossible de distinguer un service muet d'un pare-feu qui jette le paquet)
    """
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((ip, port))  # pour UDP : fixe juste la destination
            sock.send(UDP_PAYLOADS.get(port, b"\x00"))
            data = sock.recv(4096)
        except (ConnectionRefusedError, ConnectionResetError):
            return PortResult(port, "closed", protocol="udp")
        except TimeoutError:
            return PortResult(port, "open|filtered", service=guess_service(port, "udp"), protocol="udp")
        except OSError:  # hôte/réseau injoignable, etc.
            return PortResult(port, "filtered", protocol="udp")

    result = PortResult(port, "open", service=guess_service(port, "udp"), protocol="udp")
    if banner:
        result.banner = summarize_udp_reply(data)
    return result


def banner_text(data: bytes) -> str:
    """Première ligne lisible d'une bannière TCP (200 caractères max)."""
    text = data.decode("utf-8", errors="replace").strip()
    return text.splitlines()[0][:200] if text else ""


def grab_banner(sock: socket.socket, port: int, timeout: float) -> str:
    """Lit la bannière éventuelle du service (SSH, FTP, SMTP, HTTP...)."""
    sock.settimeout(timeout)
    try:
        if port in HTTP_PORTS:
            sock.sendall(HTTP_PROBE)
        data = sock.recv(1024)
    except OSError:
        return ""
    return banner_text(data)


def scan_port(ip: str, port: int, timeout: float, banner: bool) -> PortResult:
    """Tente une connexion TCP complète sur un port."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            code = sock.connect_ex((ip, port))
        except OSError:  # inclut TimeoutError, hôte injoignable, etc.
            return PortResult(port, "filtered")

        if code != 0:
            # ECONNREFUSED => fermé ; le reste (timeout, unreachable) => filtré
            state = "closed" if code in REFUSED_CODES else "filtered"
            return PortResult(port, state)

        result = PortResult(port, "open", service=guess_service(port))
        if banner:
            result.banner = grab_banner(sock, port, timeout)
        return result


def resolve(target: str) -> str:
    try:
        return socket.getaddrinfo(target, None)[0][4][0]
    except socket.gaierror as exc:
        raise ValueError(f"Impossible de résoudre l'hôte '{target}'") from exc


def expand_targets(spec: str, max_hosts: int = MAX_HOSTS) -> list[str]:
    """Transforme "10.0.0.1,192.168.1.0/30,example.com" en liste de cibles.

    - une notation CIDR est développée en adresses d'hôtes
      (sans l'adresse réseau ni le broadcast, sauf pour /31, /32, /127, /128) ;
    - une IP ou un nom d'hôte est gardé tel quel (résolu plus tard).
    """
    targets: list[str] = []
    seen: set[str] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            try:
                net = ipaddress.ip_network(part, strict=False)
            except ValueError as exc:
                raise ValueError(f"Notation CIDR invalide : '{part}'") from exc
            if net.num_addresses > max_hosts + 2:
                raise ValueError(
                    f"Le réseau {net} contient {net.num_addresses} adresses "
                    f"(maximum autorisé : {max_hosts})."
                )
            hosts = list(net.hosts()) or [net.network_address]  # /32 et /128
            candidates = [str(h) for h in hosts]
        else:
            candidates = [part]
        for c in candidates:
            if c not in seen:
                seen.add(c)
                targets.append(c)
        if len(targets) > max_hosts:
            raise ValueError(f"Trop de cibles ({len(targets)}, maximum : {max_hosts}).")
    if not targets:
        raise ValueError("Aucune cible fournie.")
    return targets


def _bounded_map(pool: ThreadPoolExecutor, fn, jobs: Iterator[tuple], limit: int):
    """Comme pool.map, mais sans soumettre toutes les tâches d'un coup.

    Avec 254 hôtes x 65535 ports, soumettre 16 millions de futures saturerait
    la mémoire : on garde au plus `limit` tâches en vol et on renvoie
    (arguments, résultat) au fur et à mesure.
    """
    in_flight: dict[Future, tuple] = {}
    for args in jobs:
        in_flight[pool.submit(fn, *args)] = args
        if len(in_flight) >= limit:
            done, _ = wait(in_flight, return_when=FIRST_COMPLETED)
            for fut in done:
                yield in_flight.pop(fut), fut.result()
    for fut in as_completed(list(in_flight)):
        yield in_flight.pop(fut), fut.result()


def scan_many(
    targets: Iterable[str],
    ports: Iterable[int],
    threads: int = 100,
    timeout: float = 1.0,
    banner: bool = True,
    on_result: Callable[[ScanReport, PortResult], None] | None = None,
    on_error: Callable[[str, str], None] | None = None,
    scan_type: str = "connect",
    engine: str = "threads",
) -> list[ScanReport]:
    """Scanne plusieurs hôtes avec un seul pool de threads (ou une seule boucle asyncio).

    `scan_type` : "connect" (TCP complet), "udp", ou "syn" (Scapy, droits admin).
    `engine` : "threads" (`threads` = nombre de threads) ou "asyncio"
    (`threads` = nombre de connexions simultanées).
    Les hôtes impossibles à résoudre sont ignorés (signalés via `on_error`).
    """
    if scan_type not in SCAN_TYPES:
        raise ValueError(f"Type de scan inconnu : {scan_type} (valides : {', '.join(SCAN_TYPES)})")
    if engine not in ENGINES:
        raise ValueError(f"Moteur inconnu : {engine} (valides : {', '.join(ENGINES)})")
    ports = list(ports)
    reports: dict[str, ScanReport] = {}
    for target in targets:
        try:
            ip = resolve(target)
        except ValueError as exc:
            if on_error:
                on_error(target, str(exc))
            continue
        reports.setdefault(
            ip, ScanReport(target=target, ip=ip, started_at=time.time(), scan_type=scan_type)
        )

    def record(ip: str, res: PortResult) -> None:
        report = reports[ip]
        report.add(res)
        if on_result:
            on_result(report, res)

    start = time.perf_counter()
    if scan_type == "syn":
        # Import tardif : Scapy est une dépendance optionnelle
        from .syn import syn_scan

        syn_scan(list(reports), ports, timeout=timeout, on_result=record)
    elif engine == "asyncio":
        import asyncio

        from .async_scanner import run_scan

        asyncio.run(run_scan(list(reports), ports, concurrency=threads, timeout=timeout,
                             banner=banner, scan_type=scan_type, on_result=record))
    else:
        worker = udp_scan_port if scan_type == "udp" else scan_port
        jobs = ((ip, p, timeout, banner) for ip in reports for p in ports)
        with ThreadPoolExecutor(max_workers=threads) as pool:
            try:
                for (ip, *_), res in _bounded_map(pool, worker, jobs, limit=threads * 4):
                    record(ip, res)
            except BaseException:
                # Ctrl+C, ou arrêt demandé par l'application (exception levée dans on_result) :
                # on abandonne les tests en attente au lieu de les laisser tous s'exécuter.
                pool.shutdown(wait=False, cancel_futures=True)
                raise

    duration = time.perf_counter() - start
    for report in reports.values():
        report.duration = duration
    return list(reports.values())


def scan(
    target: str,
    ports: Iterable[int],
    threads: int = 100,
    timeout: float = 1.0,
    banner: bool = True,
    on_result: Callable[[PortResult], None] | None = None,
    scan_type: str = "connect",
    engine: str = "threads",
) -> ScanReport:
    """Scanne `ports` sur un seul hôte `target` et renvoie son rapport."""
    resolve(target)  # lève ValueError si l'hôte est introuvable
    callback = (lambda _report, res: on_result(res)) if on_result else None
    return scan_many([target], ports, threads, timeout, banner, on_result=callback,
                     scan_type=scan_type, engine=engine)[0]
