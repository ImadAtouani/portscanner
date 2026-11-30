"""Cœur du scanner : scan TCP connect multithreadé + récupération de bannières."""

from __future__ import annotations

import errno
import socket
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field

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


@dataclass
class PortResult:
    port: int
    state: str  # "open" | "closed" | "filtered"
    service: str = ""
    banner: str = ""


@dataclass
class ScanReport:
    target: str
    ip: str
    started_at: float
    duration: float = 0.0
    results: list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return sorted((r for r in self.results if r.state == "open"), key=lambda r: r.port)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "ip": self.ip,
            "started_at": self.started_at,
            "duration": round(self.duration, 3),
            "open_ports": [asdict(r) for r in self.open_ports],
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


def guess_service(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return COMMON_SERVICES.get(port, "unknown")


def grab_banner(sock: socket.socket, port: int, timeout: float) -> str:
    """Lit la bannière éventuelle du service (SSH, FTP, SMTP, HTTP...)."""
    sock.settimeout(timeout)
    try:
        if port in HTTP_PORTS:
            sock.sendall(HTTP_PROBE)
        data = sock.recv(1024)
    except OSError:
        return ""
    text = data.decode("utf-8", errors="replace").strip()
    # On ne garde que la première ligne, nettoyée.
    return text.splitlines()[0][:200] if text else ""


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


def scan(
    target: str,
    ports: Iterable[int],
    threads: int = 100,
    timeout: float = 1.0,
    banner: bool = True,
    on_result: Callable[[PortResult], None] | None = None,
) -> ScanReport:
    """Scanne `ports` sur `target` en parallèle et renvoie un rapport."""
    ip = resolve(target)
    report = ScanReport(target=target, ip=ip, started_at=time.time())
    start = time.perf_counter()

    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(scan_port, ip, p, timeout, banner) for p in ports]
        for future in as_completed(futures):
            res = future.result()
            report.results.append(res)
            if on_result:
                on_result(res)

    report.duration = time.perf_counter() - start
    return report
