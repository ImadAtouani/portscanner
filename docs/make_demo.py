"""Génère docs/demo.svg : capture de la sortie colorée sur de faux services locaux.

    python docs/make_demo.py

Démarre des services TCP/UDP factices sur 127.0.0.1 (ports 21, 22, 80, 8080, 53),
les scanne avec le vrai scanner et enregistre la sortie rich en SVG.
"""

from __future__ import annotations

import socket
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rich.console import Console  # noqa: E402

from portscanner.cli import DISCLAIMER, safe_console  # noqa: E402
from portscanner.output import RichOutput  # noqa: E402
from portscanner.scanner import scan_many  # noqa: E402

TCP_SERVICES = {
    21: b"220 (vsFTPd 3.0.5)\r\n",
    22: b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n",
    80: b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n",
    8080: b"HTTP/1.1 401 Unauthorized\r\nServer: Jetty(9.4.z)\r\n\r\n",
}


def serve_tcp(port: int, banner: bytes) -> socket.socket:
    sock = socket.socket()
    sock.bind(("127.0.0.1", port))
    sock.listen()

    def loop() -> None:
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            with conn:
                conn.sendall(banner)

    threading.Thread(target=loop, daemon=True).start()
    return sock


def main() -> None:
    safe_console()
    sockets = [serve_tcp(port, banner) for port, banner in TCP_SERVICES.items()]
    console = Console(record=True, width=118, force_terminal=True, color_system="truecolor", no_color=False)
    out = RichOutput(console, console)
    ports = [21, 22, 23, 25, 53, 80, 110, 443, 3306, 5432, 6379, 8080]

    out.disclaimer(DISCLAIMER)
    out.info(f"Scan CONNECT de {len(ports)} port(s) sur 1 cible(s) (jusqu'à {len(ports)} tests) "
             "avec asyncio (500 connexions simultanées)...")
    start = time.perf_counter()
    def live(report, result) -> None:
        if result.state == "open":
            out.port_found(report.ip, result)

    reports = scan_many(["127.0.0.1"], ports, threads=500, timeout=3, engine="asyncio", on_result=live)
    out.summary(reports, time.perf_counter() - start)
    for s in sockets:
        s.close()

    target = ROOT / "docs" / "demo.svg"
    console.save_svg(str(target), title="portscanner 127.0.0.1 -e asyncio -v")
    print(f"Capture enregistrée : {target}")


if __name__ == "__main__":
    main()
