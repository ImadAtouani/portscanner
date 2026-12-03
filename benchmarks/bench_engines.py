"""Benchmark : moteur à threads contre moteur asyncio.

Chaque mesure tourne dans un processus Python neuf, pour que le pic mémoire
de l'une ne pollue pas la suivante.

Cible par défaut : 192.0.2.1 (TEST-NET-1, RFC 5737). Cette adresse est réservée
à la documentation et n'est routée nulle part : les paquets se perdent et chaque
port finit en timeout. C'est le pire cas d'un scan réel (hôte derrière un
pare-feu qui jette tout), celui où seule la concurrence compte :
durée théorique ≈ ports / concurrence × timeout.

    python benchmarks/bench_engines.py
    python benchmarks/bench_engines.py --ports 1-2000 --levels 100,500 --timeout 0.3
    python benchmarks/bench_engines.py --target 127.0.0.1 --ports 1-5000 --timeout 3 -o bench.md

N'utilisez --target que sur une machine qui vous appartient.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # utilisable sans `pip install -e .`

from portscanner.async_scanner import max_concurrency  # noqa: E402
from portscanner.cli import safe_console  # noqa: E402
from portscanner.scanner import parse_ports, scan_many  # noqa: E402


def peak_memory_mb() -> float:
    """Pic de mémoire physique (RSS / working set) du processus courant, en Mo."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

        counters = Counters()
        counters.cb = ctypes.sizeof(counters)
        psapi = ctypes.WinDLL("psapi")
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb)
        return counters.PeakWorkingSetSize / 2**20
    import resource

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / 2**20 if sys.platform == "darwin" else peak / 2**10  # octets (macOS) / Ko (Linux)


def run_once(engine: str, level: int, target: str, ports: list[int], timeout: float) -> dict:
    """Une mesure (exécutée dans le sous-processus)."""
    effective = max_concurrency(level)  # relève `ulimit -n` si possible, pour les deux moteurs
    baseline = peak_memory_mb()
    max_threads = threading.active_count()

    def watch(_report, _result) -> None:
        nonlocal max_threads
        max_threads = max(max_threads, threading.active_count())

    wall, cpu = time.perf_counter(), time.process_time()
    report = scan_many([target], ports, threads=effective, timeout=timeout, banner=False,
                       on_result=watch, engine=engine)[0]
    return {
        "engine": engine, "requested": level, "concurrency": effective,
        "duration": time.perf_counter() - wall, "cpu": time.process_time() - cpu,
        "peak_mb": peak_memory_mb(), "baseline_mb": baseline, "threads": max_threads,
        "open": len(report.open_ports), "closed": report.closed, "filtered": report.filtered,
    }


def markdown(results: list[dict], args, n_ports: int) -> str:
    lines = [
        f"**Cible** `{args.target}` · **{n_ports} ports** · timeout {args.timeout}s · "
        f"Python {platform.python_version()} · {platform.system()} {platform.release()}",
        "",
        "| Moteur | Concurrence | Durée | Ports/s | CPU | Mémoire (pic) | Δ mémoire | Threads | "
        "open / closed / filtered |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for r in results:
        lines.append(
            f"| {r['engine']} | {r['concurrency']} | {r['duration']:.2f} s | "
            f"{n_ports / r['duration']:,.0f} | "
            f"{r['cpu']:.2f} s | {r['peak_mb']:.1f} Mo | +{r['peak_mb'] - r['baseline_mb']:.1f} Mo | "
            f"{r['threads']} | {r['open']} / {r['closed']} / {r['filtered']} |"
        )
    return "\n".join(lines)


def main() -> int:
    safe_console()  # console Windows (cp1252) : pas de crash sur « Δ » ou « … »
    p = argparse.ArgumentParser(description="Benchmark threads contre asyncio")
    p.add_argument("--target", default="192.0.2.1", help="Cible (défaut : 192.0.2.1, non routée)")
    p.add_argument("--ports", default="1-5000", help="Ports à scanner (défaut : 1-5000)")
    p.add_argument("--timeout", type=float, default=0.5, help="Timeout par port (défaut : 0.5)")
    p.add_argument("--levels", default="100,1000,5000",
                   help="Niveaux de concurrence (défaut : 100,1000,5000)")
    p.add_argument("--engines", default="threads,asyncio")
    p.add_argument("-o", "--output", type=Path, help="Écrit le tableau Markdown dans ce fichier")
    p.add_argument("--worker", nargs=2, metavar=("ENGINE", "LEVEL"), help=argparse.SUPPRESS)
    args = p.parse_args()
    ports = parse_ports(args.ports)

    if args.worker:  # sous-processus : une seule mesure, résultat en JSON sur stdout
        engine, level = args.worker
        print(json.dumps(run_once(engine, int(level), args.target, ports, args.timeout)))
        return 0

    results = []
    for level in (int(x) for x in args.levels.split(",")):
        for engine in args.engines.split(","):
            print(f"… {engine:<8} concurrence {level:>5}", end="", flush=True)
            out = subprocess.run(
                [sys.executable, __file__, "--worker", engine, str(level), "--target", args.target,
                 "--ports", args.ports, "--timeout", str(args.timeout)],
                capture_output=True, text=True, check=True,
            )
            r = json.loads(out.stdout.strip().splitlines()[-1])
            print(f"  {r['duration']:6.2f} s  {r['peak_mb']:6.1f} Mo  {r['threads']:>5} threads")
            results.append(r)

    table = markdown(results, args, len(ports))
    print("\n" + table)
    if args.output:
        args.output.write_text(table + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
