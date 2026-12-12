"""Application de bureau (Tkinter) : python -m portscanner.app

Scan TCP connect ou UDP, avec découverte d'hôtes en option. Le scan tourne dans un thread :
la fenêtre reste utilisable et le bouton « Arrêter » abandonne les tests en attente.
"""

from __future__ import annotations

import bisect
import ipaddress
import queue
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .cli import TOP_PORTS, TOP_UDP_PORTS, export
from .discovery import discover
from .output import printable, sort_key
from .scanner import PortResult, ScanReport, expand_targets, parse_ports, scan_many

BACKGROUND, CARD, FIELD = "#0f172a", "#1e293b", "#334155"
TEXT, MUTED, ACCENT = "#f1f5f9", "#a3b1c6", "#0d9488"
RED, ORANGE, GREEN = "#f87171", "#fb923c", "#34d399"
FONT = "Segoe UI" if sys.platform == "win32" else "TkDefaultFont"
ICON = Path(__file__).parent / "assets" / "icon.png"

WIDTH = 820           # largeur du contenu, à l'échelle 100 %
ROWS = 12             # lignes visibles dans le tableau des résultats (8 sur un petit écran)
POLL_MS = 100
THREADS = 100
MAX_TESTS = 2_000_000  # au-delà, le scan durerait des heures : mieux vaut réduire la cible
COLUMNS = (("host", "Hôte", 190), ("port", "Port", 80), ("state", "État", 110),
           ("service", "Service", 110), ("banner", "Bannière", 310))
STATE_COLORS = {"open": GREEN, "open|filtered": ORANGE}
PORT_PRESETS = {"connect": TOP_PORTS, "udp": TOP_UDP_PORTS}
WARNING = "Scannez uniquement vos machines, ou celles pour lesquelles vous avez une autorisation écrite."


class Cancelled(Exception):
    """Levée dans les rappels du scan quand l'utilisateur clique sur « Arrêter »."""


def is_local(target: str) -> bool:
    """True pour une adresse privée, de bouclage ou locale (ou un réseau CIDR qui l'est)."""
    if target.lower() == "localhost":
        return True
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False  # nom d'hôte : on ne sait pas où il mène avant de le résoudre
    return net.is_private or net.is_loopback or net.is_link_local


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.scale = root.winfo_fpixels("1i") / 96
        self.events: queue.Queue[tuple] = queue.Queue()
        self.scan_id = 0          # change à chaque scan : un événement en retard est ignoré
        self.stop = threading.Event()
        self.running = False
        self.reports: list[ScanReport] = []
        self.done = self.total = 0
        self.row_keys: list[tuple] = []

        self.target = tk.StringVar(root, value="127.0.0.1")
        self.ports = tk.StringVar(root, value=TOP_PORTS)
        self.scan_type = tk.StringVar(root, value="connect")
        self.discover = tk.BooleanVar(root, value=False)
        self.banner = tk.BooleanVar(root, value=True)
        self.timeout = tk.StringVar(root, value="1")

        root.title(f"PortScanner {__version__}")
        root.configure(bg=BACKGROUND, padx=self.px(24), pady=self.px(20))
        try:
            self.icon = tk.PhotoImage(file=ICON)  # garder une référence, sinon l'image disparaît
            root.iconphoto(True, self.icon)
        except tk.TclError:
            pass
        self._build()
        self.scan_type.trace_add("write", lambda *_: self.on_type())
        self.show_progress()
        self.target_entry.focus_set()

    def px(self, size: float) -> int:
        return round(size * self.scale)

    def rows(self) -> int:
        """Moins de lignes sur un écran de 768 pixels de haut, pour que la fenêtre tienne en entier."""
        # macOS annonce 72 dpi (échelle 0,75) mais les polices ne rétrécissent pas : seuil jamais réduit
        return ROWS if self.root.winfo_screenheight() >= 900 * max(self.scale, 1) else 8

    # --- Construction de la fenêtre ---------------------------------------------------

    def _label(self, parent: tk.Misc, text: str = "", size: int = 10, color: str = TEXT, bold: bool = False,
               **options) -> tk.Label:
        return tk.Label(parent, text=text, bg=parent["bg"], fg=color, anchor="w", justify="left",
                        font=(FONT, size, "bold" if bold else "normal"), **options)

    def _button(self, parent: tk.Misc, text: str, command, color: str, **options) -> tk.Button:
        return tk.Button(parent, text=text, command=command, bg=color, fg=TEXT, activebackground=FIELD,
                         activeforeground=TEXT, disabledforeground=MUTED, relief="flat", bd=0,
                         font=(FONT, 10, "bold"), cursor="hand2", padx=self.px(14), pady=self.px(7),
                         **options)

    def _entry(self, parent: tk.Misc, variable: tk.StringVar, **options) -> tk.Entry:
        return tk.Entry(parent, textvariable=variable, font=(FONT, 11), bg=FIELD, fg=TEXT,
                        insertbackground=TEXT, disabledbackground=CARD, disabledforeground=MUTED,
                        relief="flat", bd=self.px(7), **options)

    def _check(self, parent: tk.Misc, text: str, variable: tk.Variable, **options) -> tk.Checkbutton:
        return tk.Checkbutton(parent, text=text, variable=variable, bg=parent["bg"], fg=TEXT,
                              selectcolor=FIELD, activebackground=parent["bg"], activeforeground=TEXT,
                              disabledforeground=MUTED, font=(FONT, 10), bd=0, highlightthickness=0,
                              cursor="hand2", **options)

    def _build(self) -> None:
        self._label(self.root, "PortScanner", size=20, bold=True).pack(fill="x")
        self._label(self.root, WARNING, color=MUTED).pack(fill="x")

        form = tk.Frame(self.root, bg=CARD, padx=self.px(16), pady=self.px(14))
        form.pack(fill="x", pady=(self.px(16), 0))
        form.columnconfigure(1, weight=1)
        self._label(form, "Cible").grid(row=0, column=0, sticky="w", padx=(0, self.px(12)))
        self.target_entry = self._entry(form, self.target)
        self.target_entry.grid(row=0, column=1, columnspan=3, sticky="ew")
        self._label(form, "IP, nom d'hôte ou réseau : 192.168.1.0/24, 10.0.0.1,10.0.0.5", size=9,
                    color=MUTED).grid(row=1, column=1, columnspan=3, sticky="w", pady=(self.px(2), 0))
        self._label(form, "Ports").grid(row=2, column=0, sticky="w", pady=(self.px(10), 0))
        self.ports_entry = self._entry(form, self.ports)
        self.ports_entry.grid(row=2, column=1, sticky="ew", pady=(self.px(10), 0))
        self._label(form, "Délai (s)").grid(row=2, column=2, sticky="e", padx=(self.px(12), self.px(8)),
                                            pady=(self.px(10), 0))
        self.timeout_entry = self._entry(form, self.timeout, width=5)
        self.timeout_entry.grid(row=2, column=3, sticky="w", pady=(self.px(10), 0))
        self._label(form, "Exemples : 22,80,443   1-1024   1-65535", size=9,
                    color=MUTED).grid(row=3, column=1, columnspan=3, sticky="w", pady=(self.px(2), 0))

        options = tk.Frame(form, bg=CARD)
        options.grid(row=4, column=0, columnspan=4, sticky="ew", pady=(self.px(12), 0))
        self.radios = []
        for value, text in (("connect", "TCP connect"), ("udp", "UDP")):
            radio = tk.Radiobutton(options, text=text, value=value, variable=self.scan_type, bg=CARD, fg=TEXT,
                                   selectcolor=FIELD, activebackground=CARD, activeforeground=TEXT,
                                   disabledforeground=MUTED, font=(FONT, 10), bd=0, highlightthickness=0,
                                   cursor="hand2")
            radio.pack(side="left", padx=(0, self.px(14)))
            self.radios.append(radio)
        self.discover_check = self._check(options, "Chercher d'abord les hôtes actifs", self.discover)
        self.discover_check.pack(side="left", padx=(self.px(10), self.px(14)))
        self.banner_check = self._check(options, "Bannières", self.banner)
        self.banner_check.pack(side="left")
        self.start = self._button(options, "Scanner", self.toggle, ACCENT, width=10)
        self.start.pack(side="right")

        progress = tk.Frame(self.root, bg=BACKGROUND)
        progress.pack(fill="x", pady=(self.px(14), self.px(6)))
        self.status = self._label(progress, color=MUTED)
        self.status.pack(side="left")
        self.counter = self._label(progress, color=MUTED)
        self.counter.pack(side="right")
        self.gauge = tk.Canvas(self.root, width=self.px(WIDTH), height=self.px(8), bg=FIELD,
                               highlightthickness=0)
        self.gauge.pack(fill="x")
        self.bar = self.gauge.create_rectangle(0, 0, 0, self.px(8), width=0, fill=ACCENT)

        style = ttk.Style(self.root)
        style.theme_use("clam")  # le seul thème intégré qui accepte des couleurs personnalisées
        style.configure("Results.Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT,
                        rowheight=self.px(25), borderwidth=0, font=(FONT, 10))
        style.configure("Results.Treeview.Heading", background=FIELD, foreground=TEXT, relief="flat",
                        font=(FONT, 9, "bold"), padding=(self.px(6), self.px(5)))
        style.layout("Results.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])  # sans bordure claire
        style.map("Results.Treeview", background=[("selected", FIELD)], foreground=[("selected", TEXT)])
        style.map("Results.Treeview.Heading", background=[("active", FIELD)])
        style.configure("Results.Vertical.TScrollbar", background=FIELD, troughcolor=CARD, borderwidth=0,
                        bordercolor=CARD, lightcolor=FIELD, darkcolor=FIELD, arrowcolor=MUTED)
        style.map("Results.Vertical.TScrollbar", background=[("active", MUTED)])

        table = tk.Frame(self.root, bg=CARD, highlightthickness=0)
        table.pack(fill="both", expand=True, pady=(self.px(12), 0))
        self.tree = ttk.Treeview(table, columns=[c[0] for c in COLUMNS], show="headings", height=self.rows(),
                                 style="Results.Treeview", selectmode="browse")
        for key, title, width in COLUMNS:
            self.tree.heading(key, text=title, anchor="w")
            self.tree.column(key, width=self.px(width), anchor="w", stretch=key == "banner")
        for state, color in STATE_COLORS.items():
            self.tree.tag_configure(state, foreground=color)
        scroll = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview,
                               style="Results.Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)

        bottom = tk.Frame(self.root, bg=BACKGROUND)
        bottom.pack(fill="x", pady=(self.px(12), 0))
        self.export_button = self._button(bottom, "Exporter le rapport", self.export, FIELD, state="disabled")
        self.export_button.pack(side="right")
        self.summary = self._label(bottom, color=MUTED, wraplength=self.px(WIDTH - 220))
        self.summary.pack(side="left", fill="x")

    # --- Réactions --------------------------------------------------------------------

    def on_type(self) -> None:
        """Le passage TCP ↔ UDP remplace la liste par défaut, pas une liste saisie à la main."""
        if self.ports.get().strip() in PORT_PRESETS.values():
            self.ports.set(PORT_PRESETS[self.scan_type.get()])

    def set_running(self, running: bool) -> None:
        self.running = running
        state = "disabled" if running else "normal"
        for widget in (self.target_entry, self.ports_entry, self.timeout_entry, self.discover_check,
                       self.banner_check, *self.radios):
            widget.configure(state=state)
        self.start.configure(text="Arrêter" if running else "Scanner", bg=RED if running else ACCENT)
        exportable = not running and bool(self.reports)
        self.export_button.configure(state="normal" if exportable else "disabled",
                                     bg=ACCENT if exportable else FIELD)

    def toggle(self) -> None:
        if self.running:
            self.stop.set()
            self.start.configure(state="disabled", bg=FIELD)
            self.status.configure(text="Arrêt en cours...", fg=MUTED)
            return
        self.begin()

    def read_form(self) -> tuple[list[str], list[int], float]:
        targets = expand_targets(self.target.get())
        ports = parse_ports(self.ports.get().strip() or PORT_PRESETS[self.scan_type.get()])
        try:
            timeout = float(self.timeout.get().replace(",", "."))
        except ValueError:
            raise ValueError("Le délai doit être un nombre de secondes, par exemple 1 ou 0.5.") from None
        if not 0.05 <= timeout <= 30:
            raise ValueError("Le délai doit être compris entre 0.05 et 30 secondes.")
        if len(targets) * len(ports) > MAX_TESTS:
            raise ValueError(f"{len(targets) * len(ports):,} tests demandés : réduisez la cible ou les ports "
                             f"(maximum {MAX_TESTS:,}).".replace(",", " "))
        return targets, ports, timeout

    def begin(self) -> None:
        try:
            targets, ports, timeout = self.read_form()
        except ValueError as exc:
            self.status.configure(text=printable(str(exc)), fg=RED)
            return
        outside = [part.strip() for part in self.target.get().split(",")
                   if part.strip() and not is_local(part.strip())]
        if outside and not messagebox.askyesno(
                "Cible hors de votre réseau",
                f"{printable(outside[0])} n'est pas une adresse de votre réseau local.\n\n"
                "Scanner une machine sans autorisation peut être illégal. "
                "Avez-vous l'autorisation de la scanner ?", icon="warning", parent=self.root):
            return

        self.scan_id += 1
        self.stop = threading.Event()
        self.reports = []
        self.tree.delete(*self.tree.get_children())
        self.row_keys = []
        self.summary.configure(text="")
        self.done, self.total = 0, len(targets) * len(ports)
        self.set_running(True)
        self.status.configure(text="Scan en cours...", fg=MUTED)
        self.show_progress()
        options = (self.scan_type.get(), self.discover.get(), self.banner.get())
        threading.Thread(target=self._scan, args=(self.scan_id, self.stop, targets, ports, timeout, *options),
                         daemon=True).start()
        self.root.after(POLL_MS, self._poll, self.scan_id)

    # --- Thread de scan ---------------------------------------------------------------
    # Tkinter n'est pas prévu pour plusieurs threads : tout passe par la file self.events.

    def _scan(self, scan_id: int, stop: threading.Event, targets: list[str], ports: list[int],
              timeout: float, scan_type: str, find_hosts: bool, banner: bool) -> None:
        def send(*event) -> None:
            self.events.put((scan_id, *event))

        def check() -> None:
            if stop.is_set():
                raise Cancelled

        reports: dict[str, ScanReport] = {}
        start = time.perf_counter()
        try:
            if find_hosts:
                send("phase", f"Recherche des hôtes actifs parmi {len(targets)} cible(s)...", len(targets))
                def on_probe() -> None:
                    check()
                    send("tick")

                targets = discover(targets, threads=64, timeout=timeout, on_probe=on_probe,
                                   on_error=lambda _target, msg: send("warning", msg))
                if not targets:
                    send("finished", [], time.perf_counter() - start, "Aucun hôte actif trouvé.")
                    return
            send("phase", f"Scan {'UDP' if scan_type == 'udp' else 'TCP'} de {len(ports)} port(s) "
                          f"sur {len(targets)} hôte(s)...", len(targets) * len(ports))

            def on_result(report: ScanReport, result: PortResult) -> None:
                check()
                reports[report.ip] = report
                send("result", report.target, report.ip, result)

            found = scan_many(targets, ports, threads=THREADS, timeout=timeout, banner=banner,
                              on_result=on_result, on_error=lambda _target, msg: send("warning", msg),
                              scan_type=scan_type)
            note = "" if found else "Aucune cible n'a pu être résolue."
            send("finished", found, time.perf_counter() - start, note)
        except Cancelled:
            duration = time.perf_counter() - start
            for report in reports.values():
                report.duration = duration
            send("finished", list(reports.values()), duration, "Scan arrêté : résultats partiels.")
        except Exception as exc:  # toute erreur doit revenir à l'écran, pas figer le bouton
            send("finished", [], time.perf_counter() - start, f"Erreur : {exc}")

    def _poll(self, scan_id: int) -> None:
        if scan_id != self.scan_id:
            return
        deadline = time.perf_counter() + 0.05  # garder la fenêtre fluide même avec des milliers d'événements
        while time.perf_counter() < deadline:
            try:
                event_id, kind, *data = self.events.get_nowait()
            except queue.Empty:
                break
            if event_id != scan_id:
                continue  # événement d'un scan précédent
            if kind == "finished":
                self.finish(*data)
                return
            self.handle(kind, data)
        self.show_progress()
        self.root.after(POLL_MS, self._poll, scan_id)

    def handle(self, kind: str, data: list) -> None:
        if kind == "phase":
            text, self.total = data
            self.done = 0
            self.status.configure(text=text, fg=MUTED)
        elif kind == "tick":
            self.done += 1
        elif kind == "warning":
            self.summary.configure(text=printable(f"{data[0]} : cible ignorée"), fg=ORANGE)
        elif kind == "result":
            target, ip, result = data
            self.done += 1
            if result.state in STATE_COLORS:
                self.add_row(target, ip, result)

    def add_row(self, target: str, ip: str, result: PortResult) -> None:
        host = ip if target == ip else f"{target} ({ip})"
        values = (printable(host), f"{result.port}/{result.protocol}", result.state,
                  printable(result.service), printable(result.banner))
        # Insertion triée (hôte numériquement, puis port) : les réponses arrivent dans le désordre
        key = (sort_key(ip), result.port)
        index = bisect.bisect(self.row_keys, key)
        self.row_keys.insert(index, key)
        self.tree.insert("", index, values=values, tags=(result.state,))

    def show_progress(self) -> None:
        width = max(self.gauge.winfo_width(), self.px(WIDTH))
        ratio = self.done / self.total if self.total else 0
        self.gauge.coords(self.bar, 0, 0, width * min(ratio, 1), self.px(8))
        rows = len(self.tree.get_children())
        self.counter.configure(text=f"{self.done} / {self.total} tests   ·   {rows} port(s) trouvé(s)"
                               if self.total else "Prêt")

    def finish(self, reports: list[ScanReport], duration: float, note: str) -> None:
        self.reports = reports
        self.set_running(False)
        self.start.configure(state="normal")
        rows = len(self.tree.get_children())
        if note:
            self.status.configure(text=printable(note), fg=RED if note.startswith("Erreur") else ORANGE)
        else:
            self.status.configure(text=f"Terminé en {duration:.1f} s.", fg=GREEN)
            self.done = self.total
        self.show_progress()
        if reports:
            hosts = sum(1 for r in reports if r.interesting_ports)
            closed = sum(r.closed for r in reports)
            filtered = sum(r.filtered for r in reports)
            self.summary.configure(text=f"{rows} port(s) ouvert(s) sur {hosts} hôte(s)   ·   "
                                        f"{closed} fermé(s), {filtered} filtré(s)", fg=MUTED)

    def export(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self.root, title="Exporter le rapport", defaultextension=".json",
            initialfile="rapport-portscanner.json",
            filetypes=[("JSON", "*.json"), ("CSV (Excel)", "*.csv")])
        if not path:
            return
        try:
            export(self.reports, Path(path))
        except (OSError, ValueError) as exc:
            messagebox.showerror("Export impossible", str(exc), parent=self.root)
            return
        self.summary.configure(text=f"Rapport enregistré : {Path(path).name}", fg=GREEN)


def main() -> None:
    if sys.platform == "win32":  # sans cela, la fenêtre est floue sur un écran à plus de 100 %
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
    root = tk.Tk()
    App(root)
    root.update_idletasks()
    width, height = root.winfo_reqwidth(), root.winfo_reqheight()
    root.minsize(width, height)
    # Centrée dans la zone utile (sans la barre des tâches), barre de titre comprise
    area_width, area_height = root.wm_maxsize()
    root.geometry(f"+{max(0, (area_width - width) // 2)}+{max(0, (area_height - height) // 2 - 20)}")
    root.mainloop()


if __name__ == "__main__":
    main()
