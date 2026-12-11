#!/usr/bin/env python3
"""NucLeX v0.5.3 - Ultimate Nuclei Automation desktop interface for the local Nuclei CLI.

The app discovers supported flags from the selected local `nuclei -h` output.
Commands are always passed as argv lists to subprocess (shell=False).
Only scan assets you own or are explicitly authorized to test.
"""
from __future__ import annotations

import ipaddress
import math
import json
import os
import queue
import re
import shlex
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from tkinter import (
    BOTH, END, LEFT, RIGHT, X, Y, BooleanVar, StringVar, Tk, filedialog,
    messagebox, ttk,
)
import tkinter as tk
from tkinter.scrolledtext import ScrolledText
from urllib.parse import urlsplit

from nuclex_analytics import (
    SEVERITY_COLORS, SEVERITY_ORDER, compare_finding_sets,
    export_findings, finding_fingerprint, normalize_finding, read_findings_file,
    write_findings_csv,
)
from nuclex_ultimate import (
    ASSET_SCOPE_STATUSES, FINDING_PRIORITIES, FINDING_STATUSES, SCOPE_TYPES,
    NucLeXStore, normalize_host,
)

APP_NAME = "NucLeX"
APP_VERSION = "0.5.3"
APP_HOME = Path.home() / ".local" / "share" / "NucLeX"
CONFIG_HOME = Path.home() / ".config" / "nuclex"
REPORTS_HOME = Path.home() / "NucLeX" / "reports"
PROFILES_FILE = CONFIG_HOME / "profiles.json"
HISTORY_FILE = CONFIG_HOME / "history.json"
ULTIMATE_DB = CONFIG_HOME / "ultimate.sqlite3"
ULTIMATE_SETTINGS_FILE = CONFIG_HOME / "ultimate_settings.json"
DONATE_IMAGE = Path(__file__).resolve().parent / "assets" / "donate_qris.png"

SEVERITIES = ["All", "info", "low", "medium", "high", "critical", "unknown"]
PROTOCOLS = ["Any", "dns", "file", "http", "headless", "tcp", "workflow", "ssl", "websocket", "whois", "code", "javascript"]
INPUT_MODES = ["list", "burp", "jsonl", "yaml", "openapi", "swagger"]
OUTPUT_FORMATS = ["TXT", "JSONL", "JSON", "PDF", "Markdown", "SARIF"]
SCAN_STRATEGIES = ["auto", "host-spray", "template-spray"]
FUZZ_TYPES = ["replace", "prefix", "postfix", "infix"]
FUZZ_MODES = ["single", "multiple"]
FUZZ_AGGRESSION = ["low", "medium", "high"]
UNCOVER_ENGINES = ["shodan", "censys", "fofa", "shodan-idb", "quake", "hunter", "zoomeye", "netlas", "criminalip", "publicwww", "hunterhow", "google", "odin", "binaryedge", "onyphe", "driftnet", "greynoise", "daydaymap", "nerdydata"]

PROFILES: dict[str, dict] = {
    "Quick Scan": {"severity": "medium,high,critical"},
    "Full Template Scan": {},
    "CVE Templates": {"tags": "cve"},
    "Exposure Checks": {"tags": "exposure"},
    "Misconfiguration": {"tags": "misconfig"},
    "SSL / TLS": {"protocol": "ssl"},
    "DNS": {"protocol": "dns"},
    "HTTP / Web": {"protocol": "http"},
    "Headless Browser": {"protocol": "headless", "headless": True},
    "Custom Template": {"custom": True},
    "Workflow": {"workflow": True},
}

# Options handled by dedicated controls. The dynamic flag builder prevents
# duplicate definitions for these flags.
MANAGED_FLAGS = {
    "-u", "-target", "-l", "-list", "-targets-inline", "-resume", "-eh", "-exclude-hosts", "-sa", "-scan-all-ips", "-iv", "-ip-version",
    "-im", "-input-mode", "-ro", "-required-only", "-sfv", "-skip-format-validation", "-vtt", "-vars-text-templating", "-vfp", "-var-file-paths",
    "-t", "-templates", "-turl", "-template-url", "-w", "-workflows", "-wurl", "-workflow-url",
    "-a", "-author", "-tags", "-etags", "-exclude-tags", "-itags", "-include-tags", "-id", "-template-id", "-eid", "-exclude-id", "-it", "-include-templates", "-et", "-exclude-templates", "-em", "-exclude-matchers", "-s", "-severity", "-es", "-exclude-severity", "-pt", "-type", "-ept", "-exclude-type", "-tc", "-template-condition",
    "-o", "-output", "-j", "-jsonl", "-je", "-json-export", "-jle", "-jsonl-export", "-pe", "-pdf-export", "-me", "-markdown-export", "-se", "-sarif-export", "-nc", "-no-color", "-ts", "-timestamp", "-silent", "-or", "-omit-raw", "-ot", "-omit-template", "-rd", "-redact", "-sresp", "-store-resp", "-srd", "-store-resp-dir", "-rdb", "-report-db", "-nm", "-no-meta", "-ms", "-matcher-status",
    "-rl", "-rate-limit", "-rld", "-rate-limit-duration", "-per-host-rate-limit", "-c", "-concurrency", "-bs", "-bulk-size", "-hbs", "-headless-bulk-size", "-headc", "-headless-concurrency", "-jsc", "-js-concurrency", "-pc", "-payload-concurrency", "-prc", "-probe-concurrency", "-tlc", "-template-loading-concurrency", "-timeout", "-retries", "-mt", "-max-time", "-mhe", "-max-host-error", "-nmhe", "-no-mhe", "-scan-strategy", "-ss", "-stream", "-nh", "-no-httpx", "-preflight-portscan", "-no-stdin", "-irt", "-input-read-timeout",
    "-fr", "-follow-redirects", "-fhr", "-follow-host-redirects", "-mr", "-max-redirects", "-dr", "-disable-redirects", "-H", "-header", "-V", "-var", "-p", "-proxy", "-pi", "-proxy-internal", "-r", "-resolvers", "-sr", "-system-resolvers", "-fh2", "-force-http2", "-passive", "-ev", "-env-vars", "-sni", "-i", "-interface", "-sip", "-source-ip", "-rsr", "-response-size-read", "-rss", "-response-size-save", "-dka", "-dialer-keep-alive", "-project", "-project-path", "-cc", "-client-cert", "-ck", "-client-key", "-ca", "-client-ca", "-reset",
    "-headless", "-page-timeout", "-sb", "-show-browser", "-ho", "-headless-options", "-sc", "-system-chrome", "-cdpe", "-cdp-endpoint",
    "-as", "-automatic-scan", "-nt", "-new-templates", "-ntv", "-new-templates-version", "-tp", "-profile", "-stats", "-si", "-stats-interval", "-v", "-verbose", "-vv", "-show-match-line", "-sml", "-project", "-project-path",
    "-dast", "-fuzz", "-ft", "-fuzzing-type", "-fm", "-fuzzing-mode", "-fa", "-fuzz-aggression", "-dfp", "-display-fuzz-points", "-cs", "-fuzz-scope", "-cos", "-fuzz-out-scope", "-dtr", "-dast-report", "-dts", "-dast-server", "-dtst", "-dast-server-token", "-dtsa", "-dast-server-address", "-fuzz-param-frequency",
    "-iserver", "-interactsh-server", "-itoken", "-interactsh-token", "-ni", "-no-interactsh", "-interactions-cache-size", "-interactions-eviction", "-interactions-poll-duration", "-interactions-cooldown-period",
    "-sf", "-secret-file", "-ps", "-prefetch-secrets",
}

# Maintenance/action flags do not belong in a target scan command.
ACTION_ONLY_FLAGS = {"-h", "-help", "-version", "-up", "-update", "-ut", "-update-templates", "-ud", "-update-template-dir", "-reset", "-tl", "-tgl", "-tv", "-templates-version", "-hc", "-health-check", "-auth", "-ldf", "-list-dsl-function", "-lha", "-list-headless-action", "-tpl", "-profile-list", "-validate", "-template-display", "-td", "-up", "-update", "-ut", "-update-templates"}
HIGH_IMPACT_FLAGS = {"-code", "-file", "-lfa", "-allow-local-file-access", "-tlsi", "-tls-impersonate", "-ep", "-enable-pprof"}


@dataclass
class FlagDefinition:
    primary: str
    aliases: list[str]
    argument: str
    description: str
    category: str

    @property
    def takes_value(self) -> bool:
        return bool(self.argument)


ARG_TYPES = {"value", "string", "string[]", "int", "int[]", "float", "bool", "duration", "uint", "uint64", "int64"}


def parse_help_flags(help_text: str) -> list[FlagDefinition]:
    """Parse the option groups printed by the local Nuclei -h command."""
    found: list[FlagDefinition] = []
    category = "OTHER"
    for raw in help_text.splitlines():
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped.endswith(":") and not stripped.startswith("-"):
            category = stripped[:-1].strip().upper()
            continue
        if not stripped.startswith("-"):
            continue
        # Help output uses column spacing between the option/type column and description.
        left, desc = (stripped, "")
        split = re.split(r"\s{2,}", stripped, maxsplit=1)
        if len(split) == 2:
            left, desc = split[0], split[1]
        tokens = left.split()
        aliases: list[str] = []
        argument = ""
        for token in tokens:
            cleaned = token.rstrip(",")
            if re.fullmatch(r"-[A-Za-z0-9][A-Za-z0-9-]*", cleaned):
                aliases.append(cleaned)
                continue
            if cleaned in ARG_TYPES and not argument:
                argument = cleaned
            break
        # The -irr help row mentions -omit-raw in its deprecation text in the
        # option column; it is a separate flag documented on the next row.
        if aliases and aliases[0] == "-irr":
            aliases = [x for x in aliases if x != "-omit-raw"]
        if not aliases:
            continue
        # Prefer the longest spelling (usually the descriptive long option).
        primary = max(aliases, key=len)
        found.append(FlagDefinition(primary, aliases, argument, desc.strip(), category))
    # Deduplicate flags/aliases while retaining the first category/description.
    merged: dict[str, FlagDefinition] = {}
    for item in found:
        key = item.primary
        if key not in merged:
            merged[key] = item
        else:
            for alias in item.aliases:
                if alias not in merged[key].aliases:
                    merged[key].aliases.append(alias)
    return sorted(merged.values(), key=lambda f: (f.category, f.primary))


def safe_split_values(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


class ScrollableTab(ttk.Frame):
    def __init__(self, parent: ttk.Frame, bg: str = "#0b1220"):
        super().__init__(parent)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)
        self.inner.bind("<Configure>", lambda _e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas_window = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self.canvas_window, width=e.width))
        self.canvas.pack(side=LEFT, fill=BOTH, expand=True)
        self.scrollbar.pack(side=RIGHT, fill=Y)
        self.canvas.bind_all("<MouseWheel>", self._wheel, add="+")
        self.canvas.bind_all("<Button-4>", self._wheel_linux, add="+")
        self.canvas.bind_all("<Button-5>", self._wheel_linux, add="+")

    def _pointer_is_inside_canvas(self, event) -> bool:
        widget = self.winfo_containing(event.x_root, event.y_root)
        while widget is not None:
            if widget is self.canvas:
                return True
            widget = getattr(widget, "master", None)
        return False

    def _wheel(self, event):
        # Scroll only the visible page under the pointer; hidden pages must not drift.
        if self.winfo_ismapped() and self._pointer_is_inside_canvas(event):
            self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

    def _wheel_linux(self, event):
        if self.winfo_ismapped() and self._pointer_is_inside_canvas(event):
            self.canvas.yview_scroll(-1 if event.num == 4 else 1, "units")


class SidebarNavigator(ttk.Frame):
    """Grouped sidebar navigation with a small Notebook-compatible API."""

    def __init__(self, parent, *, compact: bool = False, sidebar_width: int | None = None):
        super().__init__(parent, style="Workspace.TFrame")
        self.compact = compact
        self.sidebar_width = sidebar_width or (178 if compact else 222)
        self._pages: dict[object, dict[str, str]] = {}
        self._buttons: dict[object, ttk.Button] = {}
        self._current = None
        self._last_section = None

        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)

        self.sidebar = ttk.Frame(self, style="Sidebar.TFrame", width=self.sidebar_width)
        self.sidebar.grid(row=0, column=0, sticky="nsw")
        self.sidebar.grid_propagate(False)
        self.sidebar.rowconfigure(1, weight=1)

        sidebar_top = ttk.Frame(self.sidebar, style="Sidebar.TFrame", padding=(12, 14, 12, 8))
        sidebar_top.grid(row=0, column=0, sticky="ew")
        ttk.Label(sidebar_top, text="MODULES" if compact else "WORKSPACE", style="SidebarHeading.TLabel").pack(anchor="w")
        if not compact:
            ttk.Label(sidebar_top, text="Pilih area kerja", style="SidebarMuted.TLabel").pack(anchor="w", pady=(3, 0))

        nav_wrap = ttk.Frame(self.sidebar, style="Sidebar.TFrame")
        nav_wrap.grid(row=1, column=0, sticky="nsew")
        nav_wrap.columnconfigure(0, weight=1)
        nav_wrap.rowconfigure(0, weight=1)
        self.nav_canvas = tk.Canvas(nav_wrap, background="#0e1929", highlightthickness=0, borderwidth=0, width=self.sidebar_width - 8)
        self.nav_scrollbar = ttk.Scrollbar(nav_wrap, orient="vertical", command=self.nav_canvas.yview)
        self.nav_canvas.configure(yscrollcommand=self.nav_scrollbar.set)
        self.nav_canvas.grid(row=0, column=0, sticky="nsew")
        self.nav_scrollbar.grid(row=0, column=1, sticky="ns")
        self.nav_inner = ttk.Frame(self.nav_canvas, style="Sidebar.TFrame")
        self._nav_window = self.nav_canvas.create_window((0, 0), window=self.nav_inner, anchor="nw")
        self.nav_inner.bind("<Configure>", lambda _event: self.nav_canvas.configure(scrollregion=self.nav_canvas.bbox("all")))
        self.nav_canvas.bind("<Configure>", lambda event: self.nav_canvas.itemconfigure(self._nav_window, width=event.width))
        self.nav_canvas.bind_all("<MouseWheel>", self._wheel_sidebar, add="+")
        self.nav_canvas.bind_all("<Button-4>", self._wheel_sidebar_linux, add="+")
        self.nav_canvas.bind_all("<Button-5>", self._wheel_sidebar_linux, add="+")

        if not compact:
            footer = ttk.Frame(self.sidebar, style="Sidebar.TFrame", padding=(12, 10, 12, 12))
            footer.grid(row=2, column=0, sticky="ew")
            ttk.Separator(footer).pack(fill=X, pady=(0, 8))
            ttk.Label(footer, text="NUCLEI ENGINE ONLY", style="SidebarMuted.TLabel").pack(anchor="w")
            ttk.Label(footer, text="Local desktop workspace", style="SidebarMuted.TLabel").pack(anchor="w", pady=(2, 0))

        self.content_area = ttk.Frame(self, style="Workspace.TFrame")
        self.content_area.grid(row=0, column=1, sticky="nsew")
        self.content_area.columnconfigure(0, weight=1)
        self.content_area.rowconfigure(2, weight=1)
        self.page_header = ttk.Frame(self.content_area, style="Workspace.TFrame", padding=(18, 14, 18, 10))
        self.page_header.grid(row=0, column=0, sticky="ew")
        self.page_title = ttk.Label(self.page_header, text="", style="PageTitle.TLabel")
        self.page_title.pack(anchor="w")
        self.page_description = ttk.Label(self.page_header, text="", style="PageDescription.TLabel", wraplength=860)
        self.page_description.pack(anchor="w", pady=(3, 0))
        ttk.Separator(self.content_area).grid(row=1, column=0, sticky="ew")
        self.content_host = ttk.Frame(self.content_area, style="Workspace.TFrame")
        self.content_host.grid(row=2, column=0, sticky="nsew")

    def _pointer_is_inside_sidebar(self, event) -> bool:
        widget = self.winfo_containing(event.x_root, event.y_root)
        while widget is not None:
            if widget is self.nav_canvas:
                return True
            widget = getattr(widget, "master", None)
        return False

    def _wheel_sidebar(self, event):
        if self._pointer_is_inside_sidebar(event):
            self.nav_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

    def _wheel_sidebar_linux(self, event):
        if self._pointer_is_inside_sidebar(event):
            self.nav_canvas.yview_scroll(-1 if event.num == 4 else 1, "units")

    def add(self, child, text: str, section: str = "WORKSPACE", description: str = ""):
        """Register a page and create its grouped sidebar button."""
        if section != self._last_section:
            ttk.Label(self.nav_inner, text=section.upper(), style="SidebarSection.TLabel").pack(
                fill=X, padx=12, pady=(14 if self._last_section else 8, 5)
            )
            self._last_section = section
        button = ttk.Button(self.nav_inner, text=text, style="Nav.TButton", command=lambda page=child: self.select(page))
        button.pack(fill=X, padx=7, pady=2)
        self._pages[child] = {"text": text, "description": description, "section": section}
        self._buttons[child] = button
        self.nav_inner.update_idletasks()
        self.nav_canvas.configure(scrollregion=self.nav_canvas.bbox("all"))
        if self._current is None:
            self.select(child)

    def select(self, child=None):
        """Show a page; with no argument, return the current page."""
        if child is None:
            return self._current
        if child not in self._pages:
            raise KeyError("Halaman tidak terdaftar pada navigasi sidebar.")
        if self._current is child:
            return child
        if self._current is not None:
            self._current.pack_forget()
            self._buttons[self._current].configure(style="Nav.TButton")
        child.pack(in_=self.content_host, fill=BOTH, expand=True)
        self._current = child
        self._buttons[child].configure(style="NavActive.TButton")
        info = self._pages[child]
        self.page_title.configure(text=info["text"])
        self.page_description.configure(text=info["description"])
        return child

    def tabs(self):
        """Notebook-compatible accessor used by diagnostics/tests."""
        return tuple(str(page) for page in self._pages)

    def tab(self, child, option="text"):
        info = self._pages.get(child, {})
        return info.get("text", "") if option == "text" else info


class NucLeXApp:
    def __init__(self, root: Tk):
        self.root = root
        self.root.title(f"{APP_NAME} v{APP_VERSION} — Nuclei Automation Desktop")
        self.root.geometry("1280x900")
        self.root.minsize(1024, 700)
        self.root.configure(bg="#0b1220")
        CONFIG_HOME.mkdir(parents=True, exist_ok=True)
        REPORTS_HOME.mkdir(parents=True, exist_ok=True)

        self.engine_path = StringVar(value=shutil.which("nuclei") or "nuclei")
        self.engine_version = "Belum diperiksa"
        self.template_version = "Belum diperiksa"
        self.flag_definitions: list[FlagDefinition] = []
        self.supported_flags: set[str] = set()
        self.flag_lookup: dict[str, FlagDefinition] = {}
        self.flag_alias_to_primary: dict[str, str] = {}

        self.vars: dict[str, StringVar] = {}
        self.checks: dict[str, BooleanVar] = {}
        self.text_fields: dict[str, tk.Text] = {}
        self.custom_flags: list[dict[str, str | None]] = []
        self.custom_flag_catalog: list[FlagDefinition] = []
        self.preview_path: Path | None = None
        self.last_output_path: Path | None = None
        self.last_command: list[str] | None = None
        self.reports_dir = REPORTS_HOME
        self.history: list[dict] = self._load_json(HISTORY_FILE, [])
        self.saved_profiles: dict = self._load_json(PROFILES_FILE, {})
        self.store = NucLeXStore(ULTIMATE_DB)
        self.ultimate_settings = self._load_json(ULTIMATE_SETTINGS_FILE, {})
        self.scope_enforce = BooleanVar(value=bool(self.ultimate_settings.get("enforce_scope_allowlist", False)))
        self.scope_enforce.trace_add("write", lambda *_args: self._save_ultimate_settings())
        self.triage_row_fingerprints: dict[str, str] = {}
        self.selected_triage_fingerprint: str | None = None
        self.asset_selected_host: str | None = None
        self.scope_selected_id: int | None = None
        self.findings: list[dict] = []
        self.findings_source = ""
        self.compare_left_findings: list[dict] = []
        self.compare_right_findings: list[dict] = []
        self.operation_started_at: float | None = None
        self.live_counts = {severity: 0 for severity in SEVERITY_ORDER}
        self.live_finding_keys: set[str] = set()
        self.live_log_count = 0
        self.dashboard_progress_active = False
        self._last_comparison: dict | None = None

        self.events: queue.Queue = queue.Queue()
        self.current_process: subprocess.Popen | None = None
        self.worker_thread: threading.Thread | None = None
        self.running = False
        self.operation_label = ""

        self._setup_style()
        self._build_shell()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._refresh_engine_info()
        self._refresh_reports()
        self._refresh_dashboard()
        self._refresh_ultimate_views()
        self.root.after(100, self._poll_events)

    # ----- persistence -----
    @staticmethod
    def _load_json(path: Path, fallback):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, TypeError):
            return fallback

    @staticmethod
    def _save_json(path: Path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)

    def _v(self, key: str, default: str = "") -> StringVar:
        if key not in self.vars:
            self.vars[key] = StringVar(value=default)
        return self.vars[key]

    def _b(self, key: str, default: bool = False) -> BooleanVar:
        if key not in self.checks:
            self.checks[key] = BooleanVar(value=default)
        return self.checks[key]

    # ----- styling and top-level layout -----
    def _setup_style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        bg, panel, field = "#0b1220", "#111c2e", "#16243a"
        fg, muted, accent = "#e7eef8", "#9aabc2", "#22c99a"
        style.configure("TFrame", background=bg)
        style.configure("Panel.TFrame", background=panel)
        style.configure("TLabel", background=bg, foreground=fg, font=("DejaVu Sans", 9))
        style.configure("Muted.TLabel", background=bg, foreground=muted, font=("DejaVu Sans", 8))
        style.configure("Panel.TLabel", background=panel, foreground=fg, font=("DejaVu Sans", 9))
        style.configure("Title.TLabel", background=bg, foreground=fg, font=("DejaVu Sans", 23, "bold"))
        style.configure("Section.TLabel", background=panel, foreground="#7fe0bd", font=("DejaVu Sans", 9, "bold"))
        style.configure("TEntry", fieldbackground=field, foreground=fg, insertcolor=fg, padding=6)
        style.configure("TCombobox", fieldbackground=field, background=field, foreground=fg, arrowcolor=fg, padding=5)
        style.map("TCombobox", fieldbackground=[("readonly", field)], foreground=[("readonly", fg)])
        style.configure("TCheckbutton", background=panel, foreground=fg, font=("DejaVu Sans", 8))
        style.map("TCheckbutton", background=[("active", panel)], foreground=[("active", fg)])
        style.configure("Primary.TButton", background=accent, foreground="#07151b", font=("DejaVu Sans", 9, "bold"), padding=(12, 8), borderwidth=0)
        style.map("Primary.TButton", background=[("active", "#4de0b3"), ("disabled", "#42665e")])
        style.configure("Secondary.TButton", background="#243650", foreground=fg, font=("DejaVu Sans", 8, "bold"), padding=(9, 7), borderwidth=0)
        style.map("Secondary.TButton", background=[("active", "#314968")])
        style.configure("Danger.TButton", background="#772f43", foreground="#fff0f2", font=("DejaVu Sans", 8, "bold"), padding=(9, 7), borderwidth=0)
        style.map("Danger.TButton", background=[("active", "#963b53")])
        style.configure("Donate.TButton", background="#e53935", foreground="#ffffff", font=("DejaVu Sans", 10, "bold"), padding=(22, 10), borderwidth=0)
        style.map("Donate.TButton", background=[("active", "#ff5a52"), ("pressed", "#b71c1c")], foreground=[("active", "#ffffff")])
        style.configure("Workspace.TFrame", background=bg)
        style.configure("Sidebar.TFrame", background="#0e1929")
        style.configure("SidebarHeading.TLabel", background="#0e1929", foreground="#e7eef8", font=("DejaVu Sans", 9, "bold"))
        style.configure("SidebarMuted.TLabel", background="#0e1929", foreground="#7f91aa", font=("DejaVu Sans", 7))
        style.configure("SidebarSection.TLabel", background="#0e1929", foreground="#70839d", font=("DejaVu Sans", 7, "bold"))
        style.configure("Nav.TButton", background="#0e1929", foreground="#c6d2e1", anchor="w", font=("DejaVu Sans", 8), padding=(11, 8), borderwidth=0)
        style.map("Nav.TButton", background=[("active", "#182941")], foreground=[("active", "#ffffff")])
        style.configure("NavActive.TButton", background="#17483f", foreground="#8df0ca", anchor="w", font=("DejaVu Sans", 8, "bold"), padding=(11, 8), borderwidth=0)
        style.map("NavActive.TButton", background=[("active", "#1d5b4e")], foreground=[("active", "#ffffff")])
        style.configure("PageTitle.TLabel", background=bg, foreground=fg, font=("DejaVu Sans", 15, "bold"))
        style.configure("PageDescription.TLabel", background=bg, foreground=muted, font=("DejaVu Sans", 8))
        style.configure("TNotebook", background=bg, borderwidth=0)
        style.configure("TNotebook.Tab", background="#1a2a40", foreground=fg, padding=(12, 8), font=("DejaVu Sans", 8, "bold"))
        style.map("TNotebook.Tab", background=[("selected", "#23445a")], foreground=[("selected", "#7fe0bd")])
        style.configure("TScrollbar", background="#243650", troughcolor="#0e1929", darkcolor="#243650", lightcolor="#314968", arrowcolor="#c6d2e1", bordercolor="#0e1929")
        style.map("TScrollbar", background=[("active", "#36506f")])
        style.configure("Treeview", background=field, foreground=fg, fieldbackground=field, rowheight=24, font=("DejaVu Sans", 8))
        style.configure("Treeview.Heading", background="#243650", foreground=fg, font=("DejaVu Sans", 8, "bold"))
        style.map("Treeview", background=[("selected", "#255b55")])

    def _build_shell(self):
        header = ttk.Frame(self.root, padding=(20, 12, 20, 10))
        header.pack(fill=X)
        header_row = ttk.Frame(header)
        header_row.pack(fill=X)
        # Three equal columns keep the DONATE button centered in the window.
        for column in range(3):
            header_row.columnconfigure(column, weight=1)
        ttk.Label(header_row, text="NucLeX", style="Title.TLabel").grid(row=0, column=0, sticky="w")
        self.donate_button = ttk.Button(header_row, text="DONATE !!!", style="Donate.TButton", command=self.show_donate_dialog)
        self.donate_button.grid(row=0, column=1)
        ttk.Frame(header_row).grid(row=0, column=2, sticky="e")
        ttk.Separator(self.root).pack(fill=X, padx=20)

        # Main workspace: grouped left sidebar + one visible content page.
        self.notebook = SidebarNavigator(self.root, compact=False, sidebar_width=222)
        self.notebook.pack(fill=BOTH, expand=True, padx=12, pady=(9, 5))
        self.tabs: dict[str, object] = {}
        page_specs = [
            ("dashboard", "Dashboard", "Overview", "Ringkasan temuan, status operasi, severity, dan aktivitas terbaru."),
            ("scope", "Scope Registry", "Governance", "Daftarkan domain, hostname, dan CIDR yang memang diizinkan untuk diuji."),
            ("assets", "Asset Inventory", "Governance", "Kelola metadata aset, owner, environment, dan klasifikasi scope."),
            ("plans", "Scan Plans", "Governance", "Simpan konfigurasi scan yang dapat dimuat kembali tanpa menyimpan rahasia."),
            ("scan", "Scan Builder", "Scanning", "Pilih target, profil, template, filter, dan format output sebelum menjalankan Nuclei."),
            ("advanced", "Advanced Settings", "Scanning", "Atur rate limit, concurrency, timeout, proxy, DNS, HTTP, dan optimasi."),
            ("modules", "Advanced Modules", "Scanning", "Konfigurasi workflow, DAST, headless, Interactsh, authentication, dan diagnostics."),
            ("flags", "Custom Flags", "Scanning", "Pilih opsi CLI dari katalog flag yang dibaca dari nuclei -h lokal."),
            ("templates", "Template Manager", "Scanning", "Periksa binary, versi template, update, validasi, dan daftar template."),
            ("uncover", "Uncover Search", "Scanning", "Gunakan engine pencarian aset Uncover yang didukung Nuclei."),
            ("findings", "Findings Analyzer", "Analysis & Reports", "Impor dan filter temuan dari JSONL, JSON, SARIF, atau TXT."),
            ("compare", "Compare Scans", "Analysis & Reports", "Bandingkan laporan baseline dan terbaru untuk melihat perubahan temuan."),
            ("ultimate", "Portfolio", "Analysis & Reports", "Lihat KPI, tren, snapshot laporan, backup, restore, dan executive report."),
            ("triage", "Finding Triage", "Analysis & Reports", "Kelola status, prioritas, assignee, due date, dan catatan analis."),
            ("profiles", "History & Reports", "Analysis & Reports", "Kelola profil scan, riwayat operasi, dan file laporan."),
            ("console", "Live Console", "Monitoring", "Pantau command preview, output Nuclei, status, dan penghentian proses."),
        ]
        for key, title, section, description in page_specs:
            if key == "modules":
                # The module area owns its own nested sidebar and scrolling pages;
                # avoid wrapping it in another outer ScrollableTab/canvas.
                page = ttk.Frame(self.notebook.content_host, style="Workspace.TFrame")
                page.inner = page
            else:
                page = ScrollableTab(self.notebook.content_host)
            self.tabs[key] = page
            self.notebook.add(page, text=title, section=section, description=description)
        self._build_dashboard_tab(self.tabs["dashboard"].inner)
        self._build_ultimate_tab(self.tabs["ultimate"].inner)
        self._build_triage_tab(self.tabs["triage"].inner)
        self._build_assets_tab(self.tabs["assets"].inner)
        self._build_scope_tab(self.tabs["scope"].inner)
        self._build_plans_tab(self.tabs["plans"].inner)
        self._build_findings_tab(self.tabs["findings"].inner)
        self._build_compare_tab(self.tabs["compare"].inner)
        self._build_scan_tab(self.tabs["scan"].inner)
        self._build_advanced_tab(self.tabs["advanced"].inner)
        self._build_modules_tab(self.tabs["modules"].inner)
        self._build_flags_tab(self.tabs["flags"].inner)
        self._build_templates_tab(self.tabs["templates"].inner)
        self._build_uncover_tab(self.tabs["uncover"].inner)
        self._build_profiles_tab(self.tabs["profiles"].inner)
        self._build_console_tab(self.tabs["console"].inner)

        footer = ttk.Frame(self.root, padding=(18, 8, 18, 12))
        footer.pack(fill=X)
        self.status_label = ttk.Label(footer, text="Siap. Periksa Nuclei, pilih target, lalu buat preview perintah.", style="Muted.TLabel")
        self.status_label.pack(side=LEFT, fill=X, expand=True)
        self.open_reports_btn = ttk.Button(footer, text="Buka Folder Laporan", style="Secondary.TButton", command=self.open_reports)
        self.open_reports_btn.pack(side=RIGHT, padx=(7, 0))
        self.stop_btn = ttk.Button(footer, text="Stop", style="Danger.TButton", command=self.stop_process, state="disabled")
        self.stop_btn.pack(side=RIGHT, padx=(7, 0))
        self.start_btn = ttk.Button(footer, text="▶ MULAI SCAN", style="Primary.TButton", command=self.start_scan)
        self.start_btn.pack(side=RIGHT, padx=(7, 0))
        ttk.Button(footer, text="Preview Command", style="Secondary.TButton", command=self.preview_command).pack(side=RIGHT, padx=(7, 0))

    def _panel(self, parent, title: str, padding: int = 12):
        frame = ttk.Frame(parent, style="Panel.TFrame", padding=padding)
        frame.pack(fill=X, padx=8, pady=(8, 2))
        ttk.Label(frame, text=title.upper(), style="Section.TLabel").pack(anchor="w", pady=(0, 8))
        return frame

    @staticmethod
    def _grid_entry(parent, label: str, variable: StringVar, row: int, col: int, width: int = 24):
        # Pack-based field container keeps this helper compatible with panels
        # that already contain packed widgets; row/col are retained for API clarity.
        cell = ttk.Frame(parent, style="Panel.TFrame")
        cell.pack(fill=X, padx=2, pady=3)
        ttk.Label(cell, text=label, style="Panel.TLabel").pack(anchor="w")
        entry = ttk.Entry(cell, textvariable=variable, width=width)
        entry.pack(fill=X, pady=(2, 0))
        return entry

    def _check_grid(self, parent, label: str, key: str, row: int, col: int, default: bool = False):
        check = ttk.Checkbutton(parent, text=label, variable=self._b(key, default))
        check.pack(anchor="w", padx=5, pady=3)
        return check

    # ----- Professional dashboard / finding analytics -----
    def _build_dashboard_tab(self, parent):
        hero = self._panel(parent, "NucLeX Professional Dashboard · Live overview")
        top = ttk.Frame(hero, style="Panel.TFrame")
        top.pack(fill=X)
        self.dashboard_scan_state = ttk.Label(top, text="IDLE · Menunggu operasi Nuclei", style="Section.TLabel")
        self.dashboard_scan_state.pack(side=LEFT, anchor="w")
        self.dashboard_elapsed = ttk.Label(top, text="Durasi: —", style="Panel.TLabel")
        self.dashboard_elapsed.pack(side=RIGHT)
        self.dashboard_progress = ttk.Progressbar(hero, mode="indeterminate", maximum=100)
        self.dashboard_progress.pack(fill=X, pady=(8, 2))
        self.dashboard_source_label = ttk.Label(hero, text="Sumber temuan: belum ada laporan yang dimuat", style="Muted.TLabel")
        self.dashboard_source_label.pack(anchor="w", pady=(2, 0))

        cards = ttk.Frame(parent)
        cards.pack(fill=X, padx=8, pady=8)
        self.dashboard_kpis = {}
        specs = [
            ("total", "TOTAL FINDINGS", "#7dd3fc"), ("critical", "CRITICAL", "#ef4444"),
            ("high", "HIGH", "#f97316"), ("medium", "MEDIUM", "#eab308"),
            ("low", "LOW", "#3b82f6"), ("info", "INFO", "#22c55e"),
        ]
        for col, (key, title, color) in enumerate(specs):
            card = ttk.Frame(cards, style="Panel.TFrame", padding=12)
            card.grid(row=0, column=col, sticky="nsew", padx=3)
            cards.columnconfigure(col, weight=1)
            ttk.Label(card, text=title, style="Muted.TLabel").pack(anchor="w")
            label = ttk.Label(card, text="0", font=("DejaVu Sans", 20, "bold"), foreground=color, background="#111c2e")
            label.pack(anchor="w", pady=(5, 0))
            self.dashboard_kpis[key] = label

        body = ttk.Frame(parent)
        body.pack(fill=BOTH, expand=True, padx=8, pady=(0, 8))
        left = ttk.Frame(body)
        left.pack(side=LEFT, fill=BOTH, expand=True, padx=(0, 5))
        right = ttk.Frame(body)
        right.pack(side=LEFT, fill=BOTH, expand=True, padx=(5, 0))
        panel = self._panel(left, "Severity distribution")
        self.severity_chart = tk.Canvas(panel, height=235, bg="#111c2e", highlightthickness=0)
        self.severity_chart.pack(fill=BOTH, expand=True)
        self.severity_chart.bind("<Configure>", lambda _event: self._draw_severity_chart(self._current_severity_counts()))

        panel = self._panel(right, "Recent scan activity")
        self.dashboard_history_tree = ttk.Treeview(panel, columns=("time", "operation", "status", "duration"), show="headings", height=8)
        for col, title, width in [("time", "Time", 145), ("operation", "Operation", 180), ("status", "Status", 90), ("duration", "Duration", 85)]:
            self.dashboard_history_tree.heading(col, text=title)
            self.dashboard_history_tree.column(col, width=width, anchor="w")
        self.dashboard_history_tree.pack(fill=BOTH, expand=True)
        actions = ttk.Frame(panel, style="Panel.TFrame")
        actions.pack(fill=X, pady=(7, 0))
        ttk.Button(actions, text="Finding Analyzer", style="Primary.TButton", command=lambda: self.notebook.select(self.tabs["findings"])).pack(side=LEFT)
        ttk.Button(actions, text="Compare Scans", style="Secondary.TButton", command=lambda: self.notebook.select(self.tabs["compare"])).pack(side=LEFT, padx=5)
        ttk.Button(actions, text="Refresh", style="Secondary.TButton", command=self._refresh_dashboard).pack(side=RIGHT)

    def _build_findings_tab(self, parent):
        controls = self._panel(parent, "Finding Analyzer · Nuclei result analysis")
        row = ttk.Frame(controls, style="Panel.TFrame")
        row.pack(fill=X)
        ttk.Button(row, text="Import JSONL / JSON / SARIF / TXT", style="Primary.TButton", command=self.import_findings).pack(side=LEFT)
        ttk.Button(row, text="Refresh Current", style="Secondary.TButton", command=self.refresh_current_findings).pack(side=LEFT, padx=5)
        self.findings_source_var = StringVar(value="Belum ada laporan dimuat")
        ttk.Label(controls, textvariable=self.findings_source_var, style="Muted.TLabel").pack(anchor="w", pady=(6, 0))
        filterbar = ttk.Frame(controls, style="Panel.TFrame")
        filterbar.pack(fill=X, pady=(7, 0))
        self.findings_severity_var = StringVar(value="All")
        self.findings_search_var = StringVar(value="")
        ttk.Label(filterbar, text="Severity", style="Panel.TLabel").pack(side=LEFT)
        severity_box = ttk.Combobox(filterbar, textvariable=self.findings_severity_var, values=["All"] + SEVERITY_ORDER, state="readonly", width=12)
        severity_box.pack(side=LEFT, padx=(5, 12))
        severity_box.bind("<<ComboboxSelected>>", lambda _event: self._refresh_findings_view())
        ttk.Label(filterbar, text="Search", style="Panel.TLabel").pack(side=LEFT)
        search_entry = ttk.Entry(filterbar, textvariable=self.findings_search_var, width=34)
        search_entry.pack(side=LEFT, fill=X, expand=True, padx=(5, 5))
        search_entry.bind("<KeyRelease>", lambda _event: self._refresh_findings_view())
        ttk.Button(filterbar, text="Clear", style="Secondary.TButton", command=self._clear_finding_filters).pack(side=LEFT)
        self.findings_filter_count = ttk.Label(controls, text="0 findings", style="Muted.TLabel")
        self.findings_filter_count.pack(anchor="w", pady=(3, 0))
        body = ttk.Frame(parent)
        body.pack(fill=BOTH, expand=True, padx=8, pady=8)
        left = ttk.Frame(body)
        left.pack(side=LEFT, fill=BOTH, expand=True, padx=(0, 5))
        right = ttk.Frame(body)
        right.pack(side=LEFT, fill=BOTH, expand=True, padx=(5, 0))
        panel = self._panel(left, "Findings")
        self.findings_tree = ttk.Treeview(panel, columns=("severity", "template", "host", "matcher"), show="headings", height=18)
        for col, title, width in [("severity", "Severity", 85), ("template", "Template / Name", 230), ("host", "Host / Matched At", 260), ("matcher", "Matcher", 110)]:
            self.findings_tree.heading(col, text=title)
            self.findings_tree.column(col, width=width, anchor="w")
        self.findings_tree.pack(fill=BOTH, expand=True)
        self.findings_tree.bind("<<TreeviewSelect>>", self._show_finding_details)

        panel = self._panel(right, "Finding details · normalized fields only")
        self.finding_detail_text = ScrolledText(panel, height=15, bg="#08111e", fg="#d4deeb", insertbackground="#ffffff", relief="flat", wrap="word", font=("DejaVu Sans Mono", 8), padx=8, pady=8)
        self.finding_detail_text.pack(fill=BOTH, expand=True)
        self.finding_detail_text.insert("1.0", "Pilih temuan untuk melihat metadata yang dinormalisasi.\nRaw HTTP request/response dan credential tidak ditampilkan.")
        self.finding_detail_text.configure(state="disabled")

        panel = self._panel(right, "Report Builder")
        self.report_format_var = StringVar(value="HTML report")
        ttk.Label(panel, text="Format ekspor", style="Panel.TLabel").pack(anchor="w")
        ttk.Combobox(panel, textvariable=self.report_format_var, values=["HTML report", "CSV findings", "JSON findings"], state="readonly").pack(fill=X, pady=(3, 6))
        ttk.Button(panel, text="Export Report", style="Primary.TButton", command=self.export_finding_report).pack(anchor="w")
        ttk.Label(panel, text="HTML report dapat dibuka di browser dan dicetak ke PDF.", style="Muted.TLabel", wraplength=360).pack(anchor="w", pady=(6, 0))

    def _build_compare_tab(self, parent):
        panel = self._panel(parent, "Compare Scans · Baseline vs Current")
        self.compare_left_var = StringVar(value="")
        self.compare_right_var = StringVar(value="")
        for label, variable, callback in [
            ("Baseline report", self.compare_left_var, self.choose_compare_left),
            ("Current report", self.compare_right_var, self.choose_compare_right),
        ]:
            box = ttk.Frame(panel, style="Panel.TFrame")
            box.pack(fill=X, pady=4)
            ttk.Label(box, text=label, style="Panel.TLabel").pack(anchor="w")
            line = ttk.Frame(box, style="Panel.TFrame")
            line.pack(fill=X, pady=(2, 0))
            ttk.Entry(line, textvariable=variable).pack(side=LEFT, fill=X, expand=True)
            ttk.Button(line, text="Browse", style="Secondary.TButton", command=callback).pack(side=LEFT, padx=(5, 0))
        ttk.Button(panel, text="Compare Reports", style="Primary.TButton", command=self.compare_reports).pack(anchor="w", pady=(7, 0))
        self.compare_summary = ttk.Label(panel, text="Pilih dua laporan Nuclei untuk dibandingkan.", style="Section.TLabel")
        self.compare_summary.pack(anchor="w", pady=(10, 0))
        self.compare_tree = ttk.Treeview(panel, columns=("change", "severity", "template", "host"), show="headings", height=17)
        for col, title, width in [("change", "Change", 110), ("severity", "Severity", 90), ("template", "Template / Name", 240), ("host", "Host / Matched At", 340)]:
            self.compare_tree.heading(col, text=title)
            self.compare_tree.column(col, width=width, anchor="w")
        self.compare_tree.pack(fill=BOTH, expand=True, pady=(8, 0))
        ttk.Button(panel, text="Export Comparison CSV", style="Secondary.TButton", command=self.export_comparison).pack(anchor="w", pady=(7, 0))

    def _set_dashboard_progress(self, active: bool):
        if not hasattr(self, "dashboard_progress"):
            return
        if active and not self.dashboard_progress_active:
            self.dashboard_progress.start(12)
            self.dashboard_progress_active = True
        elif not active and self.dashboard_progress_active:
            self.dashboard_progress.stop()
            self.dashboard_progress_active = False
        self._update_dashboard_clock()

    def _update_dashboard_clock(self):
        if not hasattr(self, "dashboard_elapsed"):
            return
        if self.operation_started_at and self.running:
            elapsed = max(0, int(time.time() - self.operation_started_at))
            hours, remainder = divmod(elapsed, 3600)
            minutes, seconds = divmod(remainder, 60)
            self.dashboard_elapsed.configure(text=f"Durasi: {hours:02d}:{minutes:02d}:{seconds:02d}")
            self.root.after(1000, self._update_dashboard_clock)
        elif not self.running:
            self.dashboard_elapsed.configure(text="Durasi: —")

    def _ingest_live_output(self, text: str):
        if not text:
            return
        self.live_log_count += text.count("\n") or 1
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            item = None
            if line.startswith("{"):
                try:
                    value = json.loads(line)
                    if isinstance(value, dict) and ("template-id" in value or "templateID" in value or "templateId" in value):
                        item = normalize_finding(value)
                except json.JSONDecodeError:
                    pass
            if item:
                key = finding_fingerprint(item)
                if key not in self.live_finding_keys:
                    self.live_finding_keys.add(key)
                    severity = item["severity"]
                    self.live_counts[severity] = self.live_counts.get(severity, 0) + 1
            else:
                match = re.search(r"\[(critical|high|medium|low|info|unknown)\]", line, re.I)
                if match and line not in self.live_finding_keys:
                    self.live_finding_keys.add(line)
                    severity = match.group(1).lower()
                    self.live_counts[severity] = self.live_counts.get(severity, 0) + 1
        self._update_live_kpis()

    def _update_live_kpis(self):
        if not hasattr(self, "dashboard_kpis"):
            return
        total = sum(self.live_counts.values())
        self.dashboard_kpis["total"].configure(text=str(total))
        for severity in ("critical", "high", "medium", "low", "info"):
            self.dashboard_kpis[severity].configure(text=str(self.live_counts.get(severity, 0)))

    def _current_severity_counts(self):
        counts = {severity: 0 for severity in SEVERITY_ORDER}
        for item in self.findings:
            severity = item.get("severity", "unknown")
            counts[severity if severity in counts else "unknown"] += 1
        return counts

    def _refresh_dashboard(self):
        if not hasattr(self, "dashboard_history_tree"):
            return
        for row in self.dashboard_history_tree.get_children():
            self.dashboard_history_tree.delete(row)
        for index, item in enumerate(self.history[:12]):
            duration = item.get("duration_seconds")
            duration_text = f"{duration:.1f}s" if isinstance(duration, (int, float)) else "—"
            self.dashboard_history_tree.insert("", END, iid=f"dash_{index}", values=(item.get("time", ""), item.get("profile", ""), item.get("status", ""), duration_text))
        counts = self._current_severity_counts()
        for severity in ("critical", "high", "medium", "low", "info"):
            self.dashboard_kpis[severity].configure(text=str(counts[severity]))
        self.dashboard_kpis["total"].configure(text=str(len(self.findings)))
        self._draw_severity_chart(counts)
        source = self.findings_source or "belum ada laporan yang dimuat"
        self.dashboard_source_label.configure(text=f"Sumber temuan: {source}")
        if not self.running:
            self.dashboard_scan_state.configure(text=f"IDLE · {len(self.history)} operasi tersimpan")

    def _draw_severity_chart(self, counts: dict):
        if not hasattr(self, "severity_chart"):
            return
        canvas = self.severity_chart
        canvas.delete("all")
        width = max(canvas.winfo_width(), 420)
        max_count = max([counts.get(sev, 0) for sev in SEVERITY_ORDER] + [1])
        canvas.create_text(16, 12, text="Jumlah temuan per severity", fill="#cbd5e1", anchor="nw", font=("DejaVu Sans", 9, "bold"))
        y = 48
        bar_left, bar_max = 100, max(150, width - 180)
        for severity in SEVERITY_ORDER:
            count = counts.get(severity, 0)
            canvas.create_text(12, y + 8, text=severity.upper(), fill="#cbd5e1", anchor="w", font=("DejaVu Sans", 8, "bold"))
            canvas.create_rectangle(bar_left, y, bar_left + bar_max, y + 17, fill="#1e293b", outline="")
            amount = int(bar_max * count / max_count) if count else 0
            if amount:
                canvas.create_rectangle(bar_left, y, bar_left + amount, y + 17, fill=SEVERITY_COLORS[severity], outline="")
            canvas.create_text(bar_left + bar_max + 8, y + 8, text=str(count), fill="#e2e8f0", anchor="w", font=("DejaVu Sans", 8))
            y += 31
        canvas.create_text(12, y + 8, text=f"Total: {sum(counts.values())}", fill="#7dd3fc", anchor="w", font=("DejaVu Sans", 9, "bold"))

    def import_findings(self):
        path = filedialog.askopenfilename(title="Import Nuclei report", filetypes=[("Nuclei reports", "*.jsonl *.ndjson *.json *.sarif *.txt *.log"), ("All files", "*.*")])
        if path:
            self.load_findings_path(path)

    def load_findings_path(self, path: str, record_snapshot: bool = True):
        try:
            self.findings = read_findings_file(path)
            self.findings_source = str(Path(path).expanduser())
            self._refresh_findings_view()
            self._refresh_dashboard()
            if record_snapshot:
                snapshot_id = self.store.record_snapshot(self.findings, self.findings_source, "Imported report")
                self._refresh_ultimate_views()
                self.status_label.configure(text=f"Memuat {len(self.findings)} temuan; snapshot #{snapshot_id} tersimpan di portfolio.")
            else:
                self.status_label.configure(text=f"Memuat ulang {len(self.findings)} temuan dari laporan.")
            self.notebook.select(self.tabs["findings"])
        except Exception as exc:
            messagebox.showerror(APP_NAME, f"Gagal membaca laporan:\n{exc}")

    def refresh_current_findings(self):
        if self.findings_source:
            self.load_findings_path(self.findings_source, record_snapshot=False)
        else:
            self.import_findings()

    def _refresh_findings_view(self):
        if not hasattr(self, "findings_tree"):
            return
        self.findings_tree.delete(*self.findings_tree.get_children())
        severity_filter = self.findings_severity_var.get() if hasattr(self, "findings_severity_var") else "All"
        search = self.findings_search_var.get().strip().casefold() if hasattr(self, "findings_search_var") else ""
        visible = 0
        for index, item in enumerate(self.findings):
            if severity_filter != "All" and item.get("severity") != severity_filter:
                continue
            searchable = " ".join([
                str(item.get("template_id", "")), str(item.get("name", "")),
                str(item.get("host", "")), str(item.get("matched_at", "")),
                str(item.get("matcher", "")), " ".join(item.get("tags", [])),
            ]).casefold()
            if search and search not in searchable:
                continue
            self.findings_tree.insert("", END, iid=str(index), values=(item.get("severity", "unknown").upper(), item.get("name", ""), item.get("matched_at") or item.get("host", ""), item.get("matcher", "")))
            visible += 1
        self.findings_source_var.set(f"{len(self.findings)} total · {self.findings_source}")
        if hasattr(self, "findings_filter_count"):
            self.findings_filter_count.configure(text=f"Showing {visible} of {len(self.findings)} findings")

    def _clear_finding_filters(self):
        self.findings_severity_var.set("All")
        self.findings_search_var.set("")
        self._refresh_findings_view()

    def _show_finding_details(self, _event=None):
        selected = self.findings_tree.selection()
        if not selected:
            return
        try:
            item = self.findings[int(selected[0])]
        except (ValueError, IndexError):
            return
        lines = [
            f"Severity     : {item.get('severity', '')}",
            f"Template ID  : {item.get('template_id', '')}",
            f"Name         : {item.get('name', '')}",
            f"Protocol     : {item.get('protocol', '')}",
            f"Host         : {item.get('host', '')}",
            f"Matched At   : {item.get('matched_at', '')}",
            f"Matcher      : {item.get('matcher', '')}",
            f"Timestamp    : {item.get('timestamp', '')}",
            f"Tags         : {', '.join(item.get('tags', []))}",
            "", "Description:", item.get("description", ""), "",
            "Extracted results:", *item.get("extracted", []), "",
            "References:", *item.get("reference", []), "",
            "Catatan: raw HTTP request/response dan credential tidak ditampilkan.",
        ]
        self.finding_detail_text.configure(state="normal")
        self.finding_detail_text.delete("1.0", END)
        self.finding_detail_text.insert("1.0", "\n".join(lines))
        self.finding_detail_text.configure(state="disabled")

    def export_finding_report(self):
        if not self.findings:
            messagebox.showinfo(APP_NAME, "Belum ada findings. Import laporan JSONL/JSON/SARIF/TXT terlebih dahulu.")
            return
        fmt = self.report_format_var.get()
        ext = {"HTML report": ".html", "CSV findings": ".csv", "JSON findings": ".json"}.get(fmt, ".html")
        path = filedialog.asksaveasfilename(title="Export findings report", defaultextension=ext, initialfile=f"nuclex_findings_{datetime.now().strftime('%Y%m%d_%H%M%S')}{ext}", filetypes=[(fmt, f"*{ext}")])
        if not path:
            return
        try:
            export_findings(Path(path), self.findings, fmt)
            messagebox.showinfo(APP_NAME, f"Laporan berhasil disimpan:\n{path}")
        except Exception as exc:
            messagebox.showerror(APP_NAME, f"Gagal mengekspor laporan:\n{exc}")

    def choose_compare_left(self):
        path = filedialog.askopenfilename(title="Pilih baseline report", filetypes=[("Report files", "*.jsonl *.ndjson *.json *.sarif *.txt *.log"), ("All files", "*.*")])
        if path:
            self.compare_left_var.set(path)

    def choose_compare_right(self):
        path = filedialog.askopenfilename(title="Pilih current report", filetypes=[("Report files", "*.jsonl *.ndjson *.json *.sarif *.txt *.log"), ("All files", "*.*")])
        if path:
            self.compare_right_var.set(path)

    def compare_reports(self):
        left, right = self.compare_left_var.get().strip(), self.compare_right_var.get().strip()
        if not left or not right:
            messagebox.showwarning(APP_NAME, "Pilih baseline dan current report terlebih dahulu.")
            return
        try:
            self.compare_left_findings = read_findings_file(left)
            self.compare_right_findings = read_findings_file(right)
            diff = compare_finding_sets(self.compare_left_findings, self.compare_right_findings)
            self.compare_tree.delete(*self.compare_tree.get_children())
            for label in ("NEW", "RESOLVED", "UNCHANGED"):
                rows = sorted(diff[label.lower()], key=lambda item: (SEVERITY_ORDER.index(item.get("severity", "unknown")) if item.get("severity") in SEVERITY_ORDER else 99, item.get("template_id", "")))
                for item in rows:
                    self.compare_tree.insert("", END, values=(label, item.get("severity", "unknown").upper(), item.get("name", item.get("template_id", "")), item.get("matched_at") or item.get("host", "")))
            self.compare_summary.configure(text=f"NEW: {len(diff['new'])}   ·   RESOLVED: {len(diff['resolved'])}   ·   UNCHANGED: {len(diff['unchanged'])}")
            self._last_comparison = diff
            self._last_comparison_meta = {"baseline": left, "current": right, "created": datetime.now().isoformat(timespec="seconds")}
        except Exception as exc:
            messagebox.showerror(APP_NAME, f"Gagal membandingkan laporan:\n{exc}")

    def export_comparison(self):
        if not self._last_comparison:
            messagebox.showinfo(APP_NAME, "Jalankan Compare Reports terlebih dahulu.")
            return
        path = filedialog.asksaveasfilename(title="Export comparison", defaultextension=".csv", initialfile="nuclex_comparison.csv", filetypes=[("CSV", "*.csv")])
        if not path:
            return
        rows = []
        for label in ("new", "resolved", "unchanged"):
            for item in self._last_comparison[label]:
                rows.append({"change": label.upper(), **item})
        try:
            write_findings_csv(Path(path), rows)
            messagebox.showinfo(APP_NAME, f"Comparison disimpan:\n{path}")
        except Exception as exc:
            messagebox.showerror(APP_NAME, str(exc))

    def analyze_selected_history(self):
        selected = self.history_tree.selection()
        if not selected:
            messagebox.showinfo(APP_NAME, "Pilih baris riwayat terlebih dahulu.")
            return
        try:
            index = int(selected[0])
            output = self.history[index].get("output", "")
            if not output:
                raise ValueError("Riwayat ini tidak memiliki file output.")
            self.load_findings_path(output)
        except Exception as exc:
            messagebox.showerror(APP_NAME, str(exc))

    # ----- Ultimate portfolio / triage / asset / scope / plan modules -----
    def _build_ultimate_tab(self, parent):
        intro = self._panel(parent, "Ultimate Portfolio · Persistent Nuclei finding inventory")
        ttk.Label(intro, text="Ringkasan lintas laporan yang sudah diimpor atau dihasilkan oleh scan Nuclei. Status temuan disimpan lokal dalam database SQLite.", style="Panel.TLabel", wraplength=1000).pack(anchor="w")
        actions = ttk.Frame(intro, style="Panel.TFrame")
        actions.pack(fill=X, pady=(8, 0))
        ttk.Button(actions, text="Refresh Portfolio", style="Secondary.TButton", command=self._refresh_ultimate_views).pack(side=LEFT)
        ttk.Button(actions, text="Executive HTML Report", style="Primary.TButton", command=self.export_executive_report).pack(side=LEFT, padx=5)
        ttk.Button(actions, text="Backup Database", style="Secondary.TButton", command=self.backup_ultimate_database).pack(side=LEFT)
        ttk.Button(actions, text="Restore Backup", style="Secondary.TButton", command=self.restore_ultimate_database).pack(side=LEFT, padx=5)
        ttk.Button(actions, text="Open Triage", style="Secondary.TButton", command=lambda: self.notebook.select(self.tabs["triage"])).pack(side=RIGHT)

        cards = ttk.Frame(parent)
        cards.pack(fill=X, padx=8, pady=8)
        self.ultimate_kpis = {}
        specs = [
            ("total", "TRACKED FINDINGS", "#7dd3fc"), ("open_count", "OPEN", "#f97316"),
            ("urgent", "OPEN HIGH / CRITICAL", "#ef4444"), ("fixed", "FIXED", "#22c55e"),
            ("assets", "ASSETS", "#a78bfa"), ("scans", "REPORT SNAPSHOTS", "#eab308"),
            ("overdue", "OVERDUE", "#fb7185"), ("accepted", "ACCEPTED RISK", "#94a3b8"),
        ]
        for idx, (key, title, color) in enumerate(specs):
            card = ttk.Frame(cards, style="Panel.TFrame", padding=10)
            card.grid(row=idx // 4, column=idx % 4, sticky="nsew", padx=3, pady=3)
            cards.columnconfigure(idx % 4, weight=1)
            ttk.Label(card, text=title, style="Muted.TLabel").pack(anchor="w")
            label = ttk.Label(card, text="0", font=("DejaVu Sans", 19, "bold"), foreground=color, background="#111c2e")
            label.pack(anchor="w", pady=(4, 0))
            self.ultimate_kpis[key] = label

        body = ttk.Frame(parent)
        body.pack(fill=BOTH, expand=True, padx=8, pady=(0, 8))
        left = ttk.Frame(body)
        left.pack(side=LEFT, fill=BOTH, expand=True, padx=(0, 5))
        right = ttk.Frame(body)
        right.pack(side=LEFT, fill=BOTH, expand=True, padx=(5, 0))
        trend_panel = self._panel(left, "30-day imported finding trend")
        self.ultimate_trend_canvas = tk.Canvas(trend_panel, height=250, bg="#111c2e", highlightthickness=0)
        self.ultimate_trend_canvas.pack(fill=BOTH, expand=True)
        self.ultimate_trend_canvas.bind("<Configure>", lambda _event: self._draw_ultimate_trend())
        scans_panel = self._panel(right, "Recent report snapshots")
        self.ultimate_scans_tree = ttk.Treeview(scans_panel, columns=("created", "label", "total", "critical", "high", "source"), show="headings", height=11)
        for col, title, width in [("created", "Imported", 135), ("label", "Operation", 125), ("total", "Total", 55), ("critical", "Crit", 45), ("high", "High", 45), ("source", "Source file", 170)]:
            self.ultimate_scans_tree.heading(col, text=title)
            self.ultimate_scans_tree.column(col, width=width, anchor="w")
        self.ultimate_scans_tree.pack(fill=BOTH, expand=True)
        ttk.Label(scans_panel, text="Setiap import/hasil scan membuat snapshot. Finding yang tidak muncul pada scan berikutnya tidak otomatis ditandai Fixed.", style="Muted.TLabel", wraplength=430).pack(anchor="w", pady=(6, 0))

    def _build_triage_tab(self, parent):
        controls = self._panel(parent, "Finding Case Management · Triage & remediation tracking")
        bar = ttk.Frame(controls, style="Panel.TFrame")
        bar.pack(fill=X)
        self.triage_search_var = StringVar(value="")
        self.triage_severity_var = StringVar(value="All")
        self.triage_status_filter_var = StringVar(value="All")
        ttk.Label(bar, text="Search", style="Panel.TLabel").pack(side=LEFT)
        search = ttk.Entry(bar, textvariable=self.triage_search_var, width=28)
        search.pack(side=LEFT, padx=(5, 12))
        search.bind("<KeyRelease>", lambda _e: self._refresh_triage_tree())
        ttk.Label(bar, text="Severity", style="Panel.TLabel").pack(side=LEFT)
        sev = ttk.Combobox(bar, textvariable=self.triage_severity_var, values=["All"] + SEVERITY_ORDER, state="readonly", width=11)
        sev.pack(side=LEFT, padx=5)
        sev.bind("<<ComboboxSelected>>", lambda _e: self._refresh_triage_tree())
        ttk.Label(bar, text="Status", style="Panel.TLabel").pack(side=LEFT)
        status = ttk.Combobox(bar, textvariable=self.triage_status_filter_var, values=["All"] + list(FINDING_STATUSES), state="readonly", width=17)
        status.pack(side=LEFT, padx=5)
        status.bind("<<ComboboxSelected>>", lambda _e: self._refresh_triage_tree())
        ttk.Button(bar, text="Refresh", style="Secondary.TButton", command=self._refresh_triage_tree).pack(side=RIGHT)
        ttk.Button(bar, text="Export Triage CSV", style="Secondary.TButton", command=self.export_triage_csv).pack(side=RIGHT, padx=5)

        body = ttk.Frame(parent)
        body.pack(fill=BOTH, expand=True, padx=8, pady=8)
        left = ttk.Frame(body)
        left.pack(side=LEFT, fill=BOTH, expand=True, padx=(0, 5))
        right = ttk.Frame(body)
        right.pack(side=LEFT, fill=BOTH, expand=True, padx=(5, 0))
        list_panel = self._panel(left, "Tracked findings")
        self.triage_count_label = ttk.Label(list_panel, text="0 cases", style="Muted.TLabel")
        self.triage_count_label.pack(anchor="w", pady=(0, 5))
        self.triage_tree = ttk.Treeview(list_panel, columns=("severity", "status", "priority", "template", "host", "assignee", "last_seen"), show="headings", height=19)
        for col, title, width in [("severity", "Severity", 75), ("status", "Status", 100), ("priority", "Priority", 60), ("template", "Template / Name", 180), ("host", "Host", 150), ("assignee", "Assignee", 100), ("last_seen", "Last Seen", 130)]:
            self.triage_tree.heading(col, text=title)
            self.triage_tree.column(col, width=width, anchor="w")
        self.triage_tree.pack(fill=BOTH, expand=True)
        self.triage_tree.bind("<<TreeviewSelect>>", self._select_triage_finding)

        edit_panel = self._panel(right, "Case details & remediation")
        self.triage_detail_text = ScrolledText(edit_panel, height=7, bg="#08111e", fg="#d4deeb", insertbackground="#ffffff", relief="flat", wrap="word", font=("DejaVu Sans Mono", 8), padx=7, pady=7)
        self.triage_detail_text.pack(fill=X, expand=False)
        self.triage_detail_text.insert("1.0", "Pilih finding dari daftar untuk mengelola status dan remediation.")
        self.triage_detail_text.configure(state="disabled")
        grid = ttk.Frame(edit_panel, style="Panel.TFrame")
        grid.pack(fill=X, pady=(7, 2))
        self.triage_status_var = StringVar(value="Open")
        self.triage_priority_var = StringVar(value="P3")
        self.triage_assignee_var = StringVar(value="")
        self.triage_due_var = StringVar(value="")
        self.triage_labels_var = StringVar(value="")
        for label, var, values, width in [
            ("Status", self.triage_status_var, list(FINDING_STATUSES), 18),
            ("Priority", self.triage_priority_var, list(FINDING_PRIORITIES), 8),
        ]:
            cell = ttk.Frame(grid, style="Panel.TFrame"); cell.pack(side=LEFT, fill=X, expand=True, padx=(0, 5))
            ttk.Label(cell, text=label, style="Panel.TLabel").pack(anchor="w")
            ttk.Combobox(cell, textvariable=var, values=values, state="readonly", width=width).pack(fill=X)
        for label, var in [("Assignee", self.triage_assignee_var), ("Due date (YYYY-MM-DD)", self.triage_due_var), ("Labels (comma separated)", self.triage_labels_var)]:
            cell = ttk.Frame(edit_panel, style="Panel.TFrame"); cell.pack(fill=X, pady=3)
            ttk.Label(cell, text=label, style="Panel.TLabel").pack(anchor="w")
            ttk.Entry(cell, textvariable=var).pack(fill=X)
        ttk.Label(edit_panel, text="Analyst notes", style="Panel.TLabel").pack(anchor="w", pady=(5, 0))
        self.triage_notes_text = ScrolledText(edit_panel, height=5, bg="#08111e", fg="#d4deeb", insertbackground="#ffffff", relief="flat", wrap="word", font=("DejaVu Sans", 8), padx=7, pady=7)
        self.triage_notes_text.pack(fill=X, pady=(3, 5))
        ttk.Label(edit_panel, text="Remediation / follow-up", style="Panel.TLabel").pack(anchor="w")
        self.triage_remediation_text = ScrolledText(edit_panel, height=4, bg="#08111e", fg="#d4deeb", insertbackground="#ffffff", relief="flat", wrap="word", font=("DejaVu Sans", 8), padx=7, pady=7)
        self.triage_remediation_text.pack(fill=X, pady=(3, 5))
        actions = ttk.Frame(edit_panel, style="Panel.TFrame"); actions.pack(fill=X, pady=4)
        ttk.Button(actions, text="Save Case", style="Primary.TButton", command=self.save_triage_case).pack(side=LEFT)
        ttk.Button(actions, text="Mark Fixed", style="Secondary.TButton", command=lambda: self.save_triage_case("Fixed")).pack(side=LEFT, padx=5)
        ttk.Button(actions, text="Mark False Positive", style="Secondary.TButton", command=lambda: self.save_triage_case("False Positive")).pack(side=LEFT)
        ttk.Label(edit_panel, text="Activity history", style="Panel.TLabel").pack(anchor="w", pady=(6, 0))
        self.triage_events_text = ScrolledText(edit_panel, height=5, bg="#08111e", fg="#9fb4c9", relief="flat", wrap="word", font=("DejaVu Sans Mono", 7), padx=7, pady=7)
        self.triage_events_text.pack(fill=X, pady=(3, 0))
        self.triage_events_text.configure(state="disabled")

    def _build_assets_tab(self, parent):
        panel = self._panel(parent, "Asset Inventory · Hosts discovered in imported Nuclei findings")
        ttk.Label(panel, text="Aset ditemukan dari host pada laporan. Scope status Unknown sampai kamu klasifikasikan; inventaris ini tidak melakukan scanning sendiri.", style="Panel.TLabel", wraplength=1000).pack(anchor="w")
        body = ttk.Frame(parent); body.pack(fill=BOTH, expand=True, padx=8, pady=8)
        left = ttk.Frame(body); left.pack(side=LEFT, fill=BOTH, expand=True, padx=(0, 5))
        right = ttk.Frame(body); right.pack(side=LEFT, fill=BOTH, expand=True, padx=(5, 0))
        listing = self._panel(left, "Assets")
        row = ttk.Frame(listing, style="Panel.TFrame"); row.pack(fill=X, pady=(0, 5))
        self.asset_search_var = StringVar(value="")
        entry = ttk.Entry(row, textvariable=self.asset_search_var); entry.pack(side=LEFT, fill=X, expand=True)
        entry.bind("<KeyRelease>", lambda _e: self._refresh_assets_tree())
        ttk.Button(row, text="Refresh", style="Secondary.TButton", command=self._refresh_assets_tree).pack(side=LEFT, padx=5)
        self.assets_tree = ttk.Treeview(listing, columns=("host", "scope", "environment", "owner", "last_seen"), show="headings", height=22)
        for col, title, width in [("host", "Host", 200), ("scope", "Scope", 100), ("environment", "Environment", 100), ("owner", "Owner", 120), ("last_seen", "Last Seen", 140)]:
            self.assets_tree.heading(col, text=title); self.assets_tree.column(col, width=width, anchor="w")
        self.assets_tree.pack(fill=BOTH, expand=True)
        self.assets_tree.bind("<<TreeviewSelect>>", self._select_asset)
        editor = self._panel(right, "Asset details")
        self.asset_host_var = StringVar(value="")
        self.asset_owner_var = StringVar(value="")
        self.asset_environment_var = StringVar(value="Unknown")
        self.asset_scope_status_var = StringVar(value="Unknown")
        for label, var in [("Hostname / IP", self.asset_host_var), ("Owner / team", self.asset_owner_var), ("Environment", self.asset_environment_var)]:
            ttk.Label(editor, text=label, style="Panel.TLabel").pack(anchor="w", pady=(4, 0)); ttk.Entry(editor, textvariable=var).pack(fill=X)
        ttk.Label(editor, text="Scope classification", style="Panel.TLabel").pack(anchor="w", pady=(5, 0))
        ttk.Combobox(editor, textvariable=self.asset_scope_status_var, values=list(ASSET_SCOPE_STATUSES), state="readonly").pack(fill=X)
        ttk.Label(editor, text="Notes", style="Panel.TLabel").pack(anchor="w", pady=(5, 0))
        self.asset_notes_text = ScrolledText(editor, height=10, bg="#08111e", fg="#d4deeb", insertbackground="#ffffff", relief="flat", wrap="word", font=("DejaVu Sans", 8), padx=7, pady=7)
        self.asset_notes_text.pack(fill=BOTH, expand=True, pady=(3, 5))
        row = ttk.Frame(editor, style="Panel.TFrame"); row.pack(fill=X)
        ttk.Button(row, text="Save Asset", style="Primary.TButton", command=self.save_asset).pack(side=LEFT)
        ttk.Button(row, text="Delete Asset", style="Danger.TButton", command=self.delete_asset).pack(side=LEFT, padx=5)
        ttk.Button(row, text="Clear", style="Secondary.TButton", command=self.clear_asset_form).pack(side=LEFT)

    def _build_scope_tab(self, parent):
        panel = self._panel(parent, "Authorized Scope Registry · Optional pre-scan allowlist")
        ttk.Checkbutton(panel, text="Require every scan target to match a registered scope entry", variable=self.scope_enforce, command=self._save_ultimate_settings).pack(anchor="w")
        ttk.Label(panel, text="When enabled, NucLeX blocks scan command generation for any target not matching an enabled Domain, Hostname, or CIDR entry. Resume-file scans are blocked because their full target set cannot be checked here.", style="Panel.TLabel", wraplength=1000).pack(anchor="w", pady=(5, 0))
        body = ttk.Frame(parent); body.pack(fill=BOTH, expand=True, padx=8, pady=8)
        left = ttk.Frame(body); left.pack(side=LEFT, fill=BOTH, expand=True, padx=(0, 5))
        right = ttk.Frame(body); right.pack(side=LEFT, fill=BOTH, expand=True, padx=(5, 0))
        listing = self._panel(left, "Registered scope entries")
        self.scope_tree = ttk.Treeview(listing, columns=("type", "value", "description", "enabled"), show="headings", height=19)
        for col, title, width in [("type", "Type", 100), ("value", "Value", 200), ("description", "Description", 180), ("enabled", "Enabled", 65)]:
            self.scope_tree.heading(col, text=title); self.scope_tree.column(col, width=width, anchor="w")
        self.scope_tree.pack(fill=BOTH, expand=True)
        self.scope_tree.bind("<<TreeviewSelect>>", self._select_scope_entry)
        actions = ttk.Frame(listing, style="Panel.TFrame"); actions.pack(fill=X, pady=(6, 0))
        ttk.Button(actions, text="Delete Selected", style="Danger.TButton", command=self.delete_scope_entry).pack(side=LEFT)
        editor = self._panel(right, "Add scope entry")
        self.scope_value_var = StringVar(value="")
        self.scope_type_var = StringVar(value="Domain")
        self.scope_description_var = StringVar(value="")
        ttk.Label(editor, text="Value", style="Panel.TLabel").pack(anchor="w"); ttk.Entry(editor, textvariable=self.scope_value_var).pack(fill=X)
        ttk.Label(editor, text="Type", style="Panel.TLabel").pack(anchor="w", pady=(5, 0)); ttk.Combobox(editor, textvariable=self.scope_type_var, values=list(SCOPE_TYPES), state="readonly").pack(fill=X)
        ttk.Label(editor, text="Description", style="Panel.TLabel").pack(anchor="w", pady=(5, 0)); ttk.Entry(editor, textvariable=self.scope_description_var).pack(fill=X)
        ttk.Button(editor, text="Add to Allowlist", style="Primary.TButton", command=self.add_scope_entry).pack(anchor="w", pady=(8, 0))
        ttk.Separator(editor).pack(fill=X, pady=12)
        ttk.Label(editor, text="Test a target against registered scope", style="Panel.TLabel").pack(anchor="w")
        self.scope_test_var = StringVar(value="")
        ttk.Entry(editor, textvariable=self.scope_test_var).pack(fill=X, pady=(3, 5))
        ttk.Button(editor, text="Check Scope Match", style="Secondary.TButton", command=self.test_scope_target).pack(anchor="w")
        self.scope_result_label = ttk.Label(editor, text="Belum ada pemeriksaan.", style="Muted.TLabel", wraplength=360)
        self.scope_result_label.pack(anchor="w", pady=(8, 0))

    def _build_plans_tab(self, parent):
        panel = self._panel(parent, "Scan Plan Manager · Reusable non-secret Nuclei runbooks")
        ttk.Label(panel, text="Simpan target mode, target/list path, profil, severity, rate limit, dan concurrency. Kredensial, cookie, header, proxy, Interactsh token, serta secret file tidak disimpan di scan plan.", style="Panel.TLabel", wraplength=1000).pack(anchor="w")
        body = ttk.Frame(parent); body.pack(fill=BOTH, expand=True, padx=8, pady=8)
        left = ttk.Frame(body); left.pack(side=LEFT, fill=BOTH, expand=True, padx=(0, 5))
        right = ttk.Frame(body); right.pack(side=LEFT, fill=BOTH, expand=True, padx=(5, 0))
        listing = self._panel(left, "Saved plans")
        self.plans_tree = ttk.Treeview(listing, columns=("name", "profile", "mode", "severity", "updated"), show="headings", height=22)
        for col, title, width in [("name", "Plan", 150), ("profile", "Profile", 130), ("mode", "Target Mode", 115), ("severity", "Severity", 120), ("updated", "Updated", 130)]:
            self.plans_tree.heading(col, text=title); self.plans_tree.column(col, width=width, anchor="w")
        self.plans_tree.pack(fill=BOTH, expand=True)
        self.plans_tree.bind("<<TreeviewSelect>>", self._select_scan_plan)
        row = ttk.Frame(listing, style="Panel.TFrame"); row.pack(fill=X, pady=(6, 0))
        ttk.Button(row, text="Load into Scan Builder", style="Primary.TButton", command=self.load_scan_plan).pack(side=LEFT)
        ttk.Button(row, text="Run Selected Plan", style="Primary.TButton", command=self.run_selected_scan_plan).pack(side=LEFT, padx=5)
        ttk.Button(row, text="Delete Plan", style="Danger.TButton", command=self.delete_scan_plan).pack(side=LEFT, padx=5)
        editor = self._panel(right, "Create / update plan")
        self.plan_name_var = StringVar(value="")
        self.plan_target_mode_var = StringVar(value="Single URL / Host")
        self.plan_target_value_var = StringVar(value="")
        self.plan_profile_var = StringVar(value="Quick Scan")
        self.plan_severity_var = StringVar(value="Profile default")
        self.plan_rate_var = StringVar(value="5")
        self.plan_concurrency_var = StringVar(value="5")
        self.plan_note_var = StringVar(value="")
        for label, var in [("Plan name", self.plan_name_var)]:
            ttk.Label(editor, text=label, style="Panel.TLabel").pack(anchor="w", pady=(4, 0)); ttk.Entry(editor, textvariable=var).pack(fill=X)
        ttk.Label(editor, text="Target mode", style="Panel.TLabel").pack(anchor="w", pady=(5, 0)); ttk.Combobox(editor, textvariable=self.plan_target_mode_var, values=["Single URL / Host", "Target List File"], state="readonly").pack(fill=X)
        ttk.Label(editor, text="Target URL / host or target file path", style="Panel.TLabel").pack(anchor="w", pady=(5, 0))
        target_row = ttk.Frame(editor, style="Panel.TFrame"); target_row.pack(fill=X)
        ttk.Entry(target_row, textvariable=self.plan_target_value_var).pack(side=LEFT, fill=X, expand=True)
        ttk.Button(target_row, text="Browse", style="Secondary.TButton", command=self.choose_plan_target).pack(side=LEFT, padx=(5, 0))
        ttk.Label(editor, text="Scan profile", style="Panel.TLabel").pack(anchor="w", pady=(5, 0)); ttk.Combobox(editor, textvariable=self.plan_profile_var, values=list(PROFILES.keys()), state="readonly").pack(fill=X)
        ttk.Label(editor, text="Severity", style="Panel.TLabel").pack(anchor="w", pady=(5, 0)); ttk.Combobox(editor, textvariable=self.plan_severity_var, values=["Profile default", "All"] + SEVERITY_ORDER + ["medium,high,critical", "high,critical"], state="readonly").pack(fill=X)
        row = ttk.Frame(editor, style="Panel.TFrame"); row.pack(fill=X, pady=(5, 0))
        for label, var in [("Rate limit", self.plan_rate_var), ("Concurrency", self.plan_concurrency_var)]:
            cell = ttk.Frame(row, style="Panel.TFrame"); cell.pack(side=LEFT, fill=X, expand=True, padx=(0, 5))
            ttk.Label(cell, text=label, style="Panel.TLabel").pack(anchor="w"); ttk.Entry(cell, textvariable=var).pack(fill=X)
        ttk.Label(editor, text="Plan note", style="Panel.TLabel").pack(anchor="w", pady=(5, 0)); ttk.Entry(editor, textvariable=self.plan_note_var).pack(fill=X)
        actions = ttk.Frame(editor, style="Panel.TFrame"); actions.pack(fill=X, pady=(9, 0))
        ttk.Button(actions, text="Capture Scan Builder", style="Secondary.TButton", command=self.capture_scan_plan).pack(side=LEFT)
        ttk.Button(actions, text="Save Plan", style="Primary.TButton", command=self.save_scan_plan).pack(side=LEFT, padx=5)
        ttk.Label(editor, text="Loading a plan only populates Scan Builder. It never starts a scan automatically; authorization and final confirmation are still required.", style="Muted.TLabel", wraplength=390).pack(anchor="w", pady=(9, 0))

    def _save_ultimate_settings(self):
        self.ultimate_settings["enforce_scope_allowlist"] = bool(self.scope_enforce.get())
        self._save_json(ULTIMATE_SETTINGS_FILE, self.ultimate_settings)
        if hasattr(self, "scope_result_label"):
            state = "ON — target harus cocok dengan allowlist" if self.scope_enforce.get() else "OFF — allowlist tidak memblokir scan"
            self.scope_result_label.configure(text=f"Scope enforcement: {state}")

    def _refresh_ultimate_views(self):
        if not hasattr(self, "ultimate_kpis"):
            return
        stats = self.store.portfolio_stats()
        for key, label in self.ultimate_kpis.items():
            label.configure(text=f"{stats.get(key, 0):,}")
        if hasattr(self, "ultimate_scans_tree"):
            self.ultimate_scans_tree.delete(*self.ultimate_scans_tree.get_children())
            for scan in self.store.list_scans(30):
                counts = scan.get("severity_counts", {})
                self.ultimate_scans_tree.insert("", END, values=(scan.get("created_at", "")[:16].replace("T", " "), scan.get("run_label", ""), scan.get("total_findings", 0), counts.get("critical", 0), counts.get("high", 0), scan.get("source_name", "")))
        if hasattr(self, "ultimate_trend_canvas"):
            self._draw_ultimate_trend()
        if hasattr(self, "triage_tree"):
            self._refresh_triage_tree()
        if hasattr(self, "assets_tree"):
            self._refresh_assets_tree()
        if hasattr(self, "scope_tree"):
            self._refresh_scope_tree()
        if hasattr(self, "plans_tree"):
            self._refresh_plans_tree()

    def _draw_ultimate_trend(self):
        if not hasattr(self, "ultimate_trend_canvas"):
            return
        canvas = self.ultimate_trend_canvas
        canvas.delete("all")
        width = max(canvas.winfo_width(), 500); height = max(canvas.winfo_height(), 220)
        data = self.store.trend(30)
        plot_left, plot_right, plot_top, plot_bottom = 42, width - 18, 28, height - 34
        canvas.create_text(14, 8, anchor="nw", text="Latest snapshot per day with an imported report", fill="#9fb4c9", font=("DejaVu Sans", 8))
        max_value = max([item["total"] for item in data] + [1])
        canvas.create_line(plot_left, plot_bottom, plot_right, plot_bottom, fill="#42546c")
        step = max(1, (plot_right - plot_left) / max(1, len(data)))
        bar_width = max(3, step * 0.62)
        for idx, item in enumerate(data):
            x = plot_left + idx * step + (step - bar_width) / 2
            total = item["total"]
            bar_h = (plot_bottom - plot_top) * total / max_value if total else 0
            if bar_h:
                canvas.create_rectangle(x, plot_bottom - bar_h, x + bar_width, plot_bottom, fill="#22c99a", outline="")
                if item["critical"]:
                    crit_h = (plot_bottom - plot_top) * item["critical"] / max_value
                    canvas.create_rectangle(x, plot_bottom - crit_h, x + bar_width, plot_bottom, fill="#ef4444", outline="")
            if idx % 5 == 0:
                canvas.create_text(x + bar_width / 2, plot_bottom + 8, text=item["date"][5:], fill="#9fb4c9", font=("DejaVu Sans", 7), anchor="n")
        canvas.create_text(plot_left, plot_top, text=f"Max {max_value}", fill="#9fb4c9", anchor="nw", font=("DejaVu Sans", 7))

    def export_executive_report(self):
        path = filedialog.asksaveasfilename(title="Export NucLeX Executive Report", defaultextension=".html", initialfile=f"nuclex_executive_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html", filetypes=[("HTML report", "*.html")])
        if not path:
            return
        try:
            self.store.export_executive_html(path)
            messagebox.showinfo(APP_NAME, f"Executive report disimpan:\n{path}\n\nBuka di browser lalu Print → Save to PDF bila membutuhkan PDF.")
        except Exception as exc:
            messagebox.showerror(APP_NAME, str(exc))

    def backup_ultimate_database(self):
        path = filedialog.asksaveasfilename(title="Backup NucLeX database", defaultextension=".sqlite3", initialfile=f"nuclex_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.sqlite3", filetypes=[("SQLite database", "*.sqlite3 *.db")])
        if not path:
            return
        try:
            self.store.backup(path)
            messagebox.showinfo(APP_NAME, f"Database backup tersimpan:\n{path}")
        except Exception as exc:
            messagebox.showerror(APP_NAME, str(exc))

    def restore_ultimate_database(self):
        path = filedialog.askopenfilename(title="Pilih backup NucLeX", filetypes=[("SQLite backup", "*.sqlite3 *.db"), ("All files", "*.*")])
        if not path:
            return
        if not messagebox.askyesno(APP_NAME, "Restore akan mengganti database Ultimate saat ini dengan backup yang dipilih. Buat backup database aktif terlebih dahulu jika masih diperlukan. Lanjutkan?"):
            return
        try:
            self.store.restore_backup(path)
            self._refresh_ultimate_views()
            messagebox.showinfo(APP_NAME, "Database NucLeX berhasil dipulihkan dari backup.")
        except Exception as exc:
            messagebox.showerror(APP_NAME, str(exc))

    def _refresh_triage_tree(self):
        if not hasattr(self, "triage_tree"):
            return
        self.triage_tree.delete(*self.triage_tree.get_children())
        self.triage_row_fingerprints.clear()
        rows = self.store.list_findings(self.triage_search_var.get(), self.triage_severity_var.get(), self.triage_status_filter_var.get(), 5000)
        for idx, item in enumerate(rows):
            iid = str(idx); self.triage_row_fingerprints[iid] = item["fingerprint"]
            self.triage_tree.insert("", END, iid=iid, values=(item.get("severity", "").upper(), item.get("status", "Open"), item.get("priority", "P3"), item.get("name") or item.get("template_id"), item.get("host", ""), item.get("assignee", ""), item.get("last_seen", "")[:16].replace("T", " ")))
        self.triage_count_label.configure(text=f"{len(rows)} tracked cases shown (maximum 5,000)")

    def _select_triage_finding(self, _event=None):
        selected = self.triage_tree.selection()
        if not selected:
            return
        fp = self.triage_row_fingerprints.get(selected[0])
        item = self.store.get_finding(fp) if fp else None
        if not item:
            return
        self.selected_triage_fingerprint = fp
        self.triage_status_var.set(item.get("status", "Open")); self.triage_priority_var.set(item.get("priority", "P3"))
        self.triage_assignee_var.set(item.get("assignee", "")); self.triage_due_var.set(item.get("due_date", "")); self.triage_labels_var.set(item.get("labels", ""))
        self.triage_notes_text.delete("1.0", END); self.triage_notes_text.insert("1.0", item.get("notes", ""))
        self.triage_remediation_text.delete("1.0", END); self.triage_remediation_text.insert("1.0", item.get("remediation", ""))
        detail = "\n".join([
            f"Severity: {item.get('severity')}  |  Priority: {item.get('priority')}  |  Status: {item.get('status')}",
            f"Template: {item.get('template_id')} — {item.get('name')}", f"Host: {item.get('host')}",
            f"Matched at: {item.get('matched_at')}", f"Protocol: {item.get('protocol')} | Matcher: {item.get('matcher')}",
            f"First seen: {item.get('first_seen')} | Last seen: {item.get('last_seen')} | Seen in snapshots: {item.get('occurrence_count')}",
            f"Tags: {', '.join(item.get('tags', []))}", "", "Description:", item.get("description", ""),
            "", "Analyst note: scanner output has not been independently verified.",
        ])
        self.triage_detail_text.configure(state="normal"); self.triage_detail_text.delete("1.0", END); self.triage_detail_text.insert("1.0", detail); self.triage_detail_text.configure(state="disabled")
        events = self.store.finding_events(fp)
        event_text = "\n".join(f"{e.get('event_at','')} | {e.get('action','')} | {e.get('old_value','')} → {e.get('new_value','')} {e.get('details','')}" for e in events) or "Belum ada perubahan status/metadata."
        self.triage_events_text.configure(state="normal"); self.triage_events_text.delete("1.0", END); self.triage_events_text.insert("1.0", event_text); self.triage_events_text.configure(state="disabled")

    def save_triage_case(self, forced_status: str | None = None):
        fp = self.selected_triage_fingerprint
        if not fp:
            messagebox.showinfo(APP_NAME, "Pilih finding terlebih dahulu."); return
        try:
            item = self.store.update_finding(
                fp, status=forced_status or self.triage_status_var.get(), priority=self.triage_priority_var.get(),
                assignee=self.triage_assignee_var.get(), due_date=self.triage_due_var.get(),
                labels=self.triage_labels_var.get(), notes=self.triage_notes_text.get("1.0", "end-1c"),
                remediation=self.triage_remediation_text.get("1.0", "end-1c"),
            )
            self.triage_status_var.set(item["status"])
            self._refresh_ultimate_views()
            for row_id, row_fp in self.triage_row_fingerprints.items():
                if row_fp == fp:
                    self.triage_tree.selection_set(row_id)
                    self.triage_tree.see(row_id)
                    self._select_triage_finding()
                    break
            self.status_label.configure(text=f"Case {item.get('template_id')} diperbarui: {item.get('status')} / {item.get('priority')}.")
        except Exception as exc:
            messagebox.showerror(APP_NAME, str(exc))

    def export_triage_csv(self):
        path = filedialog.asksaveasfilename(title="Export finding triage CSV", defaultextension=".csv", initialfile="nuclex_triage.csv", filetypes=[("CSV", "*.csv")])
        if not path: return
        try:
            self.store.export_triage_csv(path); messagebox.showinfo(APP_NAME, f"Triage CSV disimpan:\n{path}")
        except Exception as exc: messagebox.showerror(APP_NAME, str(exc))

    def _refresh_assets_tree(self):
        if not hasattr(self, "assets_tree"):
            return
        self.assets_tree.delete(*self.assets_tree.get_children())
        for idx, item in enumerate(self.store.list_assets(self.asset_search_var.get())[:10000]):
            self.assets_tree.insert("", END, iid=str(idx), values=(item.get("host"), item.get("scope_status"), item.get("environment"), item.get("owner"), item.get("last_seen", "")[:16].replace("T", " ")))
            self.assets_tree.set(str(idx), "host", item.get("host", ""))
        self._asset_rows = self.store.list_assets(self.asset_search_var.get())[:10000]

    def _select_asset(self, _event=None):
        selected = self.assets_tree.selection()
        if not selected: return
        try: item = self._asset_rows[int(selected[0])]
        except (ValueError, IndexError): return
        self.asset_selected_host = item["host"]
        self.asset_host_var.set(item.get("host", "")); self.asset_owner_var.set(item.get("owner", ""))
        self.asset_environment_var.set(item.get("environment", "Unknown")); self.asset_scope_status_var.set(item.get("scope_status", "Unknown"))
        self.asset_notes_text.delete("1.0", END); self.asset_notes_text.insert("1.0", item.get("notes", ""))

    def clear_asset_form(self):
        self.asset_selected_host = None
        self.asset_host_var.set(""); self.asset_owner_var.set(""); self.asset_environment_var.set("Unknown"); self.asset_scope_status_var.set("Unknown")
        self.asset_notes_text.delete("1.0", END)

    def save_asset(self):
        try:
            key = self.store.upsert_asset(self.asset_host_var.get(), self.asset_owner_var.get(), self.asset_environment_var.get(), self.asset_scope_status_var.get(), self.asset_notes_text.get("1.0", "end-1c"))
            self.asset_selected_host = key; self._refresh_assets_tree(); self.status_label.configure(text=f"Asset {key} disimpan.")
        except Exception as exc: messagebox.showerror(APP_NAME, str(exc))

    def delete_asset(self):
        host = self.asset_selected_host or self.asset_host_var.get().strip()
        if not host: return
        if not messagebox.askyesno(APP_NAME, f"Hapus metadata asset {host}? Data temuan tidak dihapus."): return
        self.store.delete_asset(host); self.clear_asset_form(); self._refresh_assets_tree()

    def _refresh_scope_tree(self):
        if not hasattr(self, "scope_tree"): return
        self.scope_tree.delete(*self.scope_tree.get_children())
        for item in self.store.list_scope_entries():
            self.scope_tree.insert("", END, iid=str(item["id"]), values=(item["entry_type"], item["value"], item["description"], "Yes" if item["enabled"] else "No"))

    def _select_scope_entry(self, _event=None):
        selected = self.scope_tree.selection()
        self.scope_selected_id = int(selected[0]) if selected else None

    def add_scope_entry(self):
        try:
            entry_id = self.store.add_scope_entry(self.scope_value_var.get(), self.scope_type_var.get(), self.scope_description_var.get())
            self.scope_value_var.set(""); self.scope_description_var.set(""); self._refresh_scope_tree()
            messagebox.showinfo(APP_NAME, f"Scope entry #{entry_id} ditambahkan.")
        except Exception as exc: messagebox.showerror(APP_NAME, str(exc))

    def delete_scope_entry(self):
        selected = self.scope_tree.selection()
        if not selected: messagebox.showinfo(APP_NAME, "Pilih scope entry terlebih dahulu."); return
        entry_id = int(selected[0])
        if not messagebox.askyesno(APP_NAME, "Hapus scope entry terpilih?"): return
        self.store.delete_scope_entry(entry_id); self._refresh_scope_tree()

    def test_scope_target(self):
        target = self.scope_test_var.get().strip()
        if not target: self.scope_result_label.configure(text="Masukkan target yang ingin diperiksa."); return
        matched = self.store.target_in_scope(target)
        self.scope_result_label.configure(text=("MATCH — target cocok dengan allowlist." if matched else "NO MATCH — target tidak cocok dengan scope entry aktif."), foreground="#58ddb0" if matched else "#ff9b9b")

    def _enforce_scope_targets(self, targets: list[str]):
        if not self.scope_enforce.get(): return
        if not targets:
            raise ValueError("Scope allowlist aktif, tetapi target tidak dapat diverifikasi (misalnya resume file). Nonaktifkan enforcement atau gunakan target/list yang dapat diperiksa.")
        allowed, denied = self.store.validate_scope(targets)
        if denied:
            preview = "\n".join(f"• {item}" for item in denied[:10])
            more = f"\n... dan {len(denied)-10} target lain" if len(denied) > 10 else ""
            raise ValueError("Target di luar scope allowlist. Tidak ada command scan yang dijalankan:\n" + preview + more)

    def choose_plan_target(self):
        if self.plan_target_mode_var.get() == "Target List File":
            path = filedialog.askopenfilename(title="Pilih target list", filetypes=[("Text list", "*.txt *.list"), ("All files", "*.*")])
        else:
            path = ""
        if path: self.plan_target_value_var.set(path)

    def capture_scan_plan(self):
        mode = self._v("target_mode", "Single URL / Host").get()
        self.plan_target_mode_var.set(mode if mode in ("Single URL / Host", "Target List File") else "Single URL / Host")
        self.plan_target_value_var.set(self._v("target_file").get() if mode == "Target List File" else self._v("target").get())
        self.plan_profile_var.set(self._v("profile", "Quick Scan").get())
        self.plan_severity_var.set(self._v("severity", "Profile default").get())
        self.plan_rate_var.set(self._v("rate_limit", "5").get()); self.plan_concurrency_var.set(self._v("concurrency", "5").get())
        self.status_label.configure(text="Parameter Scan Builder disalin ke Plan Manager (nilai sensitif tidak ikut).")

    def save_scan_plan(self):
        try:
            mode = self.plan_target_mode_var.get(); target = self.plan_target_value_var.get().strip()
            if mode == "Single URL / Host":
                if not self._validate_host(target): raise ValueError("Target plan tidak valid.")
            else:
                self._read_target_file(target)
            plan_id = self.store.save_plan(self.plan_name_var.get(), mode, target, self.plan_profile_var.get(),
                self.plan_severity_var.get(), self._parse_int(self.plan_rate_var.get(), "rate limit", 1, 100000),
                self._parse_int(self.plan_concurrency_var.get(), "concurrency", 1, 10000), self.plan_note_var.get())
            self._refresh_plans_tree(); self.status_label.configure(text=f"Scan plan #{plan_id} tersimpan.")
        except Exception as exc: messagebox.showerror(APP_NAME, str(exc))

    def _refresh_plans_tree(self):
        if not hasattr(self, "plans_tree"): return
        self.plans_tree.delete(*self.plans_tree.get_children())
        for item in self.store.list_plans():
            self.plans_tree.insert("", END, iid=str(item["id"]), values=(item["name"], item["profile"], item["target_mode"], item["severity"], item["updated_at"][:16].replace("T", " ")))

    def _select_scan_plan(self, _event=None):
        selected = self.plans_tree.selection()
        if not selected: return
        item = self.store.get_plan(int(selected[0]))
        if not item: return
        self.plan_name_var.set(item["name"]); self.plan_target_mode_var.set(item["target_mode"]); self.plan_target_value_var.set(item["target_value"])
        self.plan_profile_var.set(item["profile"]); self.plan_severity_var.set(item["severity"]); self.plan_rate_var.set(str(item["rate_limit"]))
        self.plan_concurrency_var.set(str(item["concurrency"])); self.plan_note_var.set(item["note"])

    def load_scan_plan(self):
        selected = self.plans_tree.selection()
        if not selected: messagebox.showinfo(APP_NAME, "Pilih scan plan terlebih dahulu."); return
        item = self.store.get_plan(int(selected[0]))
        if not item: return
        self._v("target_mode").set(item["target_mode"])
        if item["target_mode"] == "Single URL / Host": self._v("target").set(item["target_value"])
        else: self._v("target_file").set(item["target_value"])
        self._v("profile").set(item["profile"]); self._v("severity").set(item["severity"])
        self._v("rate_limit").set(str(item["rate_limit"])); self._v("concurrency").set(str(item["concurrency"]))
        self.notebook.select(self.tabs["scan"])
        self.status_label.configure(text=f"Plan '{item['name']}' dimuat ke Scan Builder. Periksa scope dan konfirmasi sebelum scan.")

    def run_selected_scan_plan(self):
        selected = self.plans_tree.selection()
        if not selected:
            messagebox.showinfo(APP_NAME, "Pilih scan plan terlebih dahulu.")
            return
        self.load_scan_plan()
        # start_scan performs the existing authorization checkbox, target/scope
        # validation, command preview generation, and explicit confirmation.
        self.start_scan()

    def delete_scan_plan(self):
        selected = self.plans_tree.selection()
        if not selected: return
        if not messagebox.askyesno(APP_NAME, "Hapus scan plan terpilih?"): return
        self.store.delete_plan(int(selected[0])); self._refresh_plans_tree()

    # ----- Scan builder tab -----
    def _build_scan_tab(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=1)
        left = ttk.Frame(parent)
        left.grid(row=0, column=0, sticky="nsew")
        right = ttk.Frame(parent)
        right.grid(row=0, column=1, sticky="nsew")

        p = self._panel(left, "01 · Target Manager")
        ttk.Label(p, text="Mode target", style="Panel.TLabel").pack(anchor="w")
        self._v("target_mode", "Single URL / Host")
        ttk.Combobox(p, textvariable=self.vars["target_mode"], values=["Single URL / Host", "Target List File", "Inline Target List", "Resume from File"], state="readonly").pack(fill=X, pady=(3, 6))
        ttk.Label(p, text="Target tunggal", style="Panel.TLabel").pack(anchor="w")
        ttk.Entry(p, textvariable=self._v("target", "")).pack(fill=X, pady=(3, 6))
        ttk.Label(p, text="File target (satu target per baris)", style="Panel.TLabel").pack(anchor="w")
        row = ttk.Frame(p, style="Panel.TFrame")
        row.pack(fill=X, pady=(3, 6))
        ttk.Entry(row, textvariable=self._v("target_file", "")).pack(side=LEFT, fill=X, expand=True)
        ttk.Button(row, text="Browse", style="Secondary.TButton", command=self.choose_target_file).pack(side=LEFT, padx=(5, 0))
        ttk.Label(p, text="Inline targets (satu target per baris)", style="Panel.TLabel").pack(anchor="w")
        self.text_fields["inline_targets"] = ScrolledText(p, height=4, bg="#16243a", fg="#e7eef8", insertbackground="#ffffff", relief="flat", font=("DejaVu Sans Mono", 8))
        self.text_fields["inline_targets"].pack(fill=X, pady=(3, 6))
        ttk.Label(p, text="Resume file (untuk mode Resume from File)", style="Panel.TLabel").pack(anchor="w")
        ttk.Entry(p, textvariable=self._v("resume_file")).pack(fill=X, pady=(3, 6))
        ttk.Label(p, text="Exclude hosts/IP/CIDR (pisahkan koma)", style="Panel.TLabel").pack(anchor="w")
        ttk.Entry(p, textvariable=self._v("exclude_hosts", "")).pack(fill=X, pady=(3, 0))
        ttk.Label(p, text="IP version", style="Panel.TLabel").pack(anchor="w", pady=(7, 2))
        ttk.Combobox(p, textvariable=self._v("ip_version", ""), values=["", "4", "6", "4,6"], state="readonly").pack(fill=X)
        ttk.Button(p, text="Validate Target / Scope", style="Secondary.TButton", command=self.validate_target_scope).pack(anchor="w", pady=(7, 0))

        p = self._panel(left, "02 · Profil dan Template")
        ttk.Label(p, text="Profil scan", style="Panel.TLabel").pack(anchor="w")
        self._v("profile", "Quick Scan")
        ttk.Combobox(p, textvariable=self.vars["profile"], values=list(PROFILES.keys()), state="readonly").pack(fill=X, pady=(3, 6))
        grid = ttk.Frame(p, style="Panel.TFrame")
        grid.pack(fill=X)
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)
        ttk.Label(grid, text="Severity", style="Panel.TLabel").grid(row=0, column=0, sticky="w", padx=5)
        ttk.Label(grid, text="Protocol", style="Panel.TLabel").grid(row=0, column=1, sticky="w", padx=5)
        ttk.Combobox(grid, textvariable=self._v("severity", "Profile default"), values=["Profile default"] + SEVERITIES, state="readonly").grid(row=1, column=0, sticky="ew", padx=5, pady=(3, 5))
        ttk.Combobox(grid, textvariable=self._v("protocol", "Profile default"), values=["Profile default"] + PROTOCOLS, state="readonly").grid(row=1, column=1, sticky="ew", padx=5, pady=(3, 5))
        self._grid_entry(p, "Tags (comma-separated)", self._v("tags"), 0, 0)
        self._grid_entry(p, "Exclude tags", self._v("exclude_tags"), 1, 0)
        self._grid_entry(p, "Template IDs", self._v("template_ids"), 2, 0)
        self._grid_entry(p, "Exclude template IDs", self._v("exclude_ids"), 3, 0)
        self._grid_entry(p, "Author", self._v("author"), 4, 0)
        self._grid_entry(p, "Exclude severity", self._v("exclude_severity"), 5, 0)
        self._grid_entry(p, "Template condition (DSL)", self._v("template_condition"), 6, 0)
        self._grid_entry(p, "Include tags", self._v("include_tags"), 7, 0)
        self._grid_entry(p, "Include template path(s)", self._v("include_templates"), 8, 0)
        self._grid_entry(p, "Exclude template path(s)", self._v("exclude_templates"), 9, 0)
        self._grid_entry(p, "Exclude matcher(s)", self._v("exclude_matchers"), 10, 0)
        self._grid_entry(p, "Exclude protocol type(s)", self._v("exclude_protocols"), 11, 0)
        self._grid_entry(p, "New templates version", self._v("new_template_version"), 12, 0)
        self._grid_entry(p, "Template profile file", self._v("template_profile"), 13, 0)

        p = self._panel(right, "03 · Template dan Workflow Source")
        for label, key, command in [
            ("Template file/directory", "template_path", self.choose_template),
            ("Template URL(s)", "template_url", None),
            ("Workflow file/directory", "workflow_path", self.choose_workflow),
            ("Workflow URL(s)", "workflow_url", None),
        ]:
            ttk.Label(p, text=label, style="Panel.TLabel").pack(anchor="w", pady=(3, 2))
            r = ttk.Frame(p, style="Panel.TFrame")
            r.pack(fill=X, pady=(0, 4))
            ttk.Entry(r, textvariable=self._v(key)).pack(side=LEFT, fill=X, expand=True)
            if command:
                ttk.Button(r, text="Browse", style="Secondary.TButton", command=command).pack(side=LEFT, padx=(5, 0))
        self._check_grid(p, "Template terbaru saja (-nt)", "new_templates", 0, 0)
        self._check_grid(p, "Automatic scan (-as)", "automatic_scan", 1, 0)
        self._check_grid(p, "Headless browser (-headless)", "headless", 2, 0)
        self._check_grid(p, "Scan semua IP DNS (-sa)", "scan_all_ips", 3, 0)
        self._check_grid(p, "Passive HTTP processing", "passive", 4, 0)

        p = self._panel(right, "04 · Output Manager")
        grid = ttk.Frame(p, style="Panel.TFrame")
        grid.pack(fill=X)
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)
        ttk.Label(grid, text="Format", style="Panel.TLabel").grid(row=0, column=0, sticky="w", padx=5)
        ttk.Label(grid, text="Folder laporan", style="Panel.TLabel").grid(row=0, column=1, sticky="w", padx=5)
        ttk.Combobox(grid, textvariable=self._v("output_format", "JSONL"), values=OUTPUT_FORMATS, state="readonly").grid(row=1, column=0, sticky="ew", padx=5, pady=(3, 5))
        r = ttk.Frame(grid, style="Panel.TFrame")
        r.grid(row=1, column=1, sticky="ew", padx=5)
        ttk.Entry(r, textvariable=self._v("reports_dir", str(REPORTS_HOME))).pack(side=LEFT, fill=X, expand=True)
        ttk.Button(r, text="...", width=3, style="Secondary.TButton", command=self.choose_reports_dir).pack(side=LEFT, padx=(4, 0))
        self._check_grid(p, "Silent output", "silent", 0, 0)
        self._check_grid(p, "Include timestamp", "timestamp", 1, 0)
        self._check_grid(p, "Omit raw request/response", "omit_raw", 2, 0, True)
        self._check_grid(p, "Omit encoded template", "omit_template", 3, 0)
        self._check_grid(p, "Store request/response (sensitive)", "store_resp", 4, 0)
        self._check_grid(p, "Disable color output", "no_color", 5, 0, True)
        self._check_grid(p, "Hide metadata", "no_meta", 6, 0)
        self._check_grid(p, "Show matcher status", "matcher_status", 7, 0)
        self._grid_entry(p, "Response storage directory", self._v("store_resp_dir"), 8, 0)
        self._grid_entry(p, "Reporting database path", self._v("report_db"), 9, 0)
        self._grid_entry(p, "Redact keys (comma-separated)", self._v("redact"), 10, 0)

        p = self._panel(right, "05 · Authorization")
        self._check_grid(p, "Saya memiliki izin tertulis untuk menguji seluruh target yang dimasukkan.", "authorized", 0, 0)
        ttk.Label(p, text="NucLeX hanya menjalankan Nuclei. Pastikan seluruh target sesuai scope izin; scan aktif dapat mengirim banyak request.", style="Muted.TLabel", wraplength=600).pack(anchor="w", pady=(7, 0))

    # ----- Advanced tab -----
    def _build_advanced_tab(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=1)
        left, right = ttk.Frame(parent), ttk.Frame(parent)
        left.grid(row=0, column=0, sticky="nsew")
        right.grid(row=0, column=1, sticky="nsew")

        p = self._panel(left, "01 · Rate Limit dan Concurrency")
        grid = ttk.Frame(p, style="Panel.TFrame")
        grid.pack(fill=X)
        grid.columnconfigure((0, 1, 2), weight=1)
        fields = [
            ("Rate limit/sec", "rate_limit", "5"), ("Rate duration", "rate_duration", "1s"), ("Concurrency", "concurrency", "5"),
            ("Bulk size", "bulk_size", "5"), ("Headless bulk", "headless_bulk", ""), ("Headless concurrency", "headless_concurrency", ""),
            ("JS concurrency", "js_concurrency", ""), ("Payload concurrency", "payload_concurrency", ""), ("Probe concurrency", "probe_concurrency", ""),
            ("Template load concurrency", "template_loading_concurrency", ""), ("Timeout/sec", "timeout", "10"), ("Retries", "retries", "1"),
            ("Max host error", "max_host_error", "30"), ("Max scan time", "max_time", ""), ("Input read timeout", "input_read_timeout", ""),
        ]
        for i, (label, key, default) in enumerate(fields):
            self._grid_entry(grid, label, self._v(key, default), i // 3, i % 3)
        self._check_grid(p, "Per-host rate limit (global rate menjadi unlimited)", "per_host_rate", 0, 0)
        self._check_grid(p, "Disable host skip by error (-nmhe)", "no_mhe", 1, 0)
        self._check_grid(p, "Use project folder (-project)", "project", 2, 0)
        self._grid_entry(p, "Project path", self._v("project_path"), 3, 0)

        p = self._panel(left, "02 · Scan Strategy dan Optimasi")
        ttk.Label(p, text="Scan strategy", style="Panel.TLabel").pack(anchor="w")
        ttk.Combobox(p, textvariable=self._v("scan_strategy", "auto"), values=SCAN_STRATEGIES, state="readonly").pack(fill=X, pady=(3, 5))
        checks = [
            ("Stream mode", "stream"), ("Disable httpx probe", "no_httpx"), ("Preflight DNS + TCP port scan", "preflight"),
            ("Disable stdin", "no_stdin"), ("Stop at first match", "stop_first_match"), ("Disable request clustering", "disable_clustering"),
            ("Leave default ports", "leave_default_ports"), ("System DNS resolver fallback", "system_resolvers"),
            ("Enable environment variables in templates", "env_vars"), ("Show match line (file templates)", "show_match_line"),
            ("Latest templates only", "new_templates_advanced"), ("Verbose output", "verbose"), ("Show loaded templates", "show_loaded_templates"),
            ("Show statistics", "stats"), ("Disable automatic redirects", "disable_redirects"), ("Follow same-host redirects", "follow_host_redirects"),
            ("Force HTTP/2", "force_http2"), ("Passive HTTP response processing", "passive_advanced"),
            ("Follow HTTP redirects", "follow_redirects"),
        ]
        for i, (label, key) in enumerate(checks):
            self._check_grid(p, label, key, i // 2, i % 2, key == "stats")

        p = self._panel(right, "03 · HTTP / Proxy / DNS")
        self._grid_entry(p, "Proxy URL (HTTP/SOCKS5)", self._v("proxy"), 0, 0)
        self._grid_entry(p, "Resolvers file", self._v("resolvers"), 1, 0)
        self._grid_entry(p, "SNI hostname", self._v("sni"), 2, 0)
        self._grid_entry(p, "Network interface", self._v("interface"), 3, 0)
        self._grid_entry(p, "Source IP", self._v("source_ip"), 4, 0)
        self._grid_entry(p, "Max redirects", self._v("max_redirects"), 5, 0)
        self._grid_entry(p, "Dialer keep-alive (e.g. 30s)", self._v("dialer_keep_alive"), 6, 0)
        self._grid_entry(p, "Response size read (bytes)", self._v("response_size_read"), 7, 0)
        self._grid_entry(p, "Response size save (bytes)", self._v("response_size_save"), 8, 0)
        self._check_grid(p, "Proxy internal requests", "proxy_internal", 8, 0)

        p = self._panel(right, "04 · HTTP Headers dan Variables")
        ttk.Label(p, text="HTTP header / cookie (satu per baris, format Nama: nilai)", style="Panel.TLabel").pack(anchor="w")
        self.text_fields["headers"] = ScrolledText(p, height=4, bg="#16243a", fg="#e7eef8", insertbackground="#ffffff", relief="flat", font=("DejaVu Sans Mono", 8))
        self.text_fields["headers"].pack(fill=X, pady=(3, 7))
        ttk.Label(p, text="Custom variables (satu key=value per baris)", style="Panel.TLabel").pack(anchor="w")
        self.text_fields["variables"] = ScrolledText(p, height=4, bg="#16243a", fg="#e7eef8", insertbackground="#ffffff", relief="flat", font=("DejaVu Sans Mono", 8))
        self.text_fields["variables"].pack(fill=X, pady=(3, 0))

        p = self._panel(right, "05 · Input Format dan File")
        ttk.Label(p, text="Input mode", style="Panel.TLabel").pack(anchor="w")
        ttk.Combobox(p, textvariable=self._v("input_mode", "list"), values=INPUT_MODES, state="readonly").pack(fill=X, pady=(3, 5))
        self._grid_entry(p, "Variable YAML file paths (comma-separated)", self._v("var_file_paths"), 0, 0)
        self._check_grid(p, "Required fields only", "required_only", 1, 0)
        self._check_grid(p, "Skip input format validation", "skip_format_validation", 2, 0)
        self._check_grid(p, "YAML text templating", "vars_text_templating", 3, 0)

        p = self._panel(right, "06 · Authentication / TLS")
        ttk.Label(p, text="Secrets file dan Mutual TLS client certificate/key/CA dikelola pada Advanced Modules → Authentication.", style="Muted.TLabel", wraplength=620).pack(anchor="w")
        ttk.Button(p, text="Buka Authentication Module", style="Secondary.TButton", command=lambda: self.open_module_page("auth")).pack(anchor="w", pady=(8, 0))

        p = self._panel(right, "07 · Advanced Modules")
        ttk.Label(
            p,
            text="Pengaturan khusus DAST/Fuzzing, DAST Live Server, Headless Browser, Interactsh/OAST, Workflow, dan Authentication dipusatkan pada tab Advanced Modules.",
            style="Muted.TLabel", wraplength=620,
        ).pack(anchor="w")
        ttk.Button(p, text="Buka Advanced Modules", style="Secondary.TButton",
                   command=lambda: self.notebook.select(self.tabs["modules"])).pack(anchor="w", pady=(8, 0))

    # ----- Advanced Modules -----
    def _build_modules_tab(self, parent):
        self.modules_notebook = SidebarNavigator(parent, compact=True, sidebar_width=184)
        self.modules_notebook.pack(fill=BOTH, expand=True, padx=5, pady=5)
        self.module_pages = {}
        module_specs = [
            ("workflow", "Workflow Studio", "Configure and inspect Nuclei workflows."),
            ("dast", "DAST / Fuzzing", "Set bounded active-testing options and scope controls."),
            ("headless", "Headless Browser", "Configure browser-based Nuclei templates."),
            ("interactsh", "Interactsh / OAST", "Configure out-of-band interaction settings."),
            ("auth", "Authentication", "Configure local secrets files and mutual TLS materials."),
            ("diagnostics", "Module Diagnostics", "Check feature support against the local Nuclei binary."),
        ]
        for key, title, description in module_specs:
            page = ScrollableTab(self.modules_notebook.content_host)
            self.module_pages[key] = page
            self.modules_notebook.add(page, text=title, section="ADVANCED MODULES", description=description)
        self._build_workflow_module(self.module_pages["workflow"].inner)
        self._build_dast_module(self.module_pages["dast"].inner)
        self._build_headless_module(self.module_pages["headless"].inner)
        self._build_interactsh_module(self.module_pages["interactsh"].inner)
        self._build_auth_module(self.module_pages["auth"].inner)
        self._build_diagnostics_module(self.module_pages["diagnostics"].inner)

    def _build_workflow_module(self, parent):
        p = self._panel(parent, "Workflow Studio — Nuclei workflows")
        ttk.Label(p, text="Workflow file/directory", style="Panel.TLabel").pack(anchor="w")
        row = ttk.Frame(p, style="Panel.TFrame"); row.pack(fill=X, pady=(3, 7))
        ttk.Entry(row, textvariable=self._v("workflow_path")).pack(side=LEFT, fill=X, expand=True)
        ttk.Button(row, text="Browse", style="Secondary.TButton", command=self.choose_workflow).pack(side=LEFT, padx=(5, 0))
        self._grid_entry(p, "Workflow URL(s), dipisahkan koma", self._v("workflow_url"), 0, 0)
        ttk.Label(p, text="Workflow menjalankan rangkaian template Nuclei. Pilih target dan pastikan semua langkah dalam workflow berada di scope izin.", style="Muted.TLabel", wraplength=1050).pack(anchor="w", pady=(6, 8))
        row = ttk.Frame(p, style="Panel.TFrame"); row.pack(fill=X)
        ttk.Button(row, text="Gunakan Profil Workflow", style="Secondary.TButton", command=self.activate_workflow_profile).pack(side=LEFT)
        ttk.Button(row, text="Preview Workflow Command", style="Primary.TButton", command=self.preview_workflow).pack(side=LEFT, padx=6)
        ttk.Button(row, text="Buka Scan Builder", style="Secondary.TButton", command=lambda: self.notebook.select(self.tabs["scan"])).pack(side=LEFT)

    def open_module_page(self, key: str):
        if key not in self.module_pages:
            return
        self.notebook.select(self.tabs["modules"])
        self.modules_notebook.select(self.module_pages[key])

    def activate_workflow_profile(self):
        self._v("profile").set("Workflow")
        self.status_label.configure(text="Profil Workflow dipilih. Tambahkan target dan pilih workflow, lalu preview command.")
        self.notebook.select(self.tabs["scan"])

    def preview_workflow(self):
        if not self._v("workflow_path").get().strip() and not self._v("workflow_url").get().strip():
            messagebox.showwarning(APP_NAME, "Pilih workflow lokal atau masukkan workflow URL terlebih dahulu.")
            return
        self._v("profile").set("Workflow")
        self.preview_command()
        self.notebook.select(self.tabs["console"])

    def _build_dast_module(self, parent):
        p = self._panel(parent, "DAST / Fuzzing — Active application testing")
        self._check_grid(p, "Aktifkan DAST pada scan target (mengirim payload aktif)", "dast_enabled", 0, 0)
        row = ttk.Frame(p, style="Panel.TFrame"); row.pack(fill=X, pady=(4, 4))
        for label, key, values in [
            ("Aggression", "fuzz_aggression", FUZZ_AGGRESSION),
            ("Fuzz type", "fuzz_type", FUZZ_TYPES),
            ("Fuzz mode", "fuzz_mode", FUZZ_MODES),
        ]:
            cell = ttk.Frame(row, style="Panel.TFrame"); cell.pack(side=LEFT, fill=X, expand=True, padx=4)
            ttk.Label(cell, text=label, style="Panel.TLabel").pack(anchor="w")
            ttk.Combobox(cell, textvariable=self._v(key, values[0]), values=values, state="readonly").pack(fill=X, pady=(3, 0))
        self._grid_entry(p, "Fuzz scope regex", self._v("fuzz_scope"), 0, 0)
        self._grid_entry(p, "Fuzz out-of-scope regex", self._v("fuzz_out_scope"), 1, 0)
        self._grid_entry(p, "Uninteresting parameter frequency", self._v("fuzz_param_frequency"), 2, 0)
        self._grid_entry(p, "DAST report file", self._v("dast_report"), 3, 0)
        self._check_grid(p, "Display fuzz points for debugging", "display_fuzz_points", 4, 0)
        self._check_grid(p, "Saya mengizinkan DAST hanya pada aplikasi lab/target yang tercakup izin.", "dast_authorized", 5, 0)
        ttk.Separator(parent).pack(fill=X, padx=8, pady=6)
        p = self._panel(parent, "DAST Live Server — Nuclei DAST server mode")
        ttk.Label(p, text="Mode ini menjalankan flag -dast-server (live fuzzing server), bukan scan template biasa. Bind address default hanya localhost agar tidak terekspos ke jaringan.", style="Muted.TLabel", wraplength=1050).pack(anchor="w", pady=(0, 7))
        self._grid_entry(p, "Server address (default 127.0.0.1:9055)", self._v("dast_server_address", "127.0.0.1:9055"), 0, 0)
        ttk.Label(p, text="Server token (opsional; tidak disimpan di profile)", style="Panel.TLabel").pack(anchor="w")
        ttk.Entry(p, textvariable=self._v("dast_server_token"), show="•").pack(fill=X, pady=(3, 7))
        self._grid_entry(p, "DAST report file (opsional)", self._v("dast_server_report"), 2, 0)
        self._check_grid(p, "Saya memahami dan menyetujui menjalankan DAST Live Server.", "dast_server_authorized", 3, 0)
        self._check_grid(p, "Izinkan bind ke alamat non-loopback (misalnya interface LAN).", "dast_server_external_authorized", 4, 0)
        row = ttk.Frame(p, style="Panel.TFrame"); row.pack(fill=X, pady=(7, 0))
        ttk.Button(row, text="Preview Server Command", style="Secondary.TButton", command=self.preview_dast_server).pack(side=LEFT)
        ttk.Button(row, text="START DAST SERVER", style="Primary.TButton", command=self.run_dast_server).pack(side=LEFT, padx=6)
        self.module_command_text = tk.Text(p, height=3, bg="#08111e", fg="#a8f0d5", relief="flat", wrap="word", font=("DejaVu Sans Mono", 9), padx=8, pady=7)
        self.module_command_text.pack(fill=X, pady=(8, 0))
        self.module_command_text.insert("1.0", "DAST server command preview akan tampil di sini.")
        self.module_command_text.configure(state="disabled")

    def _build_headless_module(self, parent):
        p = self._panel(parent, "Headless Browser Manager")
        self._check_grid(p, "Aktifkan mode Headless pada scan", "headless_advanced", 0, 0)
        self._grid_entry(p, "Page timeout (detik)", self._v("page_timeout", "20"), 0, 0)
        self._grid_entry(p, "Chrome options (dipisahkan koma)", self._v("headless_options"), 1, 0)
        self._grid_entry(p, "Remote CDP endpoint", self._v("cdp_endpoint"), 2, 0)
        self._grid_entry(p, "Headless bulk size", self._v("headless_bulk"), 3, 0)
        self._grid_entry(p, "Headless concurrency", self._v("headless_concurrency"), 4, 0)
        self._check_grid(p, "Tampilkan browser", "show_browser", 5, 0)
        self._check_grid(p, "Gunakan Chrome sistem", "system_chrome", 6, 0)
        ttk.Label(p, text="Headless memerlukan browser support dari instalasi Nuclei. Remote CDP hanya gunakan endpoint browser yang kamu kendalikan.", style="Muted.TLabel", wraplength=1050).pack(anchor="w", pady=(8, 0))
        ttk.Button(p, text="Preview Scan dengan Headless", style="Secondary.TButton", command=lambda: (self._v("profile").set("Headless Browser"), self.preview_command(), self.notebook.select(self.tabs["console"]))).pack(anchor="w", pady=(8, 0))

    def _build_interactsh_module(self, parent):
        p = self._panel(parent, "Interactsh / OAST Configuration")
        ttk.Label(p, text="Interactsh menguji interaksi out-of-band. Gunakan server milik sendiri atau server resmi yang kamu pahami, dan pertimbangkan bahwa domain callback dapat terlihat di log.", style="Muted.TLabel", wraplength=1050).pack(anchor="w", pady=(0, 7))
        self._grid_entry(p, "Interactsh server URL", self._v("interactsh_server"), 0, 0)
        ttk.Label(p, text="Interactsh token (tidak disimpan pada profile)", style="Panel.TLabel").pack(anchor="w")
        ttk.Entry(p, textvariable=self._v("interactsh_token"), show="•").pack(fill=X, pady=(3, 7))
        for label, key, default in [
            ("Interactions cache size", "interactions_cache_size", "5000"),
            ("Cache eviction seconds", "interactions_eviction", "60"),
            ("Polling duration seconds", "interactions_poll_duration", "5"),
            ("Cooldown period seconds", "interactions_cooldown_period", "5"),
        ]:
            self._grid_entry(p, label, self._v(key, default), 0, 0)
        self._check_grid(p, "Disable Interactsh/OAST", "no_interactsh", 0, 0)
        ttk.Label(p, text="Token disamarkan pada preview/log dan tidak akan dimasukkan ke file profile.", style="Muted.TLabel").pack(anchor="w", pady=(7, 0))

    def _build_auth_module(self, parent):
        p = self._panel(parent, "Authenticated Scan — Secrets file")
        ttk.Label(p, text="Nuclei dapat membaca konfigurasi secrets untuk autentikasi template. NucLeX hanya menyimpan path file di memori UI; isi file tidak dibaca atau disalin.", style="Muted.TLabel", wraplength=1050).pack(anchor="w", pady=(0, 7))
        self._v("secret_file", "")
        row = ttk.Frame(p, style="Panel.TFrame"); row.pack(fill=X, pady=(2, 6))
        ttk.Entry(row, textvariable=self.vars["secret_file"]).pack(side=LEFT, fill=X, expand=True)
        ttk.Button(row, text="Browse secrets", style="Secondary.TButton", command=self.choose_secret_file).pack(side=LEFT, padx=(5, 0))
        self._check_grid(p, "Prefetch secrets sebelum scan (-ps)", "prefetch_secrets", 0, 0)
        ttk.Separator(parent).pack(fill=X, padx=8, pady=6)
        p = self._panel(parent, "Mutual TLS — Client Certificate")
        for label, key, chooser in [
            ("Client certificate PEM", "client_cert", self.choose_client_cert),
            ("Client private key PEM", "client_key", self.choose_client_key),
            ("Client CA PEM", "client_ca", self.choose_client_ca),
        ]:
            row = ttk.Frame(p, style="Panel.TFrame"); row.pack(fill=X, pady=3)
            ttk.Label(row, text=label, style="Panel.TLabel", width=25).pack(side=LEFT)
            ttk.Entry(row, textvariable=self._v(key)).pack(side=LEFT, fill=X, expand=True)
            ttk.Button(row, text="Browse", style="Secondary.TButton", command=chooser).pack(side=LEFT, padx=(5, 0))
        ttk.Label(p, text="Pastikan secret file dan private key hanya dapat dibaca oleh akun pengguna yang berwenang (contoh permission 600).", style="Muted.TLabel", wraplength=1050).pack(anchor="w", pady=(6, 0))

    def _build_diagnostics_module(self, parent):
        p = self._panel(parent, "Local Engine Capability Matrix")
        ttk.Label(p, text="Status diambil dari output nuclei -h binary yang dipilih. Modul hanya aktif jika flag yang dibutuhkan tersedia pada engine lokal.", style="Muted.TLabel", wraplength=1050).pack(anchor="w", pady=(0, 7))
        self.module_tree = ttk.Treeview(p, columns=("module", "status", "required"), show="headings", height=12)
        for col, title, width in [("module", "Module", 220), ("status", "Local support", 150), ("required", "Required flags", 500)]:
            self.module_tree.heading(col, text=title); self.module_tree.column(col, width=width)
        self.module_tree.pack(fill=X, pady=(0, 7))
        self._check_grid(p, "Izinkan flag high-impact (code/file template, akses file lokal, TLS impersonation, pprof)", "allow_high_impact_flags", 0, 0)
        ttk.Label(p, text="High-impact hanya diaktifkan bila kamu sudah memeriksa template dan memahami dampaknya.", style="Muted.TLabel", wraplength=1050).pack(anchor="w", pady=(5, 7))
        ttk.Button(p, text="Refresh Capability Matrix", style="Secondary.TButton", command=self._refresh_module_matrix).pack(anchor="w")
        self._refresh_module_matrix()

    def _refresh_module_matrix(self):
        if not hasattr(self, "module_tree"):
            return
        modules = [
            ("Workflow", ["-workflows"]), ("DAST scan", ["-dast"]), ("DAST Live Server", ["-dast-server"]),
            ("Headless", ["-headless"]), ("Interactsh/OAST", ["-interactsh-server"]),
            ("Secrets authentication", ["-secret-file"]), ("Uncover", ["-uncover"]),
            ("Cloud dashboard", ["-dashboard"]), ("SARIF export", ["-sarif-export"]),
            ("PDF export", ["-pdf-export"]), ("Code templates", ["-code"]), ("File templates", ["-file"]),
        ]
        self.module_tree.delete(*self.module_tree.get_children())
        for name, flags in modules:
            missing = [flag for flag in flags if flag not in self.supported_flags]
            status = "SUPPORTED" if not missing else "NOT AVAILABLE"
            self.module_tree.insert("", END, values=(name, status, ", ".join(flags)))

    def choose_secret_file(self):
        path = filedialog.askopenfilename(title="Pilih Nuclei secrets file", filetypes=[("YAML", "*.yaml *.yml"), ("All files", "*")])
        if path: self._v("secret_file").set(path)

    def choose_client_cert(self):
        path = filedialog.askopenfilename(title="Pilih client certificate", filetypes=[("PEM / Certificate", "*.pem *.crt *.cer"), ("All files", "*")])
        if path: self._v("client_cert").set(path)

    def choose_client_key(self):
        path = filedialog.askopenfilename(title="Pilih client private key", filetypes=[("PEM / Key", "*.pem *.key"), ("All files", "*")])
        if path: self._v("client_key").set(path)

    def choose_client_ca(self):
        path = filedialog.askopenfilename(title="Pilih client CA", filetypes=[("PEM / Certificate", "*.pem *.crt *.cer"), ("All files", "*")])
        if path: self._v("client_ca").set(path)

    @staticmethod
    def _is_loopback_bind(address: str) -> bool:
        raw = address.strip()
        if not raw:
            return False
        candidate = raw if "://" in raw else "http://" + raw
        try:
            host = urlsplit(candidate).hostname
            if not host:
                return False
            if host.lower() == "localhost":
                return True
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    def _build_dast_server_args(self) -> list[str]:
        if not self.supported_flags:
            raise ValueError("Flag Nuclei belum terbaca. Periksa engine terlebih dahulu.")
        engine = self.engine_path.get().strip()
        resolved = shutil.which(engine) if not os.path.isabs(engine) else engine
        if not resolved or not Path(resolved).is_file():
            raise ValueError("Binary Nuclei tidak ditemukan.")
        if not self._b("dast_server_authorized").get():
            raise ValueError("Centang persetujuan khusus sebelum menjalankan DAST Live Server.")
        address = self._v("dast_server_address", "127.0.0.1:9055").get().strip() or "127.0.0.1:9055"
        if "://" in address:
            raise ValueError("Masukkan host:port, bukan URL. Contoh: 127.0.0.1:9055.")
        candidate = "http://" + address
        parsed = urlsplit(candidate)
        if not parsed.hostname or parsed.path not in ("", "/") or parsed.username or parsed.password:
            raise ValueError("Alamat DAST server harus berupa host:port, misalnya 127.0.0.1:9055.")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("Port DAST server tidak valid.") from exc
        if port is None or not 1 <= port <= 65535:
            raise ValueError("Port DAST server harus berada pada rentang 1–65535.")
        if not self._is_loopback_bind(address) and not self._b("dast_server_external_authorized").get():
            raise ValueError("Bind non-loopback ditolak. Aktifkan persetujuan jaringan hanya jika perlu dan kamu mengendalikan jaringan tersebut.")
        args = [resolved]
        self._add(args, "-dast-server")
        self._add(args, "-dast-server-address", address, "-dtsa")
        token = self._v("dast_server_token").get().strip()
        if token: self._add(args, "-dast-server-token", token, "-dtst")
        report = self._v("dast_server_report").get().strip()
        if report: self._add(args, "-dast-report", str(Path(report).expanduser()), "-dtr")
        return args

    def preview_dast_server(self):
        try:
            args = self._build_dast_server_args()
            rendered = self._command_for_display(args)
        except Exception as exc:
            rendered = f"Preview belum tersedia: {exc}"
        self.module_command_text.configure(state="normal")
        self.module_command_text.delete("1.0", END)
        self.module_command_text.insert("1.0", rendered)
        self.module_command_text.configure(state="disabled")
        return rendered

    def run_dast_server(self):
        try:
            args = self._build_dast_server_args()
        except Exception as exc:
            messagebox.showerror(APP_NAME, str(exc)); return
        self._start_process(args, "DAST Live Server", confirm=True)

    # ----- Custom flags tab -----

    # ----- Custom flags tab -----
    def _build_flags_tab(self, parent):
        parent.columnconfigure(0, weight=3)
        parent.columnconfigure(1, weight=2)
        p = self._panel(parent, "Local Flag Catalog — dibaca dari nuclei -h")
        ttk.Label(p, text="Cari flag, alias, kategori atau deskripsi. Pilih flag untuk melihat tipe argumen dan menambahkannya ke command.", style="Muted.TLabel", wraplength=1000).pack(anchor="w")
        self._v("flag_search", "")
        ttk.Entry(p, textvariable=self.vars["flag_search"]).pack(fill=X, pady=(5, 8))
        self.vars["flag_search"].trace_add("write", lambda *_: self._refresh_flag_catalog())
        columns = ("flag", "aliases", "argument", "category", "description")
        self.flag_tree = ttk.Treeview(p, columns=columns, show="headings", height=15)
        widths = {"flag": 190, "aliases": 180, "argument": 90, "category": 150, "description": 560}
        for col in columns:
            self.flag_tree.heading(col, text=col.title())
            self.flag_tree.column(col, width=widths[col], minwidth=70, stretch=col == "description")
        yscroll = ttk.Scrollbar(p, orient="vertical", command=self.flag_tree.yview)
        xscroll = ttk.Scrollbar(p, orient="horizontal", command=self.flag_tree.xview)
        self.flag_tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        self.flag_tree.pack(fill=BOTH, expand=True, side=LEFT)
        yscroll.pack(side=RIGHT, fill=Y)
        xscroll.pack(fill=X)
        self.flag_tree.bind("<<TreeviewSelect>>", self._on_flag_select)

        p = self._panel(parent, "Selected Flag")
        self._v("selected_flag", "")
        self._v("selected_flag_value", "")
        self.selected_flag_label = ttk.Label(p, text="Belum ada flag dipilih", style="Panel.TLabel")
        self.selected_flag_label.pack(anchor="w")
        ttk.Label(p, text="Nilai argumen (kosongkan hanya untuk flag boolean)", style="Panel.TLabel").pack(anchor="w", pady=(7, 2))
        ttk.Entry(p, textvariable=self.vars["selected_flag_value"]).pack(fill=X)
        self.flag_add_button = ttk.Button(p, text="Tambahkan ke Command", style="Primary.TButton", command=self.add_custom_flag)
        self.flag_add_button.pack(anchor="w", pady=(7, 0))
        ttk.Label(p, text="Flag berbahaya/maintenance (mis. -code, -file, -lfa, -reset, -up) dibatasi atau perlu menu khusus.", style="Muted.TLabel", wraplength=1050).pack(anchor="w", pady=(8, 0))

        p = self._panel(parent, "Flag Tambahan Aktif")
        self.custom_tree = ttk.Treeview(p, columns=("flag", "value"), show="headings", height=7)
        self.custom_tree.heading("flag", text="Flag")
        self.custom_tree.heading("value", text="Value")
        self.custom_tree.column("flag", width=240)
        self.custom_tree.column("value", width=640)
        self.custom_tree.pack(fill=X)
        row = ttk.Frame(p, style="Panel.TFrame")
        row.pack(fill=X, pady=(6, 0))
        ttk.Button(row, text="Hapus Terpilih", style="Secondary.TButton", command=self.remove_custom_flag).pack(side=LEFT)
        ttk.Button(row, text="Hapus Semua", style="Secondary.TButton", command=self.clear_custom_flags).pack(side=LEFT, padx=5)

    # ----- Template manager tab -----
    def _build_templates_tab(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=1)
        left, right = ttk.Frame(parent), ttk.Frame(parent)
        left.grid(row=0, column=0, sticky="nsew")
        right.grid(row=0, column=1, sticky="nsew")

        p = self._panel(left, "01 · Engine dan Template")
        ttk.Label(p, text="Nuclei binary", style="Panel.TLabel").pack(anchor="w")
        row = ttk.Frame(p, style="Panel.TFrame")
        row.pack(fill=X, pady=(3, 6))
        ttk.Entry(row, textvariable=self.engine_path).pack(side=LEFT, fill=X, expand=True)
        ttk.Button(row, text="Pilih", style="Secondary.TButton", command=self.choose_engine).pack(side=LEFT, padx=(5, 0))
        self._v("template_dir", str(Path.home() / "nuclei-templates"))
        ttk.Label(p, text="Template directory", style="Panel.TLabel").pack(anchor="w")
        row = ttk.Frame(p, style="Panel.TFrame")
        row.pack(fill=X, pady=(3, 7))
        ttk.Entry(row, textvariable=self.vars["template_dir"]).pack(side=LEFT, fill=X, expand=True)
        ttk.Button(row, text="Browse", style="Secondary.TButton", command=self.choose_template_dir).pack(side=LEFT, padx=(5, 0))
        buttons = ttk.Frame(p, style="Panel.TFrame")
        buttons.pack(fill=X)
        for label, cmd in [("Update Engine", self.update_engine), ("Update Templates", self.update_templates), ("Check Version", self._refresh_engine_info), ("List Tags", self.list_tags), ("List Templates", self.list_templates)]:
            ttk.Button(buttons, text=label, style="Secondary.TButton", command=cmd).pack(fill=X, pady=2)

        p = self._panel(left, "02 · Validasi dan inspeksi")
        ttk.Label(p, text="Template file/directory untuk operasi", style="Panel.TLabel").pack(anchor="w")
        row = ttk.Frame(p, style="Panel.TFrame")
        row.pack(fill=X, pady=(3, 6))
        ttk.Entry(row, textvariable=self._v("manager_template_path")).pack(side=LEFT, fill=X, expand=True)
        ttk.Button(row, text="Browse", style="Secondary.TButton", command=self.choose_manager_template).pack(side=LEFT, padx=(5, 0))
        ttk.Button(p, text="Validate Template", style="Secondary.TButton", command=self.validate_template).pack(fill=X, pady=2)
        ttk.Button(p, text="Display Template", style="Secondary.TButton", command=self.display_template).pack(fill=X, pady=2)
        ttk.Label(p, text="Pilih file/direktori template milikmu atau dari koleksi resmi yang telah diperiksa.", style="Muted.TLabel", wraplength=600).pack(anchor="w", pady=(6, 0))

        p = self._panel(right, "03 · Filter Template Catalog")
        self._grid_entry(p, "Tags", self._v("manager_tags"), 0, 0)
        self._grid_entry(p, "Severity", self._v("manager_severity"), 1, 0)
        self._grid_entry(p, "Template ID", self._v("manager_ids"), 2, 0)
        ttk.Button(p, text="List Templates dengan Filter", style="Primary.TButton", command=self.list_templates_filtered).pack(anchor="w", pady=(7, 0))

        p = self._panel(right, "04 · Catatan kompatibilitas")
        ttk.Label(p, text="NucLeX mendeteksi flag dari binary yang dipilih. Opsi yang tidak didukung versi lokal tidak akan dimasukkan ke perintah. Update engine/template memakai command Nuclei resmi.", style="Muted.TLabel", wraplength=600).pack(anchor="w")

    # ----- Uncover tab -----
    def _build_uncover_tab(self, parent):
        p = self._panel(parent, "Nuclei Uncover — Asset Search")
        ttk.Label(p, text="Uncover adalah modul pencarian aset yang disertakan dalam Nuclei. Gunakan query yang hanya mencakup aset sendiri atau aset yang memiliki izin pengujian.", style="Muted.TLabel", wraplength=1100).pack(anchor="w")
        self._v("uncover_query", "")
        self._v("uncover_engine", "shodan")
        self._v("uncover_fields", "ip,port,host")
        self._v("uncover_limit", "100")
        self._v("uncover_rate", "60")
        ttk.Label(p, text="Query", style="Panel.TLabel").pack(anchor="w", pady=(8, 2))
        ttk.Entry(p, textvariable=self.vars["uncover_query"]).pack(fill=X)
        self._grid_entry(p, "Output file (opsional)", self._v("uncover_output"), 0, 0)
        row = ttk.Frame(p, style="Panel.TFrame")
        row.pack(fill=X, pady=(8, 0))
        for col in range(4): row.columnconfigure(col, weight=1)
        for col, (label, key, values) in enumerate([
            ("Engine", "uncover_engine", UNCOVER_ENGINES), ("Fields", "uncover_fields", None),
            ("Limit", "uncover_limit", None), ("Rate limit", "uncover_rate", None),
        ]):
            cell = ttk.Frame(row, style="Panel.TFrame")
            cell.grid(row=0, column=col, sticky="ew", padx=5)
            ttk.Label(cell, text=label, style="Panel.TLabel").pack(anchor="w")
            if values:
                ttk.Combobox(cell, textvariable=self.vars[key], values=values, state="readonly").pack(fill=X, pady=(3, 0))
            else:
                ttk.Entry(cell, textvariable=self.vars[key]).pack(fill=X, pady=(3, 0))
        self._check_grid(p, "Saya berwenang melakukan pencarian aset dalam query ini.", "uncover_authorized", 0, 0)
        ttk.Button(p, text="Preview Uncover Command", style="Secondary.TButton", command=self.preview_uncover).pack(anchor="w", pady=(8, 3))
        ttk.Button(p, text="Run Uncover Search", style="Primary.TButton", command=self.run_uncover).pack(anchor="w")
        self.uncover_preview = tk.Text(p, height=4, bg="#08111e", fg="#a8f0d5", relief="flat", font=("DejaVu Sans Mono", 9), padx=8, pady=8)
        self.uncover_preview.pack(fill=X, pady=(9, 0))
        self.uncover_preview.insert("1.0", "Command Uncover akan ditampilkan di sini.")

    # ----- Profiles and reports tab -----
    def _build_profiles_tab(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=1)
        left, right = ttk.Frame(parent), ttk.Frame(parent)
        left.grid(row=0, column=0, sticky="nsew")
        right.grid(row=0, column=1, sticky="nsew")
        p = self._panel(left, "Saved Scan Profiles")
        self._v("profile_name", "My Scan Profile")
        ttk.Label(p, text="Nama profil", style="Panel.TLabel").pack(anchor="w")
        ttk.Entry(p, textvariable=self.vars["profile_name"]).pack(fill=X, pady=(3, 6))
        self.profile_list = ttk.Treeview(p, columns=("name", "updated"), show="headings", height=10)
        self.profile_list.heading("name", text="Profile")
        self.profile_list.heading("updated", text="Updated")
        self.profile_list.column("name", width=260)
        self.profile_list.column("updated", width=150)
        self.profile_list.pack(fill=X)
        buttons = ttk.Frame(p, style="Panel.TFrame")
        buttons.pack(fill=X, pady=(7, 0))
        ttk.Button(buttons, text="Save Current", style="Primary.TButton", command=self.save_profile).pack(side=LEFT)
        ttk.Button(buttons, text="Load Selected", style="Secondary.TButton", command=self.load_profile).pack(side=LEFT, padx=5)
        ttk.Button(buttons, text="Delete Selected", style="Danger.TButton", command=self.delete_profile).pack(side=LEFT)

        p = self._panel(right, "Scan History")
        self.history_tree = ttk.Treeview(p, columns=("time", "profile", "status", "output"), show="headings", height=10)
        for col, title, width in [("time", "Time", 145), ("profile", "Profile", 150), ("status", "Status", 100), ("output", "Output", 340)]:
            self.history_tree.heading(col, text=title)
            self.history_tree.column(col, width=width)
        self.history_tree.pack(fill=X)
        history_actions = ttk.Frame(p, style="Panel.TFrame")
        history_actions.pack(fill=X, pady=(7, 0))
        ttk.Button(history_actions, text="Refresh History", style="Secondary.TButton", command=self.refresh_history).pack(side=LEFT)
        ttk.Button(history_actions, text="Analyze Selected Output", style="Secondary.TButton", command=self.analyze_selected_history).pack(side=LEFT, padx=5)

        p = self._panel(right, "Reports Folder")
        self.reports_tree = ttk.Treeview(p, columns=("name", "size", "modified"), show="headings", height=8)
        for col, title, width in [("name", "File / Folder", 360), ("size", "Size", 90), ("modified", "Modified", 170)]:
            self.reports_tree.heading(col, text=title)
            self.reports_tree.column(col, width=width)
        self.reports_tree.pack(fill=X)
        row = ttk.Frame(p, style="Panel.TFrame")
        row.pack(fill=X, pady=(7, 0))
        ttk.Button(row, text="Refresh", style="Secondary.TButton", command=self._refresh_reports).pack(side=LEFT)
        ttk.Button(row, text="Open Selected", style="Secondary.TButton", command=self.open_selected_report).pack(side=LEFT, padx=5)
        ttk.Button(row, text="Open Folder", style="Secondary.TButton", command=self.open_reports).pack(side=LEFT)

    # ----- Live console -----
    def _build_console_tab(self, parent):
        p = self._panel(parent, "Live Output and Command Execution")
        top = ttk.Frame(p, style="Panel.TFrame")
        top.pack(fill=X)
        self.scan_state = ttk.Label(top, text="IDLE", style="Section.TLabel")
        self.scan_state.pack(side=LEFT)
        ttk.Button(top, text="Clear Output", style="Secondary.TButton", command=self.clear_log).pack(side=RIGHT)
        ttk.Label(p, text="Command preview", style="Panel.TLabel").pack(anchor="w", pady=(8, 3))
        self.command_text = tk.Text(p, height=5, bg="#08111e", fg="#a8f0d5", insertbackground="#ffffff", relief="flat", wrap="word", font=("DejaVu Sans Mono", 8), padx=9, pady=8)
        self.command_text.pack(fill=X)
        self.command_text.insert("1.0", "Perintah yang akan dijalankan tampil di sini.")
        self.command_text.configure(state="disabled")
        ttk.Button(p, text="Copy Command", style="Secondary.TButton", command=self.copy_command).pack(anchor="w", pady=(5, 8))
        ttk.Label(p, text="Live process output", style="Panel.TLabel").pack(anchor="w", pady=(3, 3))
        self.log_text = ScrolledText(p, height=26, bg="#08111e", fg="#d4deeb", insertbackground="#ffffff", relief="flat", wrap="word", font=("DejaVu Sans Mono", 8), padx=9, pady=8)
        self.log_text.pack(fill=BOTH, expand=True)
        self.log_text.insert(END, f"{APP_NAME} v{APP_VERSION} siap. Nuclei output akan tampil di sini.\n")

    # ----- Engine discovery -----
    def _refresh_engine_info(self):
        engine = self.engine_path.get().strip()
        resolved = shutil.which(engine) if not os.path.isabs(engine) else engine
        if not resolved or not Path(resolved).is_file():
            self.engine_version = "Tidak ditemukan"
            self.template_version = "Tidak diketahui"
            self.flag_definitions = []
            self.supported_flags = set()
            self._reindex_flags()
            self.status_label.configure(text="Nuclei belum ditemukan. Pilih binary yang benar atau pasang Nuclei.")
            self._append_log("[ERROR] Nuclei binary tidak ditemukan.\n")
            return
        self.engine_path.set(resolved)
        try:
            ver = subprocess.run([resolved, "-version"], capture_output=True, text=True, timeout=10)
            version_line = ((ver.stdout or ver.stderr).strip().splitlines() or ["Versi tidak terbaca"])[0]
            self.engine_version = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", version_line).strip()
        except Exception as exc:
            self.engine_version = f"Gagal membaca versi: {exc}"
        try:
            tv = subprocess.run([resolved, "-tv"], capture_output=True, text=True, timeout=10)
            template_line = ((tv.stdout or tv.stderr).strip().splitlines() or ["Tidak diketahui"])[0]
            self.template_version = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", template_line).strip()
        except Exception:
            self.template_version = "Tidak diketahui"
        try:
            help_result = subprocess.run([resolved, "-h"], capture_output=True, text=True, timeout=15)
            help_text = (help_result.stdout or "") + "\n" + (help_result.stderr or "")
            self.flag_definitions = parse_help_flags(help_text)
        except Exception as exc:
            self.flag_definitions = []
            self._append_log(f"[ERROR] Gagal membaca nuclei -h: {exc}\n")
        self._reindex_flags()
        self.status_label.configure(text=f"Engine siap. {len(self.flag_definitions)} flag lokal dibaca dari nuclei -h.")
        self._append_log(f"[INFO] Engine: {resolved}\n[INFO] {self.engine_version}\n[INFO] Templates: {self.template_version}\n[INFO] Flag definitions: {len(self.flag_definitions)}\n")
        self._refresh_flag_catalog()
        self._refresh_module_matrix()

    def _reindex_flags(self):
        self.supported_flags = set()
        self.flag_lookup = {}
        self.flag_alias_to_primary = {}
        for definition in self.flag_definitions:
            self.flag_lookup[definition.primary] = definition
            for alias in definition.aliases:
                self.supported_flags.add(alias)
                self.flag_alias_to_primary[alias] = definition.primary

    def choose_engine(self):
        path = filedialog.askopenfilename(title="Pilih binary Nuclei")
        if path:
            self.engine_path.set(path)
            self._refresh_engine_info()

    # ----- Browsers -----
    def choose_target_file(self):
        path = filedialog.askopenfilename(title="Pilih daftar target", filetypes=[("Text files", "*.txt *.list"), ("All files", "*")])
        if path:
            self._v("target_file").set(path)
            self._v("target_mode").set("Target List File")

    def choose_template(self):
        path = filedialog.askopenfilename(title="Pilih template", filetypes=[("YAML", "*.yaml *.yml"), ("All files", "*")])
        if not path:
            path = filedialog.askdirectory(title="Pilih direktori template")
        if path:
            self._v("template_path").set(path)

    def choose_workflow(self):
        path = filedialog.askopenfilename(title="Pilih workflow", filetypes=[("YAML", "*.yaml *.yml"), ("All files", "*")])
        if not path:
            path = filedialog.askdirectory(title="Pilih direktori workflow")
        if path:
            self._v("workflow_path").set(path)

    def choose_reports_dir(self):
        path = filedialog.askdirectory(title="Pilih folder laporan")
        if path:
            self._v("reports_dir").set(path)
            self.reports_dir = Path(path).expanduser()

    def choose_template_dir(self):
        path = filedialog.askdirectory(title="Pilih template directory")
        if path:
            self._v("template_dir").set(path)

    def choose_manager_template(self):
        path = filedialog.askopenfilename(title="Pilih file template", filetypes=[("YAML", "*.yaml *.yml"), ("All files", "*")])
        if not path:
            path = filedialog.askdirectory(title="Pilih direktori template")
        if path:
            self._v("manager_template_path").set(path)

    # ----- validation and flag helpers -----
    def validate_target_scope(self):
        try:
            mode = self._v("target_mode", "Single URL / Host").get()
            if mode == "Single URL / Host":
                target = self._v("target").get().strip()
                if not self._validate_host(target):
                    raise ValueError("Masukkan URL/hostname/IP target yang valid.")
                items = [target]
            elif mode == "Target List File":
                items = self._read_target_file(self._v("target_file").get().strip())
            elif mode == "Inline Target List":
                items = [x.strip() for x in self._text_value("inline_targets").splitlines() if x.strip() and not x.strip().startswith("#")]
                self._validate_target_list(items)
            else:
                resume = self._v("resume_file").get().strip()
                if not resume or not Path(resume).expanduser().is_file():
                    raise ValueError("Resume file tidak ditemukan.")
                items = []
            self._enforce_scope_targets(items)
            excluded = safe_split_values(self._v("exclude_hosts").get())
            for host in excluded:
                try:
                    ipaddress.ip_network(host, strict=False)
                except ValueError:
                    if not self._validate_host(host):
                        raise ValueError(f"Exclude host tidak valid: {host}")
            messagebox.showinfo(APP_NAME, f"Validasi berhasil.\nTarget/input: {len(items)} item\nExclude entries: {len(excluded)}\nMode: {mode}")
        except Exception as exc:
            messagebox.showerror(APP_NAME, str(exc))

    @staticmethod
    def _validate_host(value: str) -> bool:
        value = value.strip()
        if not value or value.startswith("-") or any(ch.isspace() for ch in value):
            return False
        if any(ch in value for ch in "\x00\n\r") or "*" in value or "," in value:
            return False
        try:
            ipaddress.ip_address(value.strip("[]"))
            return True
        except ValueError:
            pass
        candidate = value if "://" in value else "//" + value
        try:
            parsed = urlsplit(candidate)
            if parsed.scheme and parsed.scheme not in ("http", "https"):
                return False
            host = parsed.hostname
            if not host:
                return False
            _ = parsed.port
            try:
                ipaddress.ip_address(host)
                return True
            except ValueError:
                pass
            if len(host) > 253 or not re.fullmatch(r"[A-Za-z0-9.-]+", host):
                return False
            labels = host.rstrip(".").split(".")
            return all(label and len(label) <= 63 and not label.startswith("-") and not label.endswith("-") for label in labels)
        except ValueError:
            return False

    def _validate_target_list(self, items: list[str]):
        if not items:
            raise ValueError("Daftar target kosong.")
        for index, item in enumerate(items, 1):
            if not self._validate_host(item):
                raise ValueError(f"Target baris {index} tidak valid: {item}")
        return items

    def _read_target_file(self, file_path: str) -> list[str]:
        path = Path(file_path).expanduser()
        if not path.is_file() or not os.access(path, os.R_OK):
            raise ValueError("File target tidak ditemukan atau tidak dapat dibaca.")
        entries = [line.strip() for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip() and not line.strip().startswith("#")]
        return self._validate_target_list(entries)

    @staticmethod
    def _parse_int(value: str, label: str, low: int = 0, high: int = 1000000000, optional: bool = False) -> int | None:
        raw = value.strip()
        if optional and not raw:
            return None
        try:
            number = int(raw)
        except ValueError:
            raise ValueError(f"{label} harus berupa angka bulat.")
        if not low <= number <= high:
            raise ValueError(f"{label} harus berada pada rentang {low}–{high}.")
        return number

    def _flag(self, long_flag: str, short_flag: str | None = None) -> str:
        for candidate in (long_flag, short_flag):
            if candidate and candidate in self.supported_flags:
                return candidate
        raise ValueError(f"Flag {long_flag} tidak tersedia pada binary Nuclei yang dipilih.")

    def _add(self, args: list[str], long_flag: str, value: str | None = None, short_flag: str | None = None):
        flag = self._flag(long_flag, short_flag)
        args.append(flag)
        if value is not None:
            args.append(str(value))

    def _text_value(self, key: str) -> str:
        widget = self.text_fields.get(key)
        return widget.get("1.0", "end-1c").strip() if widget else ""

    def _add_comma_values(self, args: list[str], long_flag: str, raw: str, short_flag: str | None = None):
        values = safe_split_values(raw)
        if values:
            self._add(args, long_flag, ",".join(values), short_flag)

    def _validate_proxy(self, proxy: str):
        if not proxy:
            return
        parsed = urlsplit(proxy)
        if parsed.scheme not in ("http", "https", "socks5", "socks5h") or not parsed.hostname:
            raise ValueError("Proxy harus berformat http://host:port atau socks5://host:port.")
        try:
            _ = parsed.port
        except ValueError as exc:
            raise ValueError("Port proxy tidak valid.") from exc

    def _build_scan_args(self, output_path: Path | None = None) -> list[str]:
        if not self.supported_flags:
            raise ValueError("Flag Nuclei belum terbaca. Klik Check Engine atau pilih binary Nuclei yang benar.")
        engine = self.engine_path.get().strip()
        resolved = shutil.which(engine) if not os.path.isabs(engine) else engine
        if not resolved or not Path(resolved).is_file():
            raise ValueError("Binary Nuclei tidak ditemukan.")
        args = [resolved]

        # Target mode
        mode = self._v("target_mode", "Single URL / Host").get()
        scope_targets: list[str] = []
        if mode == "Single URL / Host":
            target = self._v("target").get().strip()
            if not self._validate_host(target):
                raise ValueError("Masukkan URL/hostname/IP target yang valid.")
            scope_targets = [target]
            self._add(args, "-target", target, "-u")
        elif mode == "Target List File":
            path = self._v("target_file").get().strip()
            scope_targets = self._read_target_file(path)
            self._add(args, "-list", str(Path(path).expanduser()), "-l")
        elif mode == "Inline Target List":
            inline = self._text_value("inline_targets")
            scope_targets = [x.strip() for x in inline.splitlines() if x.strip() and not x.strip().startswith("#")]
            self._validate_target_list(scope_targets)
            self._add(args, "-targets-inline", "\n".join(scope_targets))
        elif mode == "Resume from File":
            resume_file = self._v("resume_file").get().strip()
            if not resume_file or not Path(resume_file).expanduser().is_file():
                raise ValueError("Pilih file resume Nuclei yang valid.")
            self._add(args, "-resume", str(Path(resume_file).expanduser()))
        else:
            raise ValueError("Mode target tidak dikenal.")
        self._enforce_scope_targets(scope_targets)

        excluded_hosts = safe_split_values(self._v("exclude_hosts").get())
        for excluded in excluded_hosts:
            try:
                ipaddress.ip_network(excluded, strict=False)
            except ValueError:
                if not self._validate_host(excluded):
                    raise ValueError(f"Exclude host tidak valid: {excluded}")
        self._add_comma_values(args, "-exclude-hosts", self._v("exclude_hosts").get(), "-eh")
        if self._b("scan_all_ips").get(): self._add(args, "-scan-all-ips", None, "-sa")
        ip_version = self._v("ip_version", "").get().strip()
        if ip_version: self._add(args, "-ip-version", ip_version, "-iv")

        profile_name = self._v("profile", "Quick Scan").get()
        profile = PROFILES.get(profile_name, {})
        severity = self._v("severity", "Profile default").get()
        if severity == "Profile default": severity = profile.get("severity", "")
        if severity and severity != "All": self._add(args, "-severity", severity, "-s")
        protocol = self._v("protocol", "Profile default").get()
        if protocol == "Profile default": protocol = profile.get("protocol", "")
        if protocol and protocol != "Any": self._add(args, "-type", protocol, "-pt")

        tags = safe_split_values(profile.get("tags", "")) + safe_split_values(self._v("tags").get())
        if tags: self._add(args, "-tags", ",".join(dict.fromkeys(tags)))
        self._add_comma_values(args, "-exclude-tags", self._v("exclude_tags").get(), "-etags")
        self._add_comma_values(args, "-template-id", self._v("template_ids").get(), "-id")
        self._add_comma_values(args, "-exclude-id", self._v("exclude_ids").get(), "-eid")
        self._add_comma_values(args, "-author", self._v("author").get(), "-a")
        self._add_comma_values(args, "-exclude-severity", self._v("exclude_severity").get(), "-es")
        condition = self._v("template_condition").get().strip()
        if condition: self._add(args, "-template-condition", condition, "-tc")
        self._add_comma_values(args, "-include-tags", self._v("include_tags").get(), "-itags")
        self._add_comma_values(args, "-include-templates", self._v("include_templates").get(), "-it")
        self._add_comma_values(args, "-exclude-templates", self._v("exclude_templates").get(), "-et")
        self._add_comma_values(args, "-exclude-matchers", self._v("exclude_matchers").get(), "-em")
        self._add_comma_values(args, "-exclude-type", self._v("exclude_protocols").get(), "-ept")
        new_version = self._v("new_template_version").get().strip()
        if new_version: self._add(args, "-new-templates-version", new_version, "-ntv")
        template_profile = self._v("template_profile").get().strip()
        if template_profile: self._add(args, "-profile", template_profile, "-tp")

        template_path = self._v("template_path").get().strip()
        template_url = self._v("template_url").get().strip()
        workflow_path = self._v("workflow_path").get().strip()
        workflow_url = self._v("workflow_url").get().strip()
        if profile.get("custom") and not template_path and not template_url:
            raise ValueError("Profil Custom Template memerlukan template file/directory atau template URL.")
        if template_path:
            if not Path(template_path).expanduser().exists(): raise ValueError("Path template tidak ditemukan.")
            self._add(args, "-templates", str(Path(template_path).expanduser()), "-t")
        if template_url: self._add_comma_values(args, "-template-url", template_url, "-turl")
        if workflow_path:
            if not Path(workflow_path).expanduser().exists(): raise ValueError("Path workflow tidak ditemukan.")
            self._add(args, "-workflows", str(Path(workflow_path).expanduser()), "-w")
        if workflow_url: self._add_comma_values(args, "-workflow-url", workflow_url, "-wurl")
        if profile.get("workflow") and not workflow_path and not workflow_url:
            raise ValueError("Profil Workflow memerlukan workflow file/directory atau URL.")
        if self._b("new_templates").get() or self._b("new_templates_advanced").get(): self._add(args, "-new-templates", None, "-nt")
        if self._b("automatic_scan").get(): self._add(args, "-automatic-scan", None, "-as")
        headless_active = self._b("headless").get() or profile.get("headless") or self._b("headless_advanced").get()
        if headless_active:
            self._add(args, "-headless")
            page_timeout = self._parse_int(self._v("page_timeout", "20").get(), "page timeout", 1, 3600)
            self._add(args, "-page-timeout", str(page_timeout))
            for key, flag, short, low, high in [("headless_bulk", "-headless-bulk-size", "-hbs", 1, 10000), ("headless_concurrency", "-headless-concurrency", "-headc", 1, 10000)]:
                value = self._parse_int(self._v(key).get(), key, low, high, optional=True)
                if value is not None: self._add(args, flag, str(value), short)

        # Input format settings
        input_mode = self._v("input_mode", "list").get()
        if mode in ("Target List File", "Inline Target List") and input_mode != "list": self._add(args, "-input-mode", input_mode, "-im")
        for key, flag, short in [("required_only", "-required-only", "-ro"), ("skip_format_validation", "-skip-format-validation", "-sfv"), ("vars_text_templating", "-vars-text-templating", "-vtt")]:
            if self._b(key).get(): self._add(args, flag, None, short)
        self._add_comma_values(args, "-var-file-paths", self._v("var_file_paths").get(), "-vfp")

        # Performance / timeout options
        numeric_specs = [
            ("rate_limit", "-rate-limit", "-rl", 1, 100000),
            ("concurrency", "-concurrency", "-c", 1, 10000),
            ("bulk_size", "-bulk-size", "-bs", 1, 10000),
            ("timeout", "-timeout", None, 1, 3600),
            ("retries", "-retries", None, 0, 100),
        ]
        for key, flag, short, low, high in numeric_specs:
            val = self._parse_int(self._v(key).get(), key, low, high)
            self._add(args, flag, str(val), short)
        optional_numeric = [
            ("headless_bulk", "-headless-bulk-size", "-hbs", 1, 10000),
            ("headless_concurrency", "-headless-concurrency", "-headc", 1, 10000),
            ("js_concurrency", "-js-concurrency", "-jsc", 1, 100000),
            ("payload_concurrency", "-payload-concurrency", "-pc", 1, 10000),
            ("probe_concurrency", "-probe-concurrency", "-prc", 1, 10000),
            ("template_loading_concurrency", "-template-loading-concurrency", "-tlc", 1, 10000),
            ("max_host_error", "-max-host-error", "-mhe", 1, 100000),
            ("max_redirects", "-max-redirects", "-mr", 0, 100),
            ("response_size_read", "-response-size-read", "-rsr", 1, 1000000000),
            ("response_size_save", "-response-size-save", "-rss", 1, 1000000000),
            ("fuzz_param_frequency", "-fuzz-param-frequency", None, 1, 1000000),
        ]
        for key, flag, short, low, high in optional_numeric:
            raw = self._v(key).get()
            value = self._parse_int(raw, key, low, high, optional=True)
            if value is not None: self._add(args, flag, str(value), short)
        for key, flag, short in [("rate_duration", "-rate-limit-duration", "-rld"), ("max_time", "-max-time", "-mt"), ("input_read_timeout", "-input-read-timeout", "-irt")]:
            raw = self._v(key).get().strip()
            if raw: self._add(args, flag, raw, short)
        strategy = self._v("scan_strategy", "auto").get()
        if strategy: self._add(args, "-scan-strategy", strategy, "-ss")
        bool_map = [
            ("per_host_rate", "-per-host-rate-limit", None), ("no_mhe", "-no-mhe", "-nmhe"),
            ("stream", "-stream", None), ("no_httpx", "-no-httpx", "-nh"), ("preflight", "-preflight-portscan", None),
            ("no_stdin", "-no-stdin", None), ("stop_first_match", "-stop-at-first-match", "-spm"),
            ("disable_clustering", "-disable-clustering", "-dc"), ("leave_default_ports", "-leave-default-ports", "-ldp"),
            ("system_resolvers", "-system-resolvers", "-sr"), ("env_vars", "-env-vars", "-ev"),
            ("show_match_line", "-show-match-line", "-sml"), ("disable_redirects", "-disable-redirects", "-dr"),
            ("follow_host_redirects", "-follow-host-redirects", "-fhr"), ("force_http2", "-force-http2", "-fh2"),
            ("verbose", "-verbose", "-v"), ("show_loaded_templates", "-vv", None), ("stats", "-stats", None),
        ]
        for key, flag, short in bool_map:
            if self._b(key).get(): self._add(args, flag, None, short)
        if self._b("passive").get() or self._b("passive_advanced").get(): self._add(args, "-passive")
        if self._b("stats").get(): self._add(args, "-stats-interval", "5", "-si")
        if self._b("follow_redirects").get(): self._add(args, "-follow-redirects", None, "-fr")
        if self._b("proxy_internal").get(): self._add(args, "-proxy-internal", None, "-pi")
        dialer_keep_alive = self._v("dialer_keep_alive").get().strip()
        if dialer_keep_alive: self._add(args, "-dialer-keep-alive", dialer_keep_alive, "-dka")

        # HTTP headers and variables
        proxy = self._v("proxy").get().strip()
        self._validate_proxy(proxy)
        if proxy: self._add(args, "-proxy", proxy, "-p")
        for line in self._text_value("headers").splitlines():
            header = line.strip()
            if not header: continue
            if "\r" in header or "\n" in header or ":" not in header or header.startswith(":"):
                raise ValueError(f"HTTP header tidak valid: {header}")
            self._add(args, "-header", header, "-H")
        for line in self._text_value("variables").splitlines():
            item = line.strip()
            if not item: continue
            if "=" not in item or item.startswith("="):
                raise ValueError(f"Variabel harus key=value: {item}")
            self._add(args, "-var", item, "-V")
        resolvers = self._v("resolvers").get().strip()
        if resolvers: self._add(args, "-resolvers", resolvers, "-r")
        for key, flag, short in [("sni", "-sni", None), ("interface", "-interface", "-i"), ("source_ip", "-source-ip", "-sip"), ("client_cert", "-client-cert", "-cc"), ("client_key", "-client-key", "-ck"), ("client_ca", "-client-ca", "-ca")]:
            value = self._v(key).get().strip()
            if value: self._add(args, flag, value, short)
        # Client certificate paths and Nuclei secrets are local files; validate them before execution.
        for key, label in [("client_cert", "Client certificate"), ("client_key", "Client private key"), ("client_ca", "Client CA")]:
            raw_path = self._v(key).get().strip()
            if raw_path and not Path(raw_path).expanduser().is_file():
                raise ValueError(f"{label} tidak ditemukan: {raw_path}")
        secret_paths = safe_split_values(self._v("secret_file").get())
        for secret in secret_paths:
            secret_path = Path(secret).expanduser()
            if not secret_path.is_file() or not os.access(secret_path, os.R_OK):
                raise ValueError(f"Secrets file tidak ditemukan/tidak bisa dibaca: {secret}")
            if os.name == "posix":
                mode_bits = secret_path.stat().st_mode & 0o777
                if mode_bits & 0o077:
                    raise ValueError(f"Permissions secrets file terlalu terbuka ({oct(mode_bits)}). Jalankan chmod 600 {shlex.quote(str(secret_path))}.")
        if secret_paths:
            self._add(args, "-secret-file", ",".join(str(Path(x).expanduser()) for x in secret_paths), "-sf")
        if self._b("prefetch_secrets").get():
            if not secret_paths:
                raise ValueError("Pilih secrets file sebelum mengaktifkan prefetch secrets.")
            self._add(args, "-prefetch-secrets", None, "-ps")

        # Project mode
        project_path = self._v("project_path").get().strip()
        if self._b("project").get():
            self._add(args, "-project")
            if project_path: self._add(args, "-project-path", project_path)

        # Headless options
        for key, flag, short in [("show_browser", "-show-browser", "-sb"), ("system_chrome", "-system-chrome", "-sc")]:
            if self._b(key).get(): self._add(args, flag, None, short)
        self._add_comma_values(args, "-headless-options", self._v("headless_options").get(), "-ho")
        cdp = self._v("cdp_endpoint").get().strip()
        if cdp: self._add(args, "-cdp-endpoint", cdp, "-cdpe")

        # DAST requires its own explicit acknowledgement.
        if self._b("dast_enabled").get():
            if not self._b("dast_authorized").get():
                raise ValueError("DAST aktif. Centang konfirmasi khusus bahwa DAST hanya dijalankan pada aplikasi lab/scope izin.")
            self._add(args, "-dast")
            self._add(args, "-fuzz-aggression", self._v("fuzz_aggression", "low").get(), "-fa")
            self._add(args, "-fuzzing-type", self._v("fuzz_type", "replace").get(), "-ft")
            self._add(args, "-fuzzing-mode", self._v("fuzz_mode", "single").get(), "-fm")
            if self._b("display_fuzz_points").get(): self._add(args, "-display-fuzz-points", None, "-dfp")
            dast_report = self._v("dast_report").get().strip()
            if dast_report: self._add(args, "-dast-report", dast_report, "-dtr")
            if self._v("fuzz_scope").get().strip(): self._add(args, "-fuzz-scope", self._v("fuzz_scope").get().strip(), "-cs")
            if self._v("fuzz_out_scope").get().strip(): self._add(args, "-fuzz-out-scope", self._v("fuzz_out_scope").get().strip(), "-cos")

        # Interactsh
        if self._b("no_interactsh").get(): self._add(args, "-no-interactsh", None, "-ni")
        else:
            server, token = self._v("interactsh_server").get().strip(), self._v("interactsh_token").get().strip()
            if server: self._add(args, "-interactsh-server", server, "-iserver")
            if token: self._add(args, "-interactsh-token", token, "-itoken")
            for key, flag in [("interactions_cache_size", "-interactions-cache-size"), ("interactions_eviction", "-interactions-eviction"), ("interactions_poll_duration", "-interactions-poll-duration"), ("interactions_cooldown_period", "-interactions-cooldown-period")]:
                value = self._v(key).get().strip()
                if value: self._add(args, flag, str(self._parse_int(value, key, 1, 100000)))

        # Output generation
        fmt = self._v("output_format", "JSONL").get()
        if output_path:
            if fmt == "JSONL": self._add(args, "-jsonl", None, "-j"); self._add(args, "-output", str(output_path), "-o")
            elif fmt == "JSON": self._add(args, "-json-export", str(output_path), "-je")
            elif fmt == "PDF": self._add(args, "-pdf-export", str(output_path), "-pe")
            elif fmt == "Markdown": self._add(args, "-markdown-export", str(output_path), "-me")
            elif fmt == "SARIF": self._add(args, "-sarif-export", str(output_path), "-se")
            else: self._add(args, "-output", str(output_path), "-o")
        if self._b("silent").get(): self._add(args, "-silent")
        if self._b("timestamp").get(): self._add(args, "-timestamp", None, "-ts")
        if self._b("omit_raw").get(): self._add(args, "-omit-raw", None, "-or")
        if self._b("omit_template").get(): self._add(args, "-omit-template", None, "-ot")
        if self._b("store_resp").get(): self._add(args, "-store-resp", None, "-sresp")
        store_resp_dir = self._v("store_resp_dir").get().strip()
        if store_resp_dir: self._add(args, "-store-resp-dir", store_resp_dir, "-srd")
        report_db = self._v("report_db").get().strip()
        if report_db: self._add(args, "-report-db", report_db, "-rdb")
        if self._b("no_meta").get(): self._add(args, "-no-meta", None, "-nm")
        if self._b("matcher_status").get(): self._add(args, "-matcher-status", None, "-ms")
        self._add_comma_values(args, "-redact", self._v("redact").get(), "-rd")
        if self._b("no_color", True).get(): self._add(args, "-no-color", None, "-nc")

        # Dynamic custom options: only local, parsed options; no shell fragments.
        used_flags = {x for x in args if x.startswith("-")}
        for item in self.custom_flags:
            flag = item["flag"] or ""
            if not flag: continue
            primary = self.flag_alias_to_primary.get(flag, flag)
            definition = self.flag_lookup.get(primary)
            if not definition: raise ValueError(f"Custom flag {flag} tidak ditemukan pada binary lokal.")
            if any(alias in ACTION_ONLY_FLAGS for alias in definition.aliases):
                raise ValueError(f"{flag} adalah perintah maintenance/aksi, bukan flag scan. Gunakan Template Manager atau menu khusus.")
            if any(alias in MANAGED_FLAGS for alias in definition.aliases):
                raise ValueError(f"{flag} sudah dikendalikan oleh menu khusus. Hapus dari Custom Flags atau ubah menu terkait.")
            chosen = definition.primary
            if chosen in used_flags or any(alias in used_flags for alias in definition.aliases):
                raise ValueError(f"Flag {flag} bertabrakan dengan flag lain yang sudah aktif.")
            if any(alias in HIGH_IMPACT_FLAGS for alias in definition.aliases):
                if not self._b("allow_high_impact_flags").get():
                    raise ValueError(f"{flag} termasuk flag berdampak tinggi. Aktifkan konfirmasi High-impact di Advanced Settings terlebih dahulu.")
            value = item["value"]
            args.append(chosen)
            if definition.takes_value:
                if value is None or not str(value).strip():
                    raise ValueError(f"Flag {chosen} memerlukan nilai ({definition.argument}).")
                args.append(str(value))
            elif value not in (None, ""):
                raise ValueError(f"Flag {chosen} tidak menerima nilai.")
            used_flags.add(chosen)

        # Conflicting options should be caught before launching.
        if ("-disable-redirects" in used_flags or "-dr" in used_flags) and any(x in used_flags for x in ("-follow-redirects", "-fr", "-follow-host-redirects", "-fhr")):
            raise ValueError("-dr tidak dapat digabung dengan -fr atau -fhr. Pilih salah satu strategi redirect.")
        return args

    def _new_output_path(self) -> Path:
        self.reports_dir = Path(self._v("reports_dir", str(REPORTS_HOME)).get()).expanduser()
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        fmt = self._v("output_format", "JSONL").get()
        ext = {"TXT": ".txt", "JSONL": ".jsonl", "JSON": ".json", "PDF": ".pdf", "Markdown": "_markdown", "SARIF": ".sarif"}.get(fmt, ".txt")
        return self.reports_dir / f"nuclex_{stamp}{ext}"

    def _set_command_text(self, text: str):
        self.command_text.configure(state="normal")
        self.command_text.delete("1.0", END)
        self.command_text.insert("1.0", text)
        self.command_text.configure(state="disabled")

    @staticmethod
    def _masked_command_args(args: list[str]) -> list[str]:
        masked = []
        secret_flags = {"-itoken", "-interactsh-token", "-dtst", "-dast-server-token", "-sf", "-secret-file"}
        mask_next = False
        for arg in args:
            if mask_next:
                masked.append("[REDACTED]")
                mask_next = False
                continue
            masked.append(arg)
            if arg in secret_flags:
                mask_next = True
            elif arg in ("-H", "-header"):
                # The following header is inspected by the next iteration below.
                mask_next = False
        # Redact Authorization/Cookie header values and credentials embedded in proxy URLs.
        for index, arg in enumerate(masked[:-1]):
            if arg in ("-H", "-header"):
                header = masked[index + 1]
                if ":" in header and header.split(":", 1)[0].strip().lower() in {"authorization", "cookie", "set-cookie", "proxy-authorization"}:
                    masked[index + 1] = header.split(":", 1)[0] + ": [REDACTED]"
        for index, arg in enumerate(masked):
            if arg in ("-p", "-proxy") and index + 1 < len(masked):
                proxy = masked[index + 1]
                parsed = urlsplit(proxy)
                if parsed.username is not None or parsed.password is not None:
                    host = parsed.hostname or ""
                    if parsed.port:
                        host += f":{parsed.port}"
                    masked[index + 1] = f"{parsed.scheme}://[REDACTED]@{host}"
        return masked

    @classmethod
    def _command_for_display(cls, args: list[str]) -> str:
        return shlex.join(cls._masked_command_args(args))

    def preview_command(self):
        try:
            output_path = self._new_output_path()
            args = self._build_scan_args(output_path)
            self.preview_path = output_path
            self.last_command = args
            rendered = self._command_for_display(args)
            self._set_command_text(rendered)
            self.status_label.configure(text="Preview siap. Periksa target, scope, dan flag sebelum scan.")
            return rendered
        except Exception as exc:
            self.preview_path = None
            self.last_command = None
            self._set_command_text(f"Preview belum tersedia:\n{exc}")
            self.status_label.configure(text="Periksa konfigurasi scan.")
            return ""

    def copy_command(self):
        if not self.last_command:
            self.preview_command()
        text = self.command_text.get("1.0", "end-1c")
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status_label.configure(text="Preview command disalin.")

    # ----- Generic process runner -----
    def _start_process(self, args: list[str], label: str, output_path: Path | None = None, confirm: bool = False):
        if self.running:
            messagebox.showwarning(APP_NAME, "Masih ada proses berjalan. Hentikan proses sebelumnya terlebih dahulu.")
            return
        if not self.supported_flags:
            messagebox.showerror(APP_NAME, "Nuclei belum siap atau flag lokal belum terbaca.")
            return
        if confirm:
            question = f"Jalankan operasi: {label}?\n\nCommand (nilai sensitif disamarkan):\n{self._command_for_display(args)}\n\nPastikan aktivitas sesuai izin dan scope kamu."
            if not messagebox.askyesno(APP_NAME, question): return
        self.operation_label = label
        self.running = True
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.scan_state.configure(text="RUNNING", foreground="#58ddb0")
        self.status_label.configure(text=f"Menjalankan: {label}")
        self._append_log("\n" + "=" * 80 + "\n")
        self._append_log(f"[START] {datetime.now().isoformat(timespec='seconds')} | {label}\n")
        self._append_log(f"[COMMAND] {self._command_for_display(args)}\n\n")
        self.last_command = args
        self._set_command_text(self._command_for_display(args))
        self.last_output_path = output_path
        self.operation_started_at = time.time()
        self.live_counts = {severity: 0 for severity in SEVERITY_ORDER}
        self.live_finding_keys = set()
        self.live_log_count = 0
        if hasattr(self, "dashboard_scan_state"):
            self.dashboard_scan_state.configure(text=f"RUNNING · {label}")
            self._update_live_kpis()
            self._set_dashboard_progress(True)
        self.worker_thread = threading.Thread(target=self._run_process, args=(args,), daemon=True)
        self.worker_thread.start()
        self.notebook.select(self.tabs["console"])

    def _run_process(self, args: list[str]):
        try:
            proc = subprocess.Popen(
                args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace", bufsize=1, shell=False,
                start_new_session=(os.name == "posix"),
            )
            self.current_process = proc
            self.events.put(("started", proc.pid))
            assert proc.stdout is not None
            for line in proc.stdout:
                self.events.put(("log", line))
            code = proc.wait()
            self.events.put(("done", code))
        except Exception as exc:
            self.events.put(("error", str(exc)))
        finally:
            self.current_process = None

    def start_scan(self):
        if not self._b("authorized").get():
            messagebox.showwarning(APP_NAME, "Centang konfirmasi izin pengujian sebelum memulai scan.")
            return
        try:
            output_path = self.preview_path or self._new_output_path()
            args = self._build_scan_args(output_path)
        except Exception as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        target_summary = self._v("target").get().strip() or self._v("target_file").get().strip() or "Inline target list"
        if self._v("target_mode").get() == "Target List File": target_summary = self._v("target_file").get().strip()
        if not messagebox.askyesno(APP_NAME, f"Mulai scan NucLeX?\n\nTarget/input: {target_summary}\nProfil: {self._v('profile').get()}\nOutput: {output_path}\n\nNuclei akan mengirim request ke target. Pastikan izin dan scope sudah benar."):
            return
        if self._v("output_format").get() == "Markdown": output_path.mkdir(parents=True, exist_ok=True)
        self.preview_path = output_path
        self._start_process(args, f"Scan — {self._v('profile').get()}", output_path)

    def stop_process(self):
        proc = self.current_process
        if proc and proc.poll() is None:
            try:
                if os.name == "posix": os.killpg(proc.pid, signal.SIGTERM)
                else: proc.terminate()
                self._append_log("\n[STOP] Sinyal penghentian dikirim.\n")
                self.scan_state.configure(text="STOPPING", foreground="#f1c76b")
                self.stop_btn.configure(state="disabled")
            except Exception as exc:
                self._append_log(f"[ERROR] Tidak dapat menghentikan proses: {exc}\n")
        else:
            self._append_log("[INFO] Tidak ada proses aktif.\n")

    def _poll_events(self):
        try:
            while True:
                event, payload = self.events.get_nowait()
                if event == "log":
                    self._append_log(payload)
                elif event == "started":
                    self._append_log(f"[INFO] Process PID: {payload}\n")
                elif event == "done":
                    self.running = False
                    self.start_btn.configure(state="normal")
                    self.stop_btn.configure(state="disabled")
                    success = payload == 0
                    self.scan_state.configure(text="COMPLETED" if success else f"EXIT {payload}", foreground="#58ddb0" if success else "#f1c76b")
                    self.dashboard_scan_state.configure(text=("COMPLETED" if success else f"EXIT {payload}") + f" · {self.operation_label}")
                    self.status_label.configure(text=f"{self.operation_label} selesai dengan exit code {payload}.")
                    self._append_log(f"\n[FINISH] Exit code: {payload}\n")
                    exists = bool(self.last_output_path and self.last_output_path.exists())
                    if self.last_output_path: self._append_log(f"[REPORT] {'Tersimpan' if exists else 'Periksa output'}: {self.last_output_path}\n")
                    duration = max(0.0, time.time() - self.operation_started_at) if self.operation_started_at else 0.0
                    self._add_history(self.operation_label, "Completed" if success else f"Exit {payload}", str(self.last_output_path or ""), duration=duration)
                    self.operation_started_at = None
                    self._set_dashboard_progress(False)
                    if success and self.last_output_path and self.last_output_path.is_file() and self.last_output_path.suffix.lower() in {".jsonl", ".json", ".sarif", ".txt", ".log"}:
                        try:
                            self.findings = read_findings_file(self.last_output_path)
                            self.findings_source = str(self.last_output_path)
                            self._refresh_findings_view()
                            if self.operation_label.startswith("Scan"):
                                snapshot_id = self.store.record_snapshot(self.findings, str(self.last_output_path), self.operation_label)
                                self._append_log(f"[PORTFOLIO] Snapshot #{snapshot_id} tersimpan ({len(self.findings)} unique findings).\n")
                                self._refresh_ultimate_views()
                        except Exception as analysis_error:
                            self._append_log(f"[ANALYZER] Hasil belum dapat dianalisis otomatis: {analysis_error}\n")
                    self._refresh_reports()
                    self._refresh_dashboard()
                    if success and self.operation_label in {"Update Nuclei Engine", "Update Nuclei Templates"}:
                        self._refresh_engine_info()
                elif event == "error":
                    self.running = False
                    self.start_btn.configure(state="normal")
                    self.stop_btn.configure(state="disabled")
                    self.scan_state.configure(text="ERROR", foreground="#ff8a8a")
                    self.dashboard_scan_state.configure(text="ERROR · Proses gagal")
                    self.status_label.configure(text="Gagal menjalankan proses Nuclei.")
                    self._append_log(f"[ERROR] {payload}\n")
                    self._add_history(self.operation_label, "Error", "", duration=(time.time() - self.operation_started_at) if self.operation_started_at else 0.0)
                    self.operation_started_at = None
                    self._set_dashboard_progress(False)
                    self._refresh_dashboard()
        except queue.Empty:
            pass
        self.root.after(100, self._poll_events)

    def _append_log(self, text: str):
        if hasattr(self, "log_text"):
            self.log_text.insert(END, text)
            self.log_text.see(END)
        self._ingest_live_output(text)

    def clear_log(self):
        self.log_text.delete("1.0", END)
        self._append_log("[INFO] Console dibersihkan.\n")

    # ----- Custom flag catalog actions -----
    def _refresh_flag_catalog(self):
        if not hasattr(self, "flag_tree"):
            return
        query = self._v("flag_search").get().casefold()
        self.flag_tree.delete(*self.flag_tree.get_children())
        self.custom_flag_catalog = []
        for definition in self.flag_definitions:
            haystack = " ".join([definition.primary, " ".join(definition.aliases), definition.argument, definition.category, definition.description]).casefold()
            if query and query not in haystack: continue
            self.custom_flag_catalog.append(definition)
            aliases = ", ".join(x for x in definition.aliases if x != definition.primary)
            self.flag_tree.insert("", END, iid=definition.primary, values=(definition.primary, aliases, definition.argument or "boolean", definition.category, definition.description))

    def _on_flag_select(self, _event=None):
        selected = self.flag_tree.selection()
        if not selected: return
        primary = selected[0]
        definition = self.flag_lookup.get(primary)
        if not definition: return
        self._v("selected_flag").set(primary)
        self._v("selected_flag_value").set("")
        self.selected_flag_label.configure(text=f"{primary}  |  aliases: {', '.join(definition.aliases)}  |  arg: {definition.argument or 'boolean'}\n{definition.description}")
        self.flag_add_button.configure(text="Tambahkan Flag")

    def add_custom_flag(self):
        flag = self._v("selected_flag").get().strip()
        if not flag: return
        definition = self.flag_lookup.get(flag)
        if not definition: return
        if any(alias in ACTION_ONLY_FLAGS for alias in definition.aliases):
            messagebox.showwarning(APP_NAME, "Flag maintenance/aksi tidak dapat dimasukkan ke scan. Gunakan Template Manager atau aksi khusus.")
            return
        if any(alias in MANAGED_FLAGS for alias in definition.aliases):
            messagebox.showwarning(APP_NAME, "Flag ini sudah memiliki kontrol khusus di tab Scan Builder/Advanced Settings.")
            return
        if any(alias in HIGH_IMPACT_FLAGS for alias in definition.aliases) and not self._b("allow_high_impact_flags").get():
            messagebox.showwarning(APP_NAME, "Flag berdampak tinggi. Buka Advanced Settings dan centang izin high-impact terlebih dahulu.")
            return
        value = self._v("selected_flag_value").get().strip() or None
        if definition.takes_value and not value:
            messagebox.showwarning(APP_NAME, f"Flag {flag} memerlukan nilai bertipe {definition.argument}.")
            return
        if not definition.takes_value and value is not None:
            messagebox.showwarning(APP_NAME, f"Flag {flag} tidak menerima nilai.")
            return
        if any(x["flag"] == flag for x in self.custom_flags):
            messagebox.showinfo(APP_NAME, "Flag sudah ada di daftar aktif.")
            return
        self.custom_flags.append({"flag": flag, "value": value})
        self.custom_tree.insert("", END, iid=f"{flag}_{len(self.custom_flags)}", values=(flag, value or "(boolean)"))
        self.status_label.configure(text=f"Custom flag ditambahkan: {flag}")

    def remove_custom_flag(self):
        selected = self.custom_tree.selection()
        if not selected: return
        flag = self.custom_tree.item(selected[0], "values")[0]
        self.custom_flags = [x for x in self.custom_flags if x["flag"] != flag]
        self.custom_tree.delete(selected[0])

    def clear_custom_flags(self):
        self.custom_flags.clear()
        self.custom_tree.delete(*self.custom_tree.get_children())

    # ----- Template manager operations -----
    def _utility_args(self, flag: str, value: str | None = None, alias: str | None = None) -> list[str]:
        args = [self.engine_path.get().strip()]
        chosen = self._flag(flag, alias)
        args.append(chosen)
        if value is not None: args.append(value)
        return args

    def update_engine(self):
        args = self._utility_args("-update", None, "-up")
        self._start_process(args, "Update Nuclei Engine", confirm=True)

    def update_templates(self):
        args = self._utility_args("-update-templates", None, "-ut")
        template_dir = self._v("template_dir").get().strip()
        if template_dir:
            args.extend([self._flag("-update-template-dir", "-ud"), template_dir])
        self._start_process(args, "Update Nuclei Templates", confirm=True)

    def list_tags(self):
        self._start_process(self._utility_args("-tgl"), "List Template Tags")

    def list_templates(self):
        self._start_process(self._utility_args("-tl"), "List Templates")

    def list_templates_filtered(self):
        args = self._utility_args("-tl")
        tags, severity, ids = self._v("manager_tags").get().strip(), self._v("manager_severity").get().strip(), self._v("manager_ids").get().strip()
        if tags: args.extend([self._flag("-tags"), tags])
        if severity: args.extend([self._flag("-severity", "-s"), severity])
        if ids: args.extend([self._flag("-template-id", "-id"), ids])
        self._start_process(args, "List Filtered Templates")

    def validate_template(self):
        path = self._v("manager_template_path").get().strip()
        if not path or not Path(path).expanduser().exists():
            messagebox.showerror(APP_NAME, "Pilih file atau direktori template yang valid.")
            return
        args = [self.engine_path.get().strip(), self._flag("-validate"), self._flag("-templates", "-t"), str(Path(path).expanduser())]
        self._start_process(args, "Validate Template", confirm=True)

    def display_template(self):
        path = self._v("manager_template_path").get().strip()
        if not path or not Path(path).expanduser().exists():
            messagebox.showerror(APP_NAME, "Pilih file atau direktori template yang valid.")
            return
        args = [self.engine_path.get().strip(), self._flag("-template-display", "-td"), self._flag("-templates", "-t"), str(Path(path).expanduser())]
        self._start_process(args, "Display Template")

    # ----- Uncover utility -----
    def _build_uncover_args(self) -> list[str]:
        query = self._v("uncover_query").get().strip()
        if not query: raise ValueError("Masukkan query Uncover.")
        limit = self._parse_int(self._v("uncover_limit", "100").get(), "Uncover limit", 1, 100000)
        rate = self._parse_int(self._v("uncover_rate", "60").get(), "Uncover rate limit", 1, 100000)
        args = [self.engine_path.get().strip(), self._flag("-uncover", "-uc"), self._flag("-uncover-query", "-uq"), query]
        args.extend([self._flag("-uncover-engine", "-ue"), self._v("uncover_engine", "shodan").get()])
        args.extend([self._flag("-uncover-field", "-uf"), self._v("uncover_fields", "ip,port,host").get()])
        args.extend([self._flag("-uncover-limit", "-ul"), str(limit)])
        args.extend([self._flag("-uncover-ratelimit", "-ur"), str(rate)])
        output = self._v("uncover_output").get().strip()
        if output: args.extend([self._flag("-output", "-o"), str(Path(output).expanduser())])
        return args

    def preview_uncover(self):
        try:
            args = self._build_uncover_args()
            self.uncover_preview.delete("1.0", END)
            self.uncover_preview.insert("1.0", shlex.join(args))
        except Exception as exc:
            self.uncover_preview.delete("1.0", END)
            self.uncover_preview.insert("1.0", str(exc))

    def run_uncover(self):
        if not self._b("uncover_authorized").get():
            messagebox.showwarning(APP_NAME, "Konfirmasikan bahwa pencarian aset berada dalam scope izinmu.")
            return
        try:
            args = self._build_uncover_args()
        except Exception as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        output = self._v("uncover_output").get().strip()
        output_path = Path(output).expanduser() if output else None
        if output_path:
            output_path.parent.mkdir(parents=True, exist_ok=True)
        self._start_process(args, "Uncover Asset Search", output_path=output_path, confirm=True)

    # ----- Profiles / history / reports -----
    def _profile_payload(self) -> dict:
        # Do not persist target scope or credentials/secrets in reusable profiles.
        excluded_vars = {"target", "target_file", "target_mode", "resume_file", "reports_dir", "profile_name", "flag_search", "selected_flag", "selected_flag_value", "proxy", "interactsh_token", "secret_file", "dast_server_token", "client_cert", "client_key", "client_ca", "uncover_query"}
        data = {key: var.get() for key, var in self.vars.items() if key not in excluded_vars}
        data["checks"] = {key: var.get() for key, var in self.checks.items() if key not in {"authorized", "dast_authorized", "dast_server_authorized", "dast_server_external_authorized", "uncover_authorized", "allow_high_impact_flags", "prefetch_secrets"}}
        # Headers/cookies and ad-hoc variables may contain authentication data.
        data["text_fields"] = {key: widget.get("1.0", "end-1c") for key, widget in self.text_fields.items() if key not in {"headers", "variables"}}
        # Custom flag values can contain credentials; do not persist credential-like flags.
        sensitive_words = ("token", "secret", "password", "authorization", "cookie", "private-key")
        data["custom_flags"] = [item for item in self.custom_flags if not any(word in str(item.get("flag", "")).lower() for word in sensitive_words)]
        return data

    def save_profile(self):
        name = self._v("profile_name").get().strip()
        if not name: messagebox.showerror(APP_NAME, "Nama profile wajib diisi."); return
        self.saved_profiles[name] = {"saved_at": datetime.now().isoformat(timespec="seconds"), "settings": self._profile_payload()}
        self._save_json(PROFILES_FILE, self.saved_profiles)
        self.refresh_profiles()
        self.status_label.configure(text=f"Profile '{name}' tersimpan.")

    def load_profile(self):
        selected = self.profile_list.selection()
        if not selected: messagebox.showinfo(APP_NAME, "Pilih profile terlebih dahulu."); return
        name = selected[0]
        settings = self.saved_profiles.get(name, {}).get("settings", {})
        for key, value in settings.items():
            if key == "checks":
                for ckey, cvalue in value.items():
                    self._b(ckey).set(bool(cvalue))
            elif key == "text_fields":
                for tkey, tvalue in value.items():
                    widget = self.text_fields.get(tkey)
                    if widget:
                        widget.delete("1.0", END); widget.insert("1.0", tvalue)
            elif key == "custom_flags":
                self.custom_flags = list(value)
            elif key in self.vars:
                self.vars[key].set(str(value))
        self._rebuild_custom_tree()
        self.status_label.configure(text=f"Profile '{name}' dimuat. Target dan konfirmasi izin tidak ikut disimpan.")

    def delete_profile(self):
        selected = self.profile_list.selection()
        if not selected: return
        name = selected[0]
        if not messagebox.askyesno(APP_NAME, f"Hapus profile '{name}'?"): return
        self.saved_profiles.pop(name, None)
        self._save_json(PROFILES_FILE, self.saved_profiles)
        self.refresh_profiles()

    def _rebuild_custom_tree(self):
        self.custom_tree.delete(*self.custom_tree.get_children())
        for idx, item in enumerate(self.custom_flags):
            self.custom_tree.insert("", END, iid=f"custom_{idx}", values=(item["flag"], item["value"] or "(boolean)"))

    def refresh_profiles(self):
        self.profile_list.delete(*self.profile_list.get_children())
        for name, item in sorted(self.saved_profiles.items()):
            self.profile_list.insert("", END, iid=name, values=(name, item.get("saved_at", "")))

    def _add_history(self, profile: str, status: str, output: str, duration: float | None = None):
        self.history.insert(0, {
            "time": datetime.now().isoformat(timespec="seconds"),
            "profile": profile, "status": status, "output": output,
            "duration_seconds": round(duration, 2) if duration is not None else None,
        })
        self.history = self.history[:200]
        self._save_json(HISTORY_FILE, self.history)
        self.refresh_history()

    def refresh_history(self):
        self.history_tree.delete(*self.history_tree.get_children())
        for idx, item in enumerate(self.history[:200]):
            self.history_tree.insert("", END, iid=str(idx), values=(item.get("time", ""), item.get("profile", ""), item.get("status", ""), item.get("output", "")))

    def _refresh_reports(self):
        if not hasattr(self, "reports_tree"): return
        self.reports_dir = Path(self._v("reports_dir", str(REPORTS_HOME)).get()).expanduser()
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.reports_tree.delete(*self.reports_tree.get_children())
        for path in sorted(self.reports_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                stat = path.stat()
                size = f"{stat.st_size:,} B" if path.is_file() else "Folder"
                modified = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M")
                self.reports_tree.insert("", END, iid=str(path), values=(path.name, size, modified))
            except OSError:
                continue

    def show_donate_dialog(self):
        """Show the QRIS donation image supplied by the user."""
        if not DONATE_IMAGE.is_file():
            messagebox.showerror(
                APP_NAME,
                f"Gambar QRIS tidak ditemukan:\n{DONATE_IMAGE}",
            )
            return

        dialog = tk.Toplevel(self.root)
        dialog.title("DONATE !!!")
        dialog.configure(bg="#0b1220")
        dialog.transient(self.root)
        dialog.resizable(False, False)

        try:
            source_image = tk.PhotoImage(file=str(DONATE_IMAGE))
            # Fit the complete QRIS poster into a practical desktop dialog.
            factor = max(
                1,
                math.ceil(source_image.width() / 540),
                math.ceil(source_image.height() / 720),
            )
            photo = source_image.subsample(factor, factor)
        except tk.TclError as exc:
            dialog.destroy()
            messagebox.showerror(APP_NAME, f"Gagal memuat gambar QRIS: {exc}")
            return

        # Keep a reference so Tk does not garbage-collect the displayed image.
        self._donate_photo = photo

        outer = ttk.Frame(dialog, padding=14)
        outer.pack(fill=BOTH, expand=True)
        ttk.Label(outer, text="DONATE !!!", style="Title.TLabel").pack(pady=(0, 4))
        ttk.Label(
            outer,
            text="Scan QRIS di bawah untuk berdonasi.",
            style="Muted.TLabel",
        ).pack(pady=(0, 10))
        ttk.Label(outer, image=self._donate_photo).pack()
        actions = ttk.Frame(outer)
        actions.pack(fill=X, pady=(12, 0))
        ttk.Button(
            actions, text="Tutup", style="Secondary.TButton",
            command=dialog.destroy,
        ).pack()
        dialog.bind("<Escape>", lambda _event: dialog.destroy())
        dialog.update_idletasks()

        width = max(photo.width() + 36, 390)
        height = photo.height() + 150
        screen_width = dialog.winfo_screenwidth()
        screen_height = dialog.winfo_screenheight()
        width = min(width, screen_width - 40)
        height = min(height, screen_height - 60)
        x = max(0, (screen_width - width) // 2)
        y = max(0, (screen_height - height) // 2)
        dialog.geometry(f"{width}x{height}+{x}+{y}")
        dialog.grab_set()
        dialog.focus_set()

    def open_selected_report(self):
        selected = self.reports_tree.selection()
        if not selected: return
        path = Path(selected[0])
        opener = shutil.which("xdg-open")
        if opener: subprocess.Popen([opener, str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def open_reports(self):
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        opener = shutil.which("xdg-open")
        if opener: subprocess.Popen([opener, str(self.reports_dir)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else: messagebox.showinfo(APP_NAME, f"Folder laporan: {self.reports_dir}")

    # ----- lifecycle -----
    def on_close(self):
        proc = self.current_process
        if self.running and proc and proc.poll() is None:
            if not messagebox.askyesno(APP_NAME, "Proses Nuclei masih berjalan. Hentikan proses lalu tutup NucLeX?"):
                return
            try:
                if os.name == "posix": os.killpg(proc.pid, signal.SIGTERM)
                else: proc.terminate()
            except Exception:
                pass
        self.root.destroy()


def main():
    root = Tk()
    app = NucLeXApp(root)
    app.refresh_profiles()
    app.refresh_history()
    root.mainloop()


if __name__ == "__main__":
    main()
