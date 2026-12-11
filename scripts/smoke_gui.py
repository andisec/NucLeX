#!/usr/bin/env python3
"""Headless GUI smoke test for the main and nested sidebar navigators."""
from __future__ import annotations

import sys
from pathlib import Path
import tkinter as tk

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nuclex import NucLeXApp


def main() -> None:
    root = tk.Tk()
    root.geometry("1280x820")
    app = NucLeXApp(root)

    expected_main = {
        "Dashboard", "Scope Registry", "Asset Inventory", "Scan Plans",
        "Scan Builder", "Advanced Settings", "Advanced Modules", "Custom Flags",
        "Template Manager", "Uncover Search", "Findings Analyzer", "Compare Scans",
        "Portfolio", "Finding Triage", "History & Reports", "Live Console",
    }
    visible_main = {app.notebook.tab(page, "text") for page in app.tabs.values()}
    missing = expected_main - visible_main
    if missing:
        raise AssertionError(f"Missing main navigation pages: {sorted(missing)}")

    expected_modules = {
        "Workflow Studio", "DAST / Fuzzing", "Headless Browser",
        "Interactsh / OAST", "Authentication", "Module Diagnostics",
    }
    visible_modules = {app.modules_notebook.tab(page, "text") for page in app.module_pages.values()}
    missing_modules = expected_modules - visible_modules
    if missing_modules:
        raise AssertionError(f"Missing module navigation pages: {sorted(missing_modules)}")

    # Exercise every navigation action to catch geometry-manager regressions.
    for page in app.tabs.values():
        app.notebook.select(page)
        root.update_idletasks()
    for page in app.module_pages.values():
        app.notebook.select(app.tabs["modules"])
        app.modules_notebook.select(page)
        root.update_idletasks()
    app.notebook.select(app.tabs["dashboard"])
    root.update_idletasks()

    # Confirm the bundled QRIS asset can be rendered in its modal dialog.
    app.show_donate_dialog()
    root.update_idletasks()
    dialogs = [child for child in root.winfo_children() if isinstance(child, tk.Toplevel)]
    if not dialogs or dialogs[-1].title() != "DONATE !!!":
        raise AssertionError("Donate dialog did not open.")
    dialogs[-1].destroy()
    root.update_idletasks()

    print(f"GUI smoke test passed: {len(expected_main)} main pages, {len(expected_modules)} module pages, Donate dialog.")
    root.destroy()


if __name__ == "__main__":
    main()
