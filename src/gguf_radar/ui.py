"""A small desktop window for scanning a GGUF file without the command line.

Pick a folder, pick a model file (and its mmproj file, if it has one) and press Scan. The window
shows the verdict and the findings in the same words as `gguf-radar scan`. It only reads files:
each file goes through `scan_local_gguf`, so nothing in a file is run and nothing is downloaded.

Start it with `gguf-radar-ui` or `python -m gguf_radar.ui`. It needs tkinter, which comes with
most Python installs (on some Linux systems: install the `python3-tk` package).
"""

from __future__ import annotations

import contextlib
import io
import queue
import threading
from dataclasses import dataclass
from pathlib import Path

from .cli import _print_file_result
from .hf_scanner import FileScanResult, scan_local_gguf
from .safe_text import escape_control

VERDICT_COLORS = {
    "CLEAN": "#1a7f37",
    "SUSPICIOUS": "#9a6700",
    "MALICIOUS": "#cf222e",
    "ERROR": "#8250df",
}
_SEVERITY = {"CLEAN": 0, "ERROR": 1, "SUSPICIOUS": 2, "MALICIOUS": 3}


@dataclass
class ScanOutcome:
    verdict: str  # the worst verdict of all files
    text: str  # the report, ready to show
    results: list[FileScanResult]


def list_gguf_files(folder: str | Path) -> list[Path]:
    """The .gguf files directly in a folder, sorted by name. Not recursive, and never raises."""
    try:
        return sorted(
            (p for p in Path(folder).iterdir() if p.suffix.lower() == ".gguf" and p.is_file()),
            key=lambda p: p.name.lower(),
        )
    except OSError:
        return []


def is_mmproj(path: Path) -> bool:
    return "mmproj" in path.name.lower()


def scan_selection(paths: list[str | Path]) -> ScanOutcome:
    """Scans each file and builds the report text. A missing or non-regular file is an ERROR."""
    results: list[FileScanResult] = []
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            results.append(scan_local_gguf(p))
        else:
            r = FileScanResult(target=str(p), source_type="local", error="Not a regular file that exists")
            r.verdict = "ERROR"
            results.append(r)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        for r in results:
            _print_file_result(r, color=False)
    worst = max((r.verdict for r in results), key=lambda v: _SEVERITY.get(v, 1), default="ERROR")
    return ScanOutcome(verdict=worst, text=buf.getvalue(), results=results)


def scan_safely(paths: list[str | Path]) -> ScanOutcome:
    """`scan_selection` that never raises, so the window always gets an answer."""
    try:
        return scan_selection(paths)
    except Exception as exc:
        text = escape_control(f"[ERROR] The scan failed: {type(exc).__name__}: {exc}")
        return ScanOutcome(verdict="ERROR", text=text + "\n", results=[])


def run() -> int:
    try:
        import tkinter as tk
        from tkinter import filedialog, ttk
    except ImportError:
        print("tkinter is not installed. On Debian or Ubuntu: sudo apt install python3-tk")
        return 1

    root = tk.Tk()
    root.title("GGUF Radar")
    root.geometry("820x600")

    folder_var = tk.StringVar()
    mmproj_var = tk.StringVar(value="(none)")
    verdict_var = tk.StringVar(value="Pick a folder and a model file.")
    files: list[Path] = []
    inbox: queue.Queue[ScanOutcome] = queue.Queue()

    top = ttk.Frame(root, padding=8)
    top.pack(fill="x")
    ttk.Label(top, text="Folder").grid(row=0, column=0, sticky="w")
    ttk.Entry(top, textvariable=folder_var, state="readonly").grid(row=0, column=1, sticky="ew", padx=6)
    top.columnconfigure(1, weight=1)

    listbox = tk.Listbox(root, height=8, exportselection=False)
    listbox.pack(fill="x", padx=8)

    mm = ttk.Frame(root, padding=(8, 6))
    mm.pack(fill="x")
    ttk.Label(mm, text="mmproj file").grid(row=0, column=0, sticky="w")
    mm_box = ttk.Combobox(mm, textvariable=mmproj_var, state="readonly", values=["(none)"])
    mm_box.grid(row=0, column=1, sticky="ew", padx=6)
    mm.columnconfigure(1, weight=1)

    verdict_label = tk.Label(root, textvariable=verdict_var, font=("Segoe UI", 16, "bold"), anchor="w", padx=8)
    verdict_label.pack(fill="x")
    out = tk.Text(root, wrap="word", state="disabled", font=("Consolas", 10))
    out.pack(fill="both", expand=True, padx=8, pady=8)

    def show(text: str) -> None:
        out.configure(state="normal")
        out.delete("1.0", "end")
        # Text comes from a model file, so it is escaped even though Tk does not run it.
        out.insert("1.0", escape_control(text, keep_newline=True))
        out.configure(state="disabled")

    def load_folder(folder: str) -> None:
        nonlocal files
        folder_var.set(folder)
        files = list_gguf_files(folder)
        listbox.delete(0, "end")
        for f in files:
            listbox.insert("end", f.name)
        mm_box["values"] = ["(none)"] + [f.name for f in files if is_mmproj(f)]
        mmproj_var.set("(none)")
        for i, f in enumerate(files):
            if not is_mmproj(f):
                listbox.selection_set(i)
                break
        verdict_var.set(f"{len(files)} .gguf file(s) found." if files else "No .gguf files in this folder.")
        verdict_label.configure(fg="black")

    def browse() -> None:
        folder = filedialog.askdirectory(title="Folder with GGUF files")
        if folder:
            load_folder(folder)

    def scan() -> None:
        sel = listbox.curselection()
        if not sel:
            verdict_var.set("Select a model file first.")
            return
        paths = [files[sel[0]]]
        if mmproj_var.get() != "(none)":
            mmproj = Path(folder_var.get()) / mmproj_var.get()
            if mmproj != paths[0]:
                paths.append(mmproj)
        scan_btn.configure(state="disabled")
        verdict_var.set("Scanning...")
        verdict_label.configure(fg="black")
        show("")
        threading.Thread(target=lambda: inbox.put(scan_safely(paths)), daemon=True).start()

    def poll() -> None:
        try:
            outcome = inbox.get_nowait()
        except queue.Empty:
            root.after(150, poll)
            return
        verdict_var.set(outcome.verdict)
        verdict_label.configure(fg=VERDICT_COLORS.get(outcome.verdict, "black"))
        show(outcome.text)
        scan_btn.configure(state="normal")
        root.after(150, poll)

    ttk.Button(top, text="Browse...", command=browse).grid(row=0, column=2)
    scan_btn = ttk.Button(mm, text="Scan", command=scan)
    scan_btn.grid(row=0, column=2)
    root.after(150, poll)
    root.mainloop()
    return 0


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()
