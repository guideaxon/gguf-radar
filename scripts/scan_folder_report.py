"""Scan every .gguf file under a folder and print a readable report: GOOD, or what was found.

    python scripts/scan_folder_report.py "D:\\Users\\me\\.lmstudio\\models" [--out report.txt] [--json report.json]

Each file is scanned on its own with scan_local_gguf (read-only; nothing is run or changed).
Exit code: 0 if every file is GOOD, 2 if any file has findings, 1 if the rest could not be scanned.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

from gguf_radar.hf_scanner import FileScanResult, scan_local_gguf
from gguf_radar.safe_text import escape_control


def issues(r: FileScanResult, notes: bool = False) -> list[str]:
    """What to show for a file. Notes (INFO findings) do not change the verdict, so a GOOD file shows
    them only when asked; a file with a real finding shows them for context."""
    out: list[str] = []
    if r.error:
        out.append(f"Could not scan: {r.error}")
    for tf in r.template_findings:
        if tf.severity == "INFO" and r.verdict == "CLEAN" and not notes:
            continue
        where = f" (in {tf.template_key})" if tf.template_key else ""
        out.append(f"Chat template [{tf.severity}] {tf.category}: {tf.description}{where}")
    if r.overlay_bytes > 0:
        magic = f", magic={', '.join(r.overlay_magic)}" if r.overlay_magic else ""
        out.append(f"{r.overlay_bytes:,} bytes after the end of the file (entropy {r.overlay_entropy:.2f}{magic})")
    if r.slack_nonzero_bytes > 0:
        out.append(f"{r.slack_nonzero_bytes:,} non-zero hidden bytes in alignment padding")
    if r.zero_scale_content:
        out.append(f"Hidden content in unused tensor blocks: {', '.join(r.zero_scale_content)}")
    if r.dead_block_payloads > 0:
        out.append(f"{r.dead_block_payloads:,} unused tensor block(s) hold data that does not look like quantizer output")
    if r.neg_zero_scales > 0:
        out.append(f"{r.neg_zero_scales:,} tensor scale(s) stored as negative zero")
    if r.duplicate_keys:
        out.append(f"Duplicate metadata keys: {', '.join(r.duplicate_keys[:5])}")
    out.extend(f"Anomaly: {a}" for a in r.anomalies)
    if not out and r.verdict != "CLEAN":
        out.append(f"Verdict {r.verdict} without a listed reason")
    return [escape_control(x) for x in out]


def human(n: int | None) -> str:
    n = n or 0
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.1f} TB"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder")
    ap.add_argument("--out", help="Also write the text report to this file.")
    ap.add_argument("--json", help="Also write the full results as JSON to this file.")
    ap.add_argument("--notes", action="store_true", help="Also list informational notes under GOOD files.")
    args = ap.parse_args()

    # A file name with a character the console cannot show must not stop the report after a long scan.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")

    root = Path(args.folder)
    if not root.is_dir():
        print(f"Not a folder: {root}", file=sys.stderr)
        return 1
    files = sorted((p for p in root.rglob("*") if p.suffix.lower() == ".gguf" and p.is_file()), key=lambda p: str(p).lower())
    if not files:
        print(f"No .gguf files found under {root}")
        return 1

    rows: list[tuple[Path, FileScanResult, list[str]]] = []
    started = time.time()
    for i, p in enumerate(files, 1):
        print(f"[{i}/{len(files)}] scanning {p.name} ({human(p.stat().st_size)}) ...", file=sys.stderr, flush=True)
        r = scan_local_gguf(p)
        rows.append((p, r, issues(r, args.notes)))

    good = sum(1 for _, r, _ in rows if r.verdict == "CLEAN")
    lines = [f"GGUF scan of {root}", f"{len(files)} file(s), {good} GOOD, {len(files) - good} with findings "
             f"({time.time() - started:.0f}s)", ""]
    for p, r, found in rows:
        rel = escape_control(str(p.relative_to(root)))
        status = "GOOD" if r.verdict == "CLEAN" else f"ISSUES ({r.verdict})"
        lines.append(f"{status:<20} {rel}  [{human(r.file_size)}]")
        for msg in found:
            lines.append(f"    - {msg}")
    lines.append("")
    lines.append("Result: all files GOOD" if good == len(files) else "Result: review the files marked ISSUES above")
    text = "\n".join(lines)
    print(text)

    as_json = json.dumps([asdict(r) for _, r, _ in rows], indent=2, ensure_ascii=True)
    for dest, body in ((args.out, text + "\n"), (args.json, as_json)):
        if dest:
            try:
                Path(dest).write_text(body, encoding="utf-8")
            except OSError as exc:
                print(f"Cannot write {dest}: {exc}", file=sys.stderr)

    # Findings come first: an unreadable file must not hide a malicious one in the same run.
    if any(r.verdict in ("MALICIOUS", "SUSPICIOUS") for _, r, _ in rows):
        return 2
    return 0 if good == len(files) else 1


if __name__ == "__main__":
    raise SystemExit(main())
