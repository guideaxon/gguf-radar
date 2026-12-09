"""A fail-closed gate: lets a GGUF file through only when a scan says CLEAN.

`gguf-radar scan` is a reporting tool. Two of its behaviors are wrong for a gate:

- a folder with no GGUF files is reported as CLEAN, with exit code 0, so a download that failed
  or went to another place passes;
- a path that does not exist and looks like `owner/name` is taken as a Hugging Face repository
  and looked up on the network.

The gate only accepts one existing regular file at a time, never a folder or an address, and it
allows the file only when `scan_local_gguf` returns CLEAN without an error. It also hashes the file
before and after the scan, so a file that changes during the scan is refused, and the SHA-256 in
the result names the exact bytes that were checked.

Command line (exit code 0 means every file passed, anything else means do not use the files):

    python -m gguf_radar.gate model.gguf mmproj.gguf [--sha256 HEX] [--report gate.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import __version__
from .hf_scanner import scan_local_gguf
from .safe_text import escape_control

EXIT_PASS = 0
EXIT_BLOCKED = 2
EXIT_USAGE = 3

_CHUNK = 1024 * 1024


@dataclass
class GateDecision:
    path: str
    allowed: bool
    verdict: str  # CLEAN, SUSPICIOUS, MALICIOUS, ERROR, or REFUSED when no scan was made
    reason: str
    sha256: str = ""
    findings: list[str] = field(default_factory=list)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _refused(path: str, reason: str, sha256: str = "") -> GateDecision:
    return GateDecision(path=path, allowed=False, verdict="REFUSED", reason=reason, sha256=sha256)


def gate_file(path: str | os.PathLike[str], expected_sha256: str | None = None) -> GateDecision:
    """Scans one local file and decides. It never raises: every failure is a refusal."""
    shown = str(path)
    try:
        p = Path(path)
        if not p.exists():
            return _refused(shown, "the file does not exist")
        if not p.is_file():
            return _refused(shown, "not a regular file (a folder, device or pipe is never passed)")
        if p.suffix.lower() != ".gguf":
            return _refused(shown, "the name does not end in .gguf")

        before = sha256_file(p)
        if expected_sha256 and before != expected_sha256.strip().lower():
            return _refused(shown, f"SHA-256 is {before}, not the expected value", before)

        res = scan_local_gguf(p)

        after = sha256_file(p)
        if after != before:
            return _refused(shown, "the file changed while it was scanned", before)
        if res.source_type != "local":
            return _refused(shown, f"unexpected scan type {res.source_type!r}", before)

        findings = [f"[{f.severity}] {f.category}: {f.description}" for f in res.template_findings]
        findings += [f"anomaly: {a}" for a in res.anomalies]
        if res.error:
            return GateDecision(shown, False, "ERROR", f"the scan failed: {res.error}", before, findings)
        if res.verdict != "CLEAN":
            return GateDecision(shown, False, res.verdict, f"the scan found: {res.verdict}", before, findings)
        return GateDecision(shown, True, "CLEAN", "scan found nothing", before, findings)
    except Exception as exc:  # fail closed on anything unexpected
        return _refused(shown, f"the gate failed: {type(exc).__name__}: {exc}")


def gate_files(paths: list[str], expected_sha256: list[str] | None = None) -> list[GateDecision]:
    """Gates each path. `expected_sha256`, if given, holds one value for every path, in order."""
    if expected_sha256 and len(expected_sha256) != len(paths):
        raise ValueError("give one expected SHA-256 for every path, or none")
    hashes = expected_sha256 or [None] * len(paths)
    return [gate_file(p, h) for p, h in zip(paths, hashes, strict=True)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m gguf_radar.gate",
        description="Allow GGUF files only when gguf-radar finds them CLEAN. Exit 0 = all passed.",
    )
    ap.add_argument("files", nargs="+", help="One or more .gguf files (not folders, not Hugging Face addresses).")
    ap.add_argument(
        "--sha256",
        action="append",
        default=[],
        metavar="HEX",
        help="Expected SHA-256 of the files, in the same order. Give it once per file, or not at all.",
    )
    ap.add_argument("--require-version", metavar="X.Y.Z", help="Refuse to run unless gguf-radar has exactly this version.")
    ap.add_argument("--report", help="Write the decisions to this JSON file.")
    args = ap.parse_args(argv)

    if args.report and Path(args.report).suffix.lower() == ".gguf":
        print("gate: --report must not be a .gguf file (it would overwrite a model)", file=sys.stderr)
        return EXIT_USAGE
    if args.require_version and args.require_version != __version__:
        print(f"gate: gguf-radar {__version__} is installed, {args.require_version} is required", file=sys.stderr)
        return EXIT_BLOCKED
    if args.sha256 and len(args.sha256) != len(args.files):
        print("gate: give --sha256 once for every file, in order, or not at all", file=sys.stderr)
        return EXIT_USAGE

    decisions = gate_files(args.files, args.sha256)

    for d in decisions:
        mark = "PASS" if d.allowed else "BLOCK"
        print(f"[{mark}] {escape_control(d.path)}: {d.verdict} - {escape_control(d.reason)}")
        if d.sha256:
            print(f"       sha256 {d.sha256}")
        if not d.allowed:
            for line in d.findings[:10]:
                print(f"       {escape_control(line)}")

    if args.report:
        payload = {
            "tool": "gguf-radar-gate",
            "version": __version__,
            "decisions": [asdict(d) for d in decisions],
        }
        try:
            Path(args.report).write_text(json.dumps(payload, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"gate: cannot write the report: {exc}", file=sys.stderr)
            return EXIT_USAGE

    return EXIT_PASS if all(d.allowed for d in decisions) else EXIT_BLOCKED


if __name__ == "__main__":
    raise SystemExit(main())
