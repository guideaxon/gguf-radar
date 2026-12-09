"""Claude Code PreToolUse hook: block a command that runs a GGUF model unless gguf-radar finds it CLEAN.

Copy this file to `.claude/hooks/gguf_gate_hook.py` in a project, install gguf-radar in the Python
that runs it, and register it in `.claude/settings.json` (see docs/design.md, section 6).

Claude Code sends the tool call as JSON on stdin. The hook exits 0 to allow the call, and exits 2
with a message on stderr to block it (Claude sees the message). It fails closed: when a command
runs a model and the hook cannot prove the file is CLEAN, the command is blocked.

Only Bash and PowerShell commands that start a known model runner are looked at, so other commands pass at once
and this file does not import gguf-radar for them.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys

REQUIRED_VERSION = os.environ.get("GGUF_RADAR_VERSION")  # optional pin, for example "0.1.9"

RUNNER = re.compile(
    r"(?<![\w.-])(llama-(?:server|cli|run|bench|mtmd-cli|embedding|perplexity|simple|completion)"
    r"|llama_cpp|koboldcpp|llamafile)(?:\.exe)?(?![\w-])"
    # `ollama` is also a package and a folder name, so only its subcommands that load a model count.
    r"|(?<![\w.-])ollama(?:\.exe)?\s+(?:run|serve|create|pull|cp)\b",
    re.I,
)
# Options and variables with which a runner fetches and loads a model by itself, which nothing can check first.
SELF_DOWNLOAD_EXACT = {"-mu", "-dr", "-mmu"}
SELF_DOWNLOAD_PREFIX = (
    "-hf", "--hf", "--model-url", "--mmproj-url", "--docker",
    "LLAMA_ARG_HF", "LLAMA_ARG_MODEL_URL", "LLAMA_ARG_MMPROJ_URL", "LLAMA_ARG_DOCKER",
)
# Options whose value is a model file. It is checked even when its name does not end in .gguf.
MODEL_OPTIONS = {"-m", "--model", "-md", "--model-draft", "--mmproj", "-mm", "--lora", "--control-vector"}


def is_self_download(word: str) -> bool:
    key = word.split("=", 1)[0]
    return key in SELF_DOWNLOAD_EXACT or key.startswith(SELF_DOWNLOAD_PREFIX)


def tokens(command: str, depth: int = 0) -> list[str]:
    """Words of a shell command. Quoted text that holds spaces (bash -c "...") is split again."""
    # POSIX parsing eats the backslashes of a Windows path, so a command with one is split without it.
    posix = "\\" not in command
    try:
        words = shlex.split(command, posix=posix)
    except ValueError:
        words = command.split()
    if not posix:
        words = [w.strip("\"'") for w in words]
    out: list[str] = []
    for w in words:
        out.append(w)
        # A quoted argument that is itself a command (bash -c "llama-server ...") is split again. Other
        # quoted text is kept whole, so a path with spaces stays one path.
        if depth < 3 and " " in w and RUNNER.search(w):
            out.extend(tokens(w, depth + 1))
        if "=" in w:
            out.append(w.split("=", 1)[1])
    return out


def clean(part: str) -> str:
    return part.strip().rstrip(")").strip("\"'")


def gguf_paths(words: list[str]) -> list[str]:
    """Every file the command loads: each word that ends in .gguf, and the value of a model option
    (`-m x`, `--model=x`) whatever its name. Shell punctuation stuck to a name (`a.gguf;`, `a.gguf)`,
    `a.gguf&&x`) is cut off, so that a file written next to an operator is still checked."""
    found: set[str] = set()
    for i, w in enumerate(words):
        for part in re.split(r"&&|\|\||[;&|<>`]", w):
            part = clean(part)
            if part.lower().endswith(".gguf"):
                found.add(part)
        if w in MODEL_OPTIONS and i + 1 < len(words):
            value = clean(re.split(r"&&|\|\||[;&|<>`]", words[i + 1])[0])
            if value and not value.startswith("-"):
                found.add(value)
    return sorted(found)


def block(msg: str) -> int:
    print(f"gguf-radar gate: {msg}", file=sys.stderr)
    return 2


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except Exception:
        return 0  # not a hook call we understand; nothing to judge
    if event.get("tool_name") not in ("Bash", "PowerShell"):
        return 0
    command = str((event.get("tool_input") or {}).get("command", ""))
    if not RUNNER.search(command):
        return 0

    words = tokens(command)
    for w in words:
        if is_self_download(w):
            return block(
                f"{w.split('=', 1)[0]} makes the program download and load a model itself, with no check. "
                "Download the file into an empty folder, run the gate on it, then pass the local path."
            )
    files = gguf_paths(words)
    if not files:
        return block(
            "this command runs a model but names no .gguf file the gate can check. "
            "Pass the model (and any mmproj) as explicit .gguf paths."
        )

    try:
        from gguf_radar import __version__
        from gguf_radar.gate import gate_file
    except Exception as exc:
        return block(f"gguf-radar is not importable ({exc}). Install it: pip install gguf-radar")
    if REQUIRED_VERSION and __version__ != REQUIRED_VERSION:
        return block(f"gguf-radar {__version__} is installed, {REQUIRED_VERSION} is required")

    cwd = event.get("cwd") or os.getcwd()
    bad: list[str] = []
    for f in files:
        path = f if os.path.isabs(f) else os.path.join(cwd, f)
        d = gate_file(path)
        if not d.allowed:
            lines = [f"{f}: {d.verdict} - {d.reason}"] + [f"    {x}" for x in d.findings[:8]]
            bad.append("\n".join(lines))
    if bad:
        return block(
            "do not run this model. Show the user the result and stop.\n"
            + "\n".join(bad)
            + "\nIf a path is relative, give an absolute one."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
