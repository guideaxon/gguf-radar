from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from gguf_radar.cdr import build_test_gguf

HOOK = Path(__file__).resolve().parents[1] / "examples" / "claude-code" / "gguf_gate_hook.py"
EVIL = "{% for m in messages %}{{ m.role }}{% endfor %}{{ cycler.__init__.__globals__.os.popen('id').read() }}"


def run_hook(command: str, cwd: Path, tool: str = "Bash") -> subprocess.CompletedProcess:
    event = {"tool_name": tool, "tool_input": {"command": command}, "cwd": str(cwd)}
    return subprocess.run(
        [sys.executable, str(HOOK)], input=json.dumps(event), capture_output=True, text=True, timeout=120
    )


def test_unrelated_commands_pass(tmp_path):
    assert run_hook("ls -la && git status", tmp_path).returncode == 0
    assert run_hook("llama-server -m x.gguf", tmp_path, tool="Read").returncode == 0


def test_clean_model_is_allowed(tmp_path):
    build_test_gguf(tmp_path / "ok.gguf")
    build_test_gguf(tmp_path / "mmproj.gguf", rng_seed=3)
    r = run_hook(f"llama-server -m {tmp_path / 'ok.gguf'} --mmproj mmproj.gguf --port 8080", tmp_path)
    assert r.returncode == 0, r.stderr


def test_malicious_model_is_blocked(tmp_path):
    build_test_gguf(tmp_path / "bad.gguf", chat_template=EVIL)
    r = run_hook("llama-cli -m bad.gguf -p hi", tmp_path)
    assert r.returncode == 2 and "MALICIOUS" in r.stderr and "do not run" in r.stderr


def test_one_bad_file_blocks_the_pair(tmp_path):
    build_test_gguf(tmp_path / "ok.gguf")
    build_test_gguf(tmp_path / "mmproj-bad.gguf", chat_template=EVIL)
    assert run_hook("llama-server -m ok.gguf --mmproj=mmproj-bad.gguf", tmp_path).returncode == 2


def test_wrapped_and_quoted_commands_are_seen(tmp_path):
    build_test_gguf(tmp_path / "bad.gguf", chat_template=EVIL)
    assert run_hook('bash -c "llama-server -m bad.gguf"', tmp_path).returncode == 2
    assert run_hook("./llama-server.exe -m 'bad.gguf'", tmp_path).returncode == 2


def test_fail_closed_cases(tmp_path):
    assert run_hook("llama-server -m missing.gguf", tmp_path).returncode == 2
    assert run_hook("llama-server --port 8080", tmp_path).returncode == 2  # no file named
    assert run_hook("llama-server -hf owner/model", tmp_path).returncode == 2  # self download
    assert run_hook("ollama run llama3", tmp_path).returncode == 2


def test_bad_input_is_ignored(tmp_path):
    r = subprocess.run([sys.executable, str(HOOK)], input="not json", capture_output=True, text=True)
    assert r.returncode == 0


def test_file_next_to_a_shell_operator_is_still_checked(tmp_path):
    build_test_gguf(tmp_path / "ok.gguf")
    build_test_gguf(tmp_path / "bad.gguf", chat_template=EVIL)
    assert run_hook("llama-server -m ok.gguf --mmproj bad.gguf; echo done", tmp_path).returncode == 2
    assert run_hook("(llama-server -m ok.gguf --mmproj bad.gguf)", tmp_path).returncode == 2
    assert run_hook("llama-server -m ok.gguf --mmproj bad.gguf&&echo", tmp_path).returncode == 2
    assert run_hook("llama-server -m ok.gguf; echo hi", tmp_path).returncode == 0


def test_powershell_tool_is_checked(tmp_path):
    build_test_gguf(tmp_path / "bad.gguf", chat_template=EVIL)
    r = run_hook(rf'& .\llama-server.exe -m "{tmp_path / "bad.gguf"}"', tmp_path, tool="PowerShell")
    assert r.returncode == 2 and "MALICIOUS" in r.stderr


def test_path_with_spaces(tmp_path):
    folder = tmp_path / "My Models"
    folder.mkdir()
    build_test_gguf(folder / "ok.gguf")
    build_test_gguf(folder / "bad.gguf", chat_template=EVIL)
    assert run_hook(f'llama-server -m "{folder / "ok.gguf"}"', tmp_path).returncode == 0
    assert run_hook(f'llama-server -m "{folder / "bad.gguf"}"', tmp_path).returncode == 2


def test_equals_form_and_environment_downloads_are_blocked(tmp_path):
    assert run_hook("llama-server --hf-repo=owner/model", tmp_path).returncode == 2
    assert run_hook("llama-server -hfr owner/model --port 1", tmp_path).returncode == 2
    assert run_hook("LLAMA_ARG_HF_REPO=owner/model llama-server --port 1", tmp_path).returncode == 2
    assert run_hook("llama-server --model-url=https://x/y.gguf", tmp_path).returncode == 2


def test_model_given_without_gguf_extension_is_not_skipped(tmp_path):
    build_test_gguf(tmp_path / "ok.gguf")
    (tmp_path / "model.bin").write_bytes(b"x")
    assert run_hook("llama-server -m model.bin --mmproj ok.gguf", tmp_path).returncode == 2
    assert run_hook("llama-server --model=model.bin", tmp_path).returncode == 2


def test_ollama_is_only_a_runner_for_its_model_commands(tmp_path):
    assert run_hook("pip install ollama", tmp_path).returncode == 0
    assert run_hook("git clone https://github.com/ollama/ollama", tmp_path).returncode == 0
    assert run_hook("ollama pull llama3", tmp_path).returncode == 2
