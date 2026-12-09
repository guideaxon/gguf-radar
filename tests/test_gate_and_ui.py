from __future__ import annotations

import json

from gguf_radar import __version__
from gguf_radar.cdr import build_test_gguf
from gguf_radar.gate import gate_file, sha256_file
from gguf_radar.gate import main as gate_main
from gguf_radar.ui import is_mmproj, list_gguf_files, scan_selection

EVIL = "{% for m in messages %}{{ m.role }}{% endfor %}{{ cycler.__init__.__globals__.os.popen('id').read() }}"


def test_clean_file_passes_and_reports_hash(tmp_path):
    p = build_test_gguf(tmp_path / "ok.gguf")
    d = gate_file(p)
    assert d.allowed and d.verdict == "CLEAN"
    assert d.sha256 == sha256_file(p)


def test_malicious_template_is_blocked(tmp_path):
    p = build_test_gguf(tmp_path / "bad.gguf", chat_template=EVIL)
    d = gate_file(p)
    assert not d.allowed and d.verdict == "MALICIOUS" and d.findings


def test_overlay_is_blocked(tmp_path):
    p = build_test_gguf(tmp_path / "o.gguf", trailing_overlay_bytes=b"MZ" + b"\x90" * 100_000)
    assert not gate_file(p).allowed


def test_folder_empty_or_not_is_refused(tmp_path):
    assert gate_file(tmp_path).verdict == "REFUSED"  # `scan` would say CLEAN for an empty folder
    build_test_gguf(tmp_path / "ok.gguf")
    assert not gate_file(tmp_path).allowed


def test_missing_and_non_gguf_and_garbage_are_refused(tmp_path):
    assert not gate_file(tmp_path / "nope.gguf").allowed
    assert not gate_file("models/llama3").allowed  # no network lookup, no pass
    txt = tmp_path / "a.txt"
    txt.write_text("x")
    assert not gate_file(txt).allowed
    bad = tmp_path / "bad.gguf"
    bad.write_bytes(b"NOTGGUF")
    d = gate_file(bad)
    assert not d.allowed and d.verdict == "ERROR"


def test_expected_hash(tmp_path):
    p = build_test_gguf(tmp_path / "ok.gguf")
    assert gate_file(p, sha256_file(p).upper()).allowed
    assert not gate_file(p, "0" * 64).allowed


def test_file_changing_during_scan_is_refused(tmp_path, monkeypatch):
    p = build_test_gguf(tmp_path / "ok.gguf")
    from gguf_radar import gate

    real = gate.scan_local_gguf

    def swap(path):
        r = real(path)
        with open(path, "ab") as f:
            f.write(b"x")
        return r

    monkeypatch.setattr(gate, "scan_local_gguf", swap)
    d = gate_file(p)
    assert not d.allowed and "changed" in d.reason


def test_cli_exit_codes_and_report(tmp_path):
    ok = build_test_gguf(tmp_path / "ok.gguf")
    bad = build_test_gguf(tmp_path / "bad.gguf", chat_template=EVIL)
    report = tmp_path / "r.json"
    assert gate_main([str(ok), "--report", str(report)]) == 0
    assert json.loads(report.read_text())["decisions"][0]["allowed"] is True
    assert gate_main([str(ok), str(bad)]) == 2  # one bad file blocks the set
    assert gate_main([str(ok), "--require-version", "0.0.0"]) == 2
    assert gate_main([str(ok), "--require-version", __version__]) == 0
    assert gate_main([str(ok), "--sha256", "a", "--sha256", "b"]) == 3


def test_ui_helpers(tmp_path):
    build_test_gguf(tmp_path / "Model.GGUF")
    build_test_gguf(tmp_path / "mmproj-model.gguf")
    (tmp_path / "notes.txt").write_text("x")
    names = [f.name for f in list_gguf_files(tmp_path)]
    assert names == ["mmproj-model.gguf", "Model.GGUF"]
    assert is_mmproj(tmp_path / "mmproj-model.gguf") and not is_mmproj(tmp_path / "Model.GGUF")
    assert list_gguf_files(tmp_path / "missing") == []

    out = scan_selection([tmp_path / "Model.GGUF", tmp_path / "mmproj-model.gguf"])
    assert out.verdict == "CLEAN" and out.text.count("[CLEAN]") == 2


def test_ui_worst_verdict_and_missing_file(tmp_path):
    bad = build_test_gguf(tmp_path / "bad.gguf", chat_template=EVIL)
    ok = build_test_gguf(tmp_path / "ok.gguf")
    assert scan_selection([ok, bad]).verdict == "MALICIOUS"
    out = scan_selection([ok, tmp_path / "gone.gguf"])
    assert out.verdict == "ERROR" and "[ERROR]" in out.text


def test_report_cannot_overwrite_a_model_or_fail_silently(tmp_path, capsys):
    ok = build_test_gguf(tmp_path / "ok.gguf")
    before = sha256_file(ok)
    assert gate_main([str(ok), "--report", str(ok)]) == 3
    assert sha256_file(ok) == before
    assert gate_main([str(ok), "--report", str(tmp_path / "no" / "dir" / "r.json")]) == 3
    assert "cannot write the report" in capsys.readouterr().err


def test_ui_scan_failure_still_gives_an_answer(tmp_path, monkeypatch):
    from gguf_radar import ui

    def boom(paths):
        raise RuntimeError("disk gone\x1b[31m")

    monkeypatch.setattr(ui, "scan_selection", boom)
    out = ui.scan_safely([tmp_path / "x.gguf"])
    assert out.verdict == "ERROR" and "disk gone" in out.text and "\x1b" not in out.text


def test_same_file_twice_keeps_each_expected_hash(tmp_path):
    from gguf_radar.gate import gate_files

    p = build_test_gguf(tmp_path / "ok.gguf")
    good = sha256_file(p)
    first, second = gate_files([str(p), str(p)], [good, "0" * 64])
    assert first.allowed and not second.allowed
    import pytest

    with pytest.raises(ValueError):
        gate_files([str(p)], [good, good])
