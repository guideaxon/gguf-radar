# Design notes: security review, local UI and multi-project integration

Status: work in progress. This file tracks an initiative on top of GGUF Radar `0.1.9`: a
code-level security review of the parser itself, a desktop UI for ad hoc scans, and a
reusable way for other projects to gate downloaded GGUF files on a scan result.

## 1. Goal

1. **Verify the validator.** Check whether `gguf-radar`'s own GGUF parsing code
   (`src/gguf_radar/parser.py`, `src/gguf_radar/hf_scanner.py`) is itself safe to point at an
   untrusted, possibly adversarial file: bounded reads, no path/SSRF escapes, no code
   execution of file content.
2. **Add a local UI.** Let a user browse to a folder, pick a `.gguf` file (and its `mmproj`
   companion, if any), run `scan`, and see CLEAN / SUSPICIOUS / MALICIOUS / ERROR plus the
   findings, without memorizing CLI flags.
3. **Make the check reusable.** Give the other projects that download GGUF files (e.g. before
   running them in `llama-server`) a single, pinned way to gate on a scan result, in CI and at
   first-run time, consistent with `docs/ci-and-python.md`.
4. **Fact-check a draft runbook.** The user supplied an 8-step draft (venv, pinned install,
   download into an empty folder, hash, scan, sanitize, re-template, lock file) and asked that
   every command be checked against the real `gguf-radar --help` output rather than assumed.

## 2. Approach

- Read `parser.py`, `hf_scanner.py`, `cdr.py` (sanitize), `template_ast.py` and `cli.py`
  directly; this is a single continuous trace through one codebase, so it was done by direct
  `view`/`grep`, not delegated to a subagent.
- Installed the repo in a venv with `pip install -e .` and ran `python -m gguf_radar --help`,
  `scan --help`, `sanitize --help`, `compare-template --help` to get the *actual* flags, rather
  than trusting the README/docs text alone.
- Cross-checked the draft runbook's commands and claimed exit-code/verdict semantics against
  `docs/scanning.md`, `docs/sanitizing.md`, `docs/results.md`, `docs/ci-and-python.md`, and the
  exit-code logic in `cli.py`.
- UI and multi-project integration are designed to call the existing `scan`/`sanitize` CLI (or
  the Python API in `gguf_radar` / `gguf_radar.hf_scanner`) rather than re-implement any parsing,
  so they inherit the same safety properties verified below.

## 3. Findings

### 3.1 GGUF validation itself looks carefully hardened

`parse_gguf_stream` / `_SafeReader` (`src/gguf_radar/parser.py:456-893`):

- Every read goes through `read_exact`, which raises `IncompleteBufferError` instead of
  short-reading or blocking; strings are capped (`max_len`, default 64 MiB, 64 KiB for metadata
  keys, 4 KiB for tensor names) and array lengths are capped at 10,000,000 before any allocation
  (`parser.py:534-560`), so a crafted header can't trigger unbounded memory allocation.
- `n_kv > 100_000` and `n_tensors > 500_000` are flagged as anomalies rather than trusted
  blindly (`parser.py:607-610`).
- Tensor offsets are validated against the real file size (`"Tensor data outside the file"`,
  `parser.py:722-734`) and checked for overlap (`parser.py:714-717`) before anything is read
  from them, so a malicious tensor directory can't be used to read out of bounds.
- `open_regular_file` (`parser.py:2530-2547`) explicitly rejects devices, pipes and sockets
  (`stat.S_ISREG` check) even if a symlink points at one, and opens with `O_NONBLOCK`, so a
  crafted "file" that's actually `/dev/zero` or a FIFO can't hang or exhaust memory.
  `read_regular_file` reads `max_bytes + 1` and rejects anything longer, instead of reading an
  unbounded file fully into memory.
- Chat templates are only ever **statically analyzed** (`template_ast.py`): there is no `eval`,
  `exec`, `compile`, Jinja rendering, or subprocess call in the template-handling code path - it
  does AST/regex pattern matching for known attack shapes (SSTI, shell pipelines, registry
  persistence, etc.), matching the "zero-execution" claim in the README/how-it-works doc.
- HF scanning (`hf_scanner.py`) uses a custom redirect handler (`_SafeAuthRedirectHandler`,
  `hf_scanner.py:43-58`) that strips the `Authorization` header on any redirect away from
  `huggingface.co`/`hf.co`, which blocks token leakage to an attacker-controlled redirect
  target - a real SSRF/credential-leak class of bug that's already mitigated here.
- `sanitize` (`cdr.py:132-142`) refuses to run when the resolved input and output paths are the
  same file, so it can't be used to corrupt the source model in place.

No exploitable parsing bug (out-of-bounds read turned into a crash/RCE, unbounded
allocation, path traversal, or template execution) was found in this pass. This isn't a
substitute for a dedicated fuzzing/pentest pass, just a focused read of the paths an attacker
controls (file bytes, HTTP responses, redirects).

### 3.2 Draft runbook vs. actual `--help` output

Verified against `python -m gguf_radar --help` / `scan --help` / `sanitize --help` /
`compare-template --help` run from this checkout (v0.1.9):

| Draft step | Verdict |
| --- | --- |
| `python -m venv ...`, `pip install gguf-radar==<version>` | Fine; pin the version as drafted. |
| `gguf-radar scan <file>` | Flag names match exactly: `-l/--list`, `-t/--token`, `--no-token`, `-w/--workers`, `--max-files`, `--timeout`, `--json`, `--no-color`. |
| "Use the local-file mode, not the Hugging Face repo mode" | **There is no such flag.** Mode is inferred from the target string: a filesystem path (as in the draft's examples) is always scanned locally. The distinction is real but automatic, not something to pass on the command line. |
| Claim that local-file mode runs "tensor and zero-scale checks" that HF mode doesn't | **Confirmed.** `parse_gguf_file` (local) defaults `inspect_dead_blocks=True`; `parse_gguf_partial_bytes` (used for Hugging Face range-scanning) hard-codes `inspect_dead_blocks=False` (`parser.py:2561-2588`). So scanning a local path, as the draft does, already gets the deeper check - no extra flag needed. |
| Exit codes 0/CLEAN, 2/SUSPICIOUS or MALICIOUS, 1/ERROR | Confirmed in `cli.py` and `docs/results.md`. |
| `gguf-radar sanitize <input> -o <output>` | Matches `-o/--output` (required), `--replace-template`, `--strip-template`, `--keep-last-duplicate`, `--json`. |
| mmproj handling | There's no special-cased "mmproj mode"; an mmproj file is just a GGUF file, so scanning/sanitizing it the same way as the model file (as the draft does) is correct. |
| `gguf-radar compare-template --base <model>` | Matches `--base`, `-t/--token`, `--no-token`, `--max-files` (default 20 here, not the scan default of "every file"), `--timeout`, `--json`. |
| "Sanitize keeps embedded templates unless you replace them" | Confirmed in `docs/sanitizing.md`; pass `--replace-template`/`--strip-template` and your own `--chat-template`/`--jinja` to `llama-server` as drafted. |

Net: the draft runbook's commands and flags are accurate against the real CLI. The only
correction is dropping the idea of a "local-file mode" flag - it already happens automatically
whenever you pass a filesystem path, which every example in the draft does.

## 4. Next steps (not yet implemented)

- [ ] UI: a small desktop app (folder/file picker) that shells out to `gguf-radar scan
      --json -` (or calls `gguf_radar.hf_scanner.scan_local_gguf` directly) and renders the
      verdict/findings.
- [ ] Multi-project integration: a pinned `requirements`/lock entry plus a small wrapper script
      other projects can drop in a pre-run or CI hook, following the pattern in
      `docs/ci-and-python.md`.