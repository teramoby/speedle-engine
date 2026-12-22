# External Coding Agent CLI Probe & Execution Log

This log records host availability probes, invocation modes, and usage outcomes for external coding agent CLIs (`codex`, `kiro`, `kiro-cli`, `agy`, `grok`) during the Go-to-Rust migration of `speedle-engine`.

---

## 1. Host Probe Baseline (M1 — 2026-12-20)

| Tool | Path | Version | Non-Interactive Mode | Status / Notes |
|---|---|---|---|---|
| `codex` | `/opt/homebrew/bin/codex` | `codex-cli 0.179.0` | `codex exec ...` (`codex login status`: Logged in using ChatGPT) | Available & authenticated |
| `kiro` | `/usr/local/bin/kiro` | `1.7.25` | IDE GUI/diff/merge CLI (`-d`, `-m`, `-`) | Editor CLI only |
| `kiro-cli` | `/Users/wcai/.local/bin/kiro-cli` | `kiro-cli 3.11.0` | `kiro-cli chat ...` / `agent` | Available |
| `agy` | `/Users/wcai/.local/bin/agy` | `1.6.1` | `-p` / print mode (`--input-format`, `--output-format`) | Available |
| `grok` | `/Users/wcai/.grok/bin/grok` | `grok 1.0.98` | `grok agent ...` | Available |

---

## 2. Invocation Log

### M1 — Workspace Skeleton, Dependency Lock & R1 Vibe-Coding Design
- **Probe Command**:
  `for cmd in codex kiro agy grok; do which $cmd; $cmd --version; done` and `which kiro-cli && kiro-cli --version`
- **Review Invocation**:
  `codex exec --sandbox read-only "Briefly review AGENTS.md, ai/CAPABILITIES.json, ai/API_REFERENCE.md, ai/CLI_REFERENCE.md, and ai/SPDL_REFERENCE.md for coding-agent discoverability and internal consistency (port numbers, paths, crate names, CLI flags). Output at most 10 concise bullet points."`
- **Outcome**: All CLIs discovered and recorded above. `codex exec` reviewed the R1 discovery documents against Go sources and caught four parity issues (subsequently fixed in M1): `SPDL-1004` maps to HTTP `403` (not `400`), `--insecure` uses `--insecure=true` (string-valued pflag in Go), `spctl create policy/rolepolicy --json-file` omits positional name, and `CAPABILITIES.json` should separate `speedle-eval` crate name from WASM Cargo flags and clarify TLS defaults. M1 workspace skeleton (`rust/Cargo.toml`, 13 crates), `rust/Cargo.lock`, `docs/migration/GO_TO_RUST_DESIGN.md`, `AGENTS.md`, and `ai/*` discovery deliverables completed and verified.

### M2–M5a-src — Production Rust Code (`codex exec -m gpt-6.3-astra -c model_reasoning_effort=high`)
- Per user instruction, production engine crates (`speedle-condexpr`, `speedle-pdl`, `speedle-eval`, `speedle-runtime`, `speedle-store-{file,etcd,mongodb,mysql}`, `speedle-svcs`, `speedle-bins`, `speedle-integrations`) were implemented via `codex exec` before quota interruption of the AGY Teamwork coordinator.

### Final Tests, Coverage & Benchmarks (`kiro-cli chat --model claude-opus-5.5 --effort high`)
- **`grok` (`grok-4.7`) probe**: Does not expose `claude-opus-5.5` under `XAI_API_KEY` (only `grok-4.7`, `grok-4.7-build-fast`, `grok-4.6`, `grok-4.5`), and two initial runs (`speedle-svcs`, `speedle-integrations`) produced hallucinated completion reports with zero created files; `grok` was discontinued per user direction.
- **`kiro-cli` (`claude-opus-5.5`, `high`) outcomes** (all `--offline`, clippy `-D warnings` clean):
  - `speedle-eval` hang fix (`conformance_and_edge_cases::targeted_edge_branches_for_high_coverage` self-deadlock on `parking_lot` mutex + dropped mock watch channel): 37 passed / 0 failed, **98.17%** line coverage.
  - `speedle-svcs`: 58 passed (6 unit + 52 integration) / 0 failed, **98.98%** line coverage.
  - `speedle-integrations`: 66 passed (65 integration + 1 doc) / 0 failed, `embedded_spdl` example verified, **100.00%** line coverage (921/921 lines).
  - `speedle-bins`: 60 passed (7 unit + 53 integration) / 0 failed, fixed `spctl get` JSON key ordering bug (`bson`/`serde_json` `preserve_order`), **98.92%** line coverage.
  - `speedle-bench`: 14 passed / 0 failed, **1,012** Go-vs-Rust differential cases (1,001 exact match, 11 documented non-breaking divergences KD-1..KD-4, 0 failures), full benchmark report written to `docs/migration/BENCHMARK_REPORT.md`.
