## Website design

Any change to a Speedle website (engine.speedle.io, cloud.speedle.io,
ai.speedle.io) must follow [`website/DESIGN.md`](website/DESIGN.md). Read it
before changing any page; colours are the only per-site difference.

## Speedle Rust Engine & Agent Discovery

This repository contains both the original Go implementation (at repo root) and
the Rust rewrite workspace under [`rust/`](rust/Cargo.toml) (targeting
production equivalence with Go `speedle-engine`).

### Where Coding Agents Should Start
- **Machine-readable capability registry**: [`ai/CAPABILITIES.json`](ai/CAPABILITIES.json)
- **REST & gRPC API reference**: [`ai/API_REFERENCE.md`](ai/API_REFERENCE.md)
- **CLI reference (`speedle-pms`, `speedle-ads`, `spctl`, `speedle-dispatch`)**: [`ai/CLI_REFERENCE.md`](ai/CLI_REFERENCE.md)
- **SPDL & condition expression reference**: [`ai/SPDL_REFERENCE.md`](ai/SPDL_REFERENCE.md)
- **Agent workflow skill (Rust)**: [`ai/skill/speedle-rust-usage/SKILL.md`](ai/skill/speedle-rust-usage/SKILL.md)
- **Policy modeling skill (SPDL)**: [`ai/skill/speedle-policy-manager/SKILL.md`](ai/skill/speedle-policy-manager/SKILL.md)
- **Go-to-Rust architecture & migration design**: [`docs/migration/GO_TO_RUST_DESIGN.md`](docs/migration/GO_TO_RUST_DESIGN.md)

### Build, Run & Test Commands
- **Check / build Rust workspace**:
  `cargo check --manifest-path rust/Cargo.toml --workspace`
  `cargo build --manifest-path rust/Cargo.toml --workspace`
- **Run Rust tests**:
  `cargo test --manifest-path rust/Cargo.toml --workspace`
- **Run Rust binaries**:
  `cargo run --manifest-path rust/Cargo.toml -p speedle-bins --bin speedle-pms -- --insecure=true --store-type file --filestore-loc /tmp/speedle.json`
  `cargo run --manifest-path rust/Cargo.toml -p speedle-bins --bin speedle-ads -- --insecure=true --store-type file --filestore-loc /tmp/speedle.json`
  `cargo run --manifest-path rust/Cargo.toml -p speedle-bins --bin spctl -- --help`
- **Keep Go tests passing** (never break Go compatibility):
  `STORE_TYPE=file go test -p 1 -count=1 ./pkg/... ./cmd/... ./api/...`
