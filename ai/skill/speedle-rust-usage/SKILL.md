---
name: speedle-rust-usage
description: Discover, build, configure, run, and call the Rust rewrite of Speedle Engine (speedle-pms, speedle-ads, spctl, speedle-eval) for RBAC/ABAC policy management and authorization evaluation.
---

# Speedle Rust Engine Usage Guide

Use this skill when building, starting, testing, or integrating the Rust implementation of `speedle-engine` located under `rust/`.

## 1. Quick Discovery Map
- Machine-readable capability index: [`ai/CAPABILITIES.json`](../../CAPABILITIES.json)
- REST & gRPC API payloads: [`ai/API_REFERENCE.md`](../API_REFERENCE.md)
- CLI flags & subcommands: [`ai/CLI_REFERENCE.md`](../CLI_REFERENCE.md)
- SPDL & condition syntax: [`ai/SPDL_REFERENCE.md`](../SPDL_REFERENCE.md)
- Go-to-Rust design & crate map: [`docs/migration/GO_TO_RUST_DESIGN.md`](../../../docs/migration/GO_TO_RUST_DESIGN.md)

## 2. Build & Verify
```bash
# Type-check or build the entire Rust workspace
cargo check --manifest-path rust/Cargo.toml --workspace
cargo build --manifest-path rust/Cargo.toml --workspace

# Run unit & integration tests
cargo test --manifest-path rust/Cargo.toml --workspace

# Check WASM-compatible core crates (no HTTP/Tokio deps)
cargo check --manifest-path rust/Cargo.toml -p speedle-api -p speedle-condexpr -p speedle-pdl --target wasm32-unknown-unknown
cargo check --manifest-path rust/Cargo.toml -p speedle-eval --no-default-features --features wasm --target wasm32-unknown-unknown
```

## 3. Start PMS + ADS Locally (File Store)
```bash
# Terminal 1: Policy Management Service (REST :6733)
cargo run --manifest-path rust/Cargo.toml -p speedle-bins --bin speedle-pms -- \
  --insecure=true --store-type file --filestore-loc /tmp/speedle-store.json

# Terminal 2: Authorization Decision Service (REST :6734)
cargo run --manifest-path rust/Cargo.toml -p speedle-bins --bin speedle-ads -- \
  --insecure=true --store-type file --filestore-loc /tmp/speedle-store.json
```

## 4. Manage Policies with `spctl` & Evaluate with ADS
```bash
# Validate SPDL offline
cargo run --manifest-path rust/Cargo.toml -p speedle-bins --bin spctl -- \
  check policy "grant user alice read /orders/1 if amount <= 1000"

# Create service and policy via PMS
cargo run --manifest-path rust/Cargo.toml -p speedle-bins --bin spctl -- create service orders
cargo run --manifest-path rust/Cargo.toml -p speedle-bins --bin spctl -- \
  create policy p1 --service-name orders --pdl-command "grant user alice read /orders/1"

# Query ADS /is-allowed
curl -s -X POST http://127.0.0.1:6734/authz-check/v1/is-allowed \
  -H 'Content-Type: application/json' \
  -d '{
    "subject": { "principals": [{ "type": "user", "name": "alice" }] },
    "serviceName": "orders",
    "resource": "/orders/1",
    "action": "read"
  }'
```

## 5. External Stores (`etcd`, `mongodb`, `mysql`)
- **etcd**: `--store-type etcd --etcdstore-endpoint localhost:2379` (or `--etcdstore-isembedded`)
- **MongoDB**: `--store-type mongodb --mongostore_uri mongodb://localhost:27017 --mongostore_database speedleplus` (requires replica set for `WritePolicyStore` & `Watch`)
- **MySQL 8.4**: `--store-type mysql --mysqlstore-dsn "user:pass@tcp(127.0.0.1:3306)/speedle"` (watch is always enabled; grace period must be `0s`)
