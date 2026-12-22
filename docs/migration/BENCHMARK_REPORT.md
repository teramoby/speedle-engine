# Go vs Rust: Differential Compatibility and Benchmark Report

Crate: [`rust/crates/speedle-bench`](../../rust/crates/speedle-bench). Measured on 2026-12-21, git commit `de9481b7` (the Rust workspace is still untracked at that commit).

## Summary

- **Compatibility.** Over 1,012 differential cases, 1,001 give identical Go and Rust results. The other 11 fall under four documented known divergences, KD-1 to KD-4, and none of them changes a status code, an error code, an authorization decision or a stored value. No case fails.
- **Speed.** Rust is faster than Go on SPDL parsing (1.27x), the file store (1.05x to 1.41x), the PMS REST server (1.41x to 1.61x) and the ADS REST server (1.39x with 1 client, 1.49x with 16 clients). Rust also leads on in-process evaluation against the 31k-policy store (1.16x).
- **Slower case.** Rust is slower than Go on in-process `IsAllowed` against the 3.1k-policy store: 0.85x on 1 thread and 0.90x on 8 threads. Its p95 and p99 on 1 thread are still lower than Go's (3.9 µs vs 4.3 µs, 6.7 µs vs 9.0 µs).
- **Checks.** `cargo test -p speedle-bench --offline` passes all 14 tests, and `cargo clippy -p speedle-bench --all-targets --offline -- -D warnings` is clean.

> **Measurement caveat.** Three other coding agents were compiling and testing other crates on this machine during the run. The 1-minute load average was 136 when the run started and 249 when it finished, on 8 logical CPUs. Go and Rust were measured alternately in every round, so they were exposed to the same noise. Even so, a single round can vary by ±15%, and the per-round numbers are listed below. Rerun the suite on a quiet machine before citing absolute numbers.

## How to reproduce

You need Go (to build the reference) and the Rust toolchain. Every command runs offline.

```bash
cd rust

# Differential compatibility tests. The Go reference and Go servers are built
# with `go build` into temp dirs that are deleted afterwards.
cargo test -p speedle-bench --offline -- --nocapture      # prints DIFF/KNOWN/MISMATCH lines

# Lints
cargo clippy -p speedle-bench --all-targets --offline -- -D warnings

# Release benchmarks, Go vs Rust (exact command used for this report; ~24 min here)
cargo run --release --offline -p speedle-bench --bin bench-runner -- \
    compare --rounds 3 --md-out /tmp/sb-out/results.md --json-out /tmp/sb-out/results.json

# Faster smoke run (1/20 of the iterations), or a subset of benchmarks
cargo run --release --offline -p speedle-bench --bin bench-runner -- compare --quick --rounds 1
cargo run --release --offline -p speedle-bench --bin bench-runner -- compare --only ads-rest-c1,ads-rest-c16

# Rust-only clock diagnostic (see "In-process evaluation gap")
B=target/release/bench-runner
$B workload --preset eval --out /tmp/sb-out/w-eval.json
for r in 1 2 3; do for k in eval eval-fixed-clock; do
  $B rust --workload /tmp/sb-out/w-eval.json --kind $k --iters 2000000 --threads 1 --dir /tmp/sb-out
done; done
```

`compare` does the following:

1. Runs `go build` on `rust/crates/speedle-bench/testdata/goref`, `./cmd/speedle-pms` and `./cmd/speedle-ads`, writing the binaries to a temp dir.
2. Builds the Rust `speedle-bins` with the same profile (release).
3. Writes the deterministic workloads to JSON. Each workload is a single file that both implementations read.
4. Runs each benchmark for Go and Rust, alternating which one goes first. It does this for N rounds and reports the round with the median throughput.

## Environment

| Machine | |
|---|---|
| CPU | Apple M1 Pro (6 performance + 2 efficiency cores) |
| Logical CPUs | 8 |
| Memory | 16 GiB |
| OS | Darwin 27.3.0 arm64 |
| Go | go version go1.27.5 darwin/arm64 (default `GOMAXPROCS` = 8) |
| Rust | rustc 1.99.1 (58cf8f9c3 2026-10-13), `release` profile |
| Load average (1 min) at start / end of run | 136.24 / 249.02 |

## Differential compatibility results

Each area runs the same input through Go and Rust and compares the outputs as JSON values (exact text for the CLI). The only normalizations are these:

- Server-generated IDs become `<idN>`, numbered in first-seen order.
- `metadata.createtime` timestamps are blanked.
- Go's `null` for a nil slice counts as `[]`.
- Granted roles and permissions are compared as sets, because their order follows Go's map iteration order.

| Area (test) | What is compared | Cases | Match | Known divergence | Mismatch |
|---|---|---:|---:|---:|---:|
| `spdl-parse` (`tests/diff_parse.rs`) | `ParsePolicy` / `ParseRolePolicy`: parsed JSON and exact error text, for 95 valid and 59 invalid statements (Go's `pkg/pdl` test corpus plus every generated statement shape) | 154 | 154 | 0 | 0 |
| `ads-eval-fixture` (`tests/diff_eval.rs`) | `IsAllowed` (allowed, reason, error) + `GetAllGrantedRoles` + `GetAllGrantedPermissions` on the hand-written [`eval_store.spdl`](../../rust/crates/speedle-bench/tests/fixtures/eval_store.spdl) | 57 | 57 | 0 | 0 |
| `ads-eval-generated` (`tests/diff_eval.rs`) | The same comparison on a generated JSON store (320 policies, 300 role policies) with 600 seeded requests | 600 | 600 | 0 | 0 |
| `pms-rest-crud` (`tests/diff_rest.rs`) | A 45-step PMS REST script (status, content type, body) plus the final store file | 46 | 43 | 3 | 0 |
| `ads-rest` (`tests/diff_rest.rs`) | `is-allowed`, `all-granted-roles` and `all-granted-permissions` × 17 bodies, plus `/healthz` and `/readyz` | 53 | 47 | 6 | 0 |
| `spctl-rust-cli-rust-pms` (`tests/diff_spctl.rs`) | A 32-command `spctl` script (exit code + stdout), Rust CLI against Rust PMS, compared to Go CLI against Go PMS | 32 | 31 | 1 | 0 |
| `spctl-rust-cli-go-pms` | Rust CLI against the Go PMS | 32 | 32 | 0 | 0 |
| `spctl-go-cli-rust-pms` | Go CLI against the Rust PMS | 32 | 31 | 1 | 0 |
| `spctl-offline` | `spctl check policy/rolepolicy/-f` (exit code + stdout + stderr) | 6 | 6 | 0 | 0 |
| **Total** | | **1,012** | **1,001** | **11** | **0** |

Coverage of the evaluation cases, by Go's decision reason:

- Fixture: 31 `GRANT_POLICY_FOUND`, 2 `DENY_POLICY_FOUND`, 23 `NO_APPLICABLE_POLICIES`, 1 `SERVICE_NOT_FOUND`.
- Generated: 173 grant, 7 deny, 379 no applicable policy, 41 service not found.

The fixture covers these features:

- RBAC, role chains, and roles scoped to a resource or a resource expression.
- Deny policies and deny role policies.
- Role policies in the `global` service, including conditional ones.
- Group, entity and IDD principals, and AND-ed principal lists.
- The built-in roles `everyone_role`, `authenticated_role` and `anonymous_role`.
- ABAC conditions: numeric and float comparisons, bool, `in`, regex, `IsSubSet`, `Sqrt`, `Max`, `??`, bitwise operators, `!`, `request_year`, `request_user` and `request_groups`, and type mismatches.
- Missing attributes, unknown services and an empty action.

In the PMS REST script, Go and Rust match on these responses:

- Success and error status codes, including 409 for a duplicate and 404 for a missing resource.
- The 400 response for a policy in the `global` service, filters, cascaded service creation, function CRUD and bulk deletes.
- The resulting store file.

The cross-pairings show that the Rust `spctl` works against the Go PMS, and the Go `spctl` against the Rust PMS, with byte-identical output.

### Known divergences

| ID | Where | Go | Rust | Impact |
|---|---|---|---|---|
| KD-1 | Undecodable JSON request bodies (PMS and ADS REST) | `SPDL-0004 failed to decode request body: invalid character 'n' looking for beginning of object key string` | `SPDL-0004 failed to decode request body: key must be a string at line 1 column 2` | Same 400 status, content type, error code and message prefix. Only the decoder's detail text differs. Seen 7 times: malformed JSON, and ADS `attributes` sent as an object instead of the typed list. |
| KD-2 | `GET` on an unknown PMS route | `404`, `text/plain`, `404 page not found` | `404`, no content type, empty body | Same status. |
| KD-3 | `GET /policy-counts` when a service named `""` exists (both servers accept `POST /service {"type":"application"}` without a name) | Entry `""` holds the totals over all services, because Go's file store treats `""` as "all services" | Entry `""` is `{}` | Affects only the unnamed-service corner case. Counts for every named service match. |
| KD-4 | Raw `POST` response body shown by `spctl create` | `"condition":"level \u003e 2"` (Go `encoding/json` HTML escaping) | `"condition":"level > 2"` | Same JSON value. Seen only when the Rust PMS answers. `spctl get` output matches byte for byte. |

## Benchmark results

All numbers are from the release build. Each benchmark ran 3 alternating rounds, and the table shows the round with the median throughput for each side. Latency is measured per operation as wall time, and percentiles use nearest rank. `thr` is threads for in-process benchmarks and concurrent HTTP clients for server benchmarks.

#### SPDL parsing

| Benchmark | Impl | ops/s | p50 | p95 | p99 | mean | Rust/Go throughput |
|---|---|---:|---:|---:|---:|---:|---:|
| `spdl-parse` (300,000 ops, 1 thr) | Go | 385,439 | 1458 ns | 4667 ns | 8875 ns | 2537 ns |  |
|  | Rust | 489,897 | 1167 ns | 2542 ns | 3500 ns | 2001 ns | **1.27x** |

#### ADS evaluation (in-process `IsAllowed`)

| Benchmark | Impl | ops/s | p50 | p95 | p99 | mean | Rust/Go throughput |
|---|---|---:|---:|---:|---:|---:|---:|
| `ads-eval-1k-t1` (2,000,000 ops, 1 thr) | Go | 388,922 | 1750 ns | 4291 ns | 8958 ns | 2520 ns |  |
|  | Rust | 332,364 | 2333 ns | 3917 ns | 6667 ns | 2965 ns | **0.85x** |
| `ads-eval-1k-t8` (8,000,000 ops, 8 thr) | Go | 1,012,840 | 2666 ns | 8333 ns | 33.5 µs | 7428 ns |  |
|  | Rust | 911,032 | 3500 ns | 24.8 µs | 74.6 µs | 8599 ns | **0.90x** |
| `ads-eval-10k-t1` (1,000,000 ops, 1 thr) | Go | 267,694 | 2167 ns | 5709 ns | 25.3 µs | 3683 ns |  |
|  | Rust | 311,068 | 2417 ns | 4500 ns | 10.8 µs | 3178 ns | **1.16x** |

#### File store (library calls on a JSON file; every call reads, and writes re-serialize, the whole file)

| Benchmark | Impl | ops/s | p50 | p95 | p99 | mean | Rust/Go throughput |
|---|---|---:|---:|---:|---:|---:|---:|
| `store-get` (5,000 ops, 1 thr) | Go | 659 | 1058.0 µs | 3250.5 µs | 8184.5 µs | 1517.4 µs |  |
|  | Rust | 803 | 781.3 µs | 2830.9 µs | 9629.1 µs | 1245.7 µs | **1.22x** |
| `store-list` (5,000 ops, 1 thr) | Go | 747 | 1002.9 µs | 2474.1 µs | 7289.0 µs | 1337.9 µs |  |
|  | Rust | 822 | 775.1 µs | 2349.5 µs | 8156.2 µs | 1216.0 µs | **1.10x** |
| `store-create` (2,000 ops, 1 thr) | Go | 54 | 17.79 ms | 30.94 ms | 42.26 ms | 18.64 ms |  |
|  | Rust | 75 | 12.31 ms | 21.96 ms | 33.92 ms | 13.26 ms | **1.41x** |
| `store-delete` (320 ops, 1 thr) | Go | 110 | 8243.0 µs | 14.46 ms | 23.12 ms | 9063.8 µs |  |
|  | Rust | 115 | 7798.2 µs | 13.00 ms | 32.26 ms | 8657.1 µs | **1.05x** |

#### PMS REST (server binaries with a file store, driven by the same Rust HTTP client)

| Benchmark | Impl | ops/s | p50 | p95 | p99 | mean | Rust/Go throughput |
|---|---|---:|---:|---:|---:|---:|---:|
| `pms-rest-get` (10,000 ops, 1 thr) | Go | 510 | 1453.8 µs | 3789.2 µs | 11.14 ms | 1962.3 µs |  |
|  | Rust | 718 | 985.0 µs | 2955.8 µs | 8434.1 µs | 1392.7 µs | **1.41x** |
| `pms-rest-list` (5,000 ops, 1 thr) | Go | 444 | 1841.3 µs | 4067.7 µs | 10.52 ms | 2251.4 µs |  |
|  | Rust | 679 | 1144.1 µs | 2715.8 µs | 8343.4 µs | 1471.8 µs | **1.53x** |
| `pms-rest-create` (2,000 ops, 1 thr) | Go | 20 | 49.61 ms | 74.30 ms | 96.75 ms | 49.71 ms |  |
|  | Rust | 32 | 28.61 ms | 48.75 ms | 69.10 ms | 30.82 ms | **1.61x** |

#### ADS REST (server binaries, `POST /authz-check/v1/is-allowed`)

| Benchmark | Impl | ops/s | p50 | p95 | p99 | mean | Rust/Go throughput |
|---|---|---:|---:|---:|---:|---:|---:|
| `ads-rest-c1` (30,000 ops, 1 client) | Go | 7,359 | 110.3 µs | 250.1 µs | 515.0 µs | 135.8 µs |  |
|  | Rust | 10,261 | 74.5 µs | 188.8 µs | 444.4 µs | 97.4 µs | **1.39x** |
| `ads-rest-c16` (200,000 ops, 16 clients) | Go | 32,912 | 330.9 µs | 1206.2 µs | 2755.5 µs | 483.9 µs |  |
|  | Rust | 48,990 | 256.5 µs | 737.6 µs | 1439.7 µs | 325.3 µs | **1.49x** |

#### Per-round throughput (ops/s, rounds 0, 1, 2)

| Benchmark | Go | Rust |
|---|---|---|
| spdl-parse | 385,439 / 397,866 / 321,755 | 497,973 / 440,964 / 489,897 |
| ads-eval-1k-t1 | 386,313 / 388,922 / 416,080 | 313,103 / 332,364 / 355,133 |
| ads-eval-1k-t8 | 1,012,840 / 1,092,672 / 989,985 | 796,511 / 911,032 / 959,319 |
| ads-eval-10k-t1 | 285,339 / 267,694 / 267,574 | 316,751 / 311,068 / 288,205 |
| store-get | 831 / 659 / 620 | 836 / 690 / 803 |
| store-list | 747 / 768 / 685 | 822 / 764 / 1,056 |
| store-create | 54 / 54 / 53 | 77 / 75 / 62 |
| store-delete | 110 / 111 / 105 | 114 / 133 / 115 |
| pms-rest-get | 432 / 510 / 548 | 618 / 718 / 760 |
| pms-rest-list | 435 / 447 / 444 | 626 / 679 / 690 |
| pms-rest-create | 20 / 20 / 20 | 32 / 32 / 33 |
| ads-rest-c1 | 7,359 / 6,840 / 7,592 | 9,823 / 10,261 / 11,375 |
| ads-rest-c16 | 32,912 / 33,388 / 28,402 | 49,858 / 48,990 / 33,930 |

For each benchmark below, the throughput rounds show whether the result holds up against the machine noise:

- **PMS REST and `store-create`.** Every Rust round beats every Go round.
- **ADS REST.** Every Rust round beats every Go round, except Rust's third 16-client round (33,930 ops/s), which is still above all three Go rounds.
- **`ads-eval-1k-t1`.** Every Go round beats every Rust round.
- **`ads-eval-1k-t8`.** Every Go round beats every Rust round. Rust's p95 and p99 on 8 threads are 3x and 2x Go's. Eight busy threads on a machine with 6 performance cores and a load average above 130 are scheduled onto efficiency cores and preempted. Rerun this one on a quiet machine before drawing conclusions about tail latency.
- **`store-get`, `store-list`, `store-delete`.** Go's and Rust's round ranges overlap, so the 1.05x to 1.22x results are within the noise.

### In-process evaluation gap (Rust-only diagnostic)

The Rust evaluator calls `chrono::Local::now()` on every request that reaches a conditional policy, to fill in the `request_time` and `request_*` attributes. `bench-runner rust --kind eval-fixed-clock` runs the same workload but gives the evaluator a constant clock through `EvaluatorOptions::with_clock`. Results for 2,000,000 ops on 1 thread, 3 alternating runs:

| Kind | ops/s (runs 1, 2, 3) | p50 (runs 1, 2, 3) |
|---|---|---|
| `eval` | 326,315 / 308,318 / 353,576 | 2375 / 2375 / 2333 ns |
| `eval-fixed-clock` | 334,670 / 329,978 / 389,854 | 2250 / 2209 / 2167 ns |

The clock accounts for about 3% to 10% of throughput, or 100 to 170 ns at p50, so it explains only part of the gap to Go (388,922 ops/s, p50 1750 ns). The rest of the gap is in the evaluator's request path (`run` in `speedle-eval/src/evaluator.rs`). Profiling it with `cargo flamegraph` on `bench-runner rust --kind eval` is the next step. The 10k-store result (1.16x for Rust) suggests that per-request fixed costs dominate on small stores and the Rust candidate index pays off on larger ones.

## Methodology

- **Same input.** `src/workload.rs` generates each workload deterministically: SplitMix64 with a fixed seed, and no dependence on wall clock or hash order. Each workload is written to a single JSON file that both implementations read. The presets are:
  - `parse`: 3,100 statements.
  - `eval`: 1,600 policies, 1,500 role policies, 10 users per role, 1,000 mixed requests.
  - `eval-large`: 16,000 policies, 15,000 role policies.
  - `store`: 320 policies, 300 role policies, 100 new policies.

  The policy mix covers RBAC grants, resource expressions, ABAC conditions, group and entity principals, deny policies, role chains, deny role policies, resource-scoped roles and conditional roles.
- **Same harness logic.** The Go reference `testdata/goref/main.go` and the Rust `src/rustref.rs` + `src/stats.rs` share the same design:
  - The same 10% warm-up.
  - The same striping of iterations over threads (goroutines in Go, OS threads in Rust).
  - The same timing around every call.
  - The same nearest-rank percentile code.

  Each measurement runs in a fresh process (`goref bench` or `bench-runner rust`).
- **Rust async evaluator.** Rust's `is_allowed` is `async` but CPU-bound, so it is polled with a no-op waker (`src/exec.rs`). That keeps a Tokio scheduler hop out of the comparison with Go's synchronous `IsAllowed`.
- **Server benchmarks.** These start the real `speedle-pms` and `speedle-ads` binaries:
  - Go: `go build ./cmd/...`.
  - Rust: `cargo build --release -p speedle-bins`.

  Each server runs with `--insecure=true --store-type file` on a freshly seeded store file. The same Rust `reqwest` keep-alive client drives both, so client overhead is identical, and any non-2xx response aborts the run. ADS requests use the REST wire format, in which attributes are a typed list.
- **Order.** The run alternates which implementation goes first in each round, to spread out thermal and turbo effects.

## Verification

| Command | Result |
|---|---|
| `cargo test -p speedle-bench --offline -- --nocapture` | ok: 14 passed, 0 failed (8 unit tests; 6 differential tests: `diff_parse` 1, `diff_eval` 2, `diff_rest` 2, `diff_spctl` 1); 1 min 46 s |
| `cargo clippy -p speedle-bench --all-targets --offline -- -D warnings` | `Finished`, 0 warnings |
| `cargo run --release --offline -p speedle-bench --bin bench-runner -- compare --rounds 3 ...` | exit 0, 23 min 57 s |

`rust/Cargo.toml` and `rust/Cargo.lock` were not modified. The crate only uses dependencies already declared for `speedle-bench`.

## Files

- `rust/crates/speedle-bench/src/lib.rs`: crate docs and module list.
- `src/workload.rs`: deterministic workload generator, shared with Go through JSON.
- `src/rustref.rs`: the Rust side of the `goref` protocol (`parse`, `eval`, `bench` kinds, and `eval-fixed-clock`).
- `src/stats.rs`: per-operation timing and percentiles, a port of Go's `summarize`/`runPar`.
- `src/exec.rs`: no-op-waker `block_on`.
- `src/harness.rs`: `go build` and `cargo build` helpers, server processes on free ports, and the blocking HTTP client.
- `src/diff.rs`: ID placeholders, timestamp scrubbing, and per-area pass/known/fail tallies.
- `src/bin/bench-runner.rs`: the `compare`, `rust`, `http` and `workload` subcommands.
- `testdata/goref/main.go`: the Go reference (`parse`, `eval`, `bench`). It lives under `testdata/`, so `go build ./...` and `go test ./...` skip it.
- `tests/common/mod.rs`, `tests/diff_parse.rs`, `tests/diff_eval.rs`, `tests/diff_rest.rs`, `tests/diff_spctl.rs`, `tests/fixtures/eval_store.spdl`.
