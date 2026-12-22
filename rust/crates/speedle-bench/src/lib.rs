//! Differential Go-vs-Rust compatibility harness and load benchmarks.
//!
//! * [`workload`] generates deterministic policy stores, requests and SPDL
//!   statements, serialized once and read by both implementations.
//! * [`rustref`] is the Rust side of the `testdata/goref` protocol.
//! * [`harness`] builds Go/Rust binaries and runs servers.
//! * [`stats`] computes throughput and nearest-rank latency percentiles with
//!   the same algorithm as the Go reference.
//!
//! Differential tests live in `tests/`; the `bench-runner` binary runs and
//! compares the benchmarks (see `docs/migration/BENCHMARK_REPORT.md`).

pub mod diff;
pub mod exec;
pub mod harness;
pub mod rustref;
pub mod stats;
pub mod workload;
