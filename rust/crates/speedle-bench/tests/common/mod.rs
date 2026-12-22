//! Shared setup for the differential tests.
#![allow(dead_code)]

use speedle_bench::harness::go_build;
use std::path::PathBuf;
use tempfile::TempDir;

/// Go reference binaries built into a temp dir that is removed on drop.
pub struct GoBins {
    pub dir: TempDir,
}

impl GoBins {
    /// `go build` the given `(name, package)` targets into a fresh temp dir.
    pub fn build(targets: &[(&str, &str)]) -> Self {
        let dir = tempfile::Builder::new().prefix("speedle-bench-go-").tempdir().expect("tempdir");
        go_build(dir.path(), targets).expect("go build");
        Self { dir }
    }

    pub fn bin(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
}
