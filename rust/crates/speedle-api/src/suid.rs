// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! Speedle Unique ID (SUID) generator mirroring `pkg/suid/`.

use std::fmt;
use std::sync::atomic::{AtomicU32, Ordering};

use data_encoding::BASE32;
use once_cell::sync::Lazy;
use regex::Regex;
use sha1::{Digest, Sha1};

static SEQUENCE_ID: AtomicU32 = AtomicU32::new(0);
static HOSTNAME: Lazy<Vec<u8>> = Lazy::new(detect_hostname);
static SUID_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"([A-Za-z0-9]{20})").expect("valid SUID regex"));

/// 13-byte Speedle Unique ID formatted as 20 lowercase base32 characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Suid([u8; 13]);

impl Suid {
    /// Generates a new [`Suid`] from SHA-1 of timestamp + hostname + pid + atomic sequence.
    pub fn new() -> Self {
        let tb = current_time_nanos().to_be_bytes();
        let pidb = current_pid().to_be_bytes();
        let seq = SEQUENCE_ID.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let seqb = seq.to_be_bytes();

        let mut hasher = Sha1::new();
        hasher.update(tb);
        hasher.update(HOSTNAME.as_slice());
        hasher.update(pidb);
        hasher.update(seqb);
        let digest = hasher.finalize();

        let mut bytes = [0u8; 13];
        bytes.copy_from_slice(&digest[..13]);
        Self(bytes)
    }

    /// Returns the raw 13-byte representation.
    pub fn as_bytes(&self) -> &[u8; 13] {
        &self.0
    }
}

impl Default for Suid {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for Suid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let encoded = BASE32.encode(&self.0);
        let prefix = &encoded[..20];
        for b in prefix.bytes() {
            write!(f, "{}", (b as char).to_ascii_lowercase())?;
        }
        Ok(())
    }
}

impl fmt::Debug for Suid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Suid({self})")
    }
}

/// Extracts the first 20-character alphanumeric SUID from `src`, matching Go `suid.ParseSUID`.
/// Returns `""` when `src` is empty, or `src` unchanged if no SUID pattern matches.
pub fn parse_suid(src: &str) -> String {
    if src.is_empty() {
        return String::new();
    }
    if let Some(m) = SUID_RE.find(src) {
        return m.as_str().to_string();
    }
    src.to_string()
}

#[cfg(not(target_arch = "wasm32"))]
fn current_time_nanos() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[cfg(target_arch = "wasm32")]
fn current_time_nanos() -> u64 {
    0
}

#[cfg(not(target_arch = "wasm32"))]
fn current_pid() -> u32 {
    std::process::id()
}

#[cfg(target_arch = "wasm32")]
fn current_pid() -> u32 {
    0
}

#[cfg(not(target_arch = "wasm32"))]
fn detect_hostname() -> Vec<u8> {
    if let Some(host) = std::env::var_os("HOSTNAME").or_else(|| std::env::var_os("COMPUTERNAME")) {
        if !host.is_empty() {
            return host.to_string_lossy().into_owned().into_bytes();
        }
    }
    if let Ok(contents) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = contents.trim();
        if !trimmed.is_empty() {
            return trimmed.as_bytes().to_vec();
        }
    }
    if let Ok(output) = std::process::Command::new("hostname").output() {
        if output.status.success() {
            let trimmed = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !trimmed.is_empty() {
                return trimmed.into_bytes();
            }
        }
    }
    b"localhost".to_vec()
}

#[cfg(target_arch = "wasm32")]
fn detect_hostname() -> Vec<u8> {
    b"wasm32".to_vec()
}
