//! SPDL statement parsing, policy-store loading and offline diagnostics.
//!
//! Statement and store parsers stop at the first error. Use the checkers to
//! keep valid entries and report all problems. For Go's original parser text,
//! use `SpeedleError::message()` (its Display implementation adds a code).

mod checker;
mod json;
mod parser;
mod spdl_file;

pub use checker::{check_json, check_json_str, line_and_column, Diagnostic};
pub use parser::{is_reserved, parse_policy, parse_role_policy};
#[cfg(not(target_arch = "wasm32"))]
pub use spdl_file::read_spdl_store;
pub use spdl_file::{check_spdl, check_spdl_str, parse_spdl_reader, parse_spdl_str};

#[cfg(test)]
mod unit;
