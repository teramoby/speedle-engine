//! Core domain types, error codes, SUID generation, principal encoding,
//! policy store & evaluator traits, discover traits, and request routing gate abstractions.

pub mod ads;
pub mod discover;
pub mod error;
pub mod ext;
pub mod gate;
pub mod pms;
pub mod subject;
pub mod suid;

pub use error::{ErrorCode, Result, SpeedleError};
