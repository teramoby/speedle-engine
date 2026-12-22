// Copyright (c) 2019, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! Error codes and structured error types mirroring `pkg/errors/`.

use std::error::Error;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// ErrorCode is the data type of error codes for different kinds of errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum ErrorCode {
    /// Unknown error (`SPDL-0000`).
    #[default]
    UnknownError,
    /// Common configuration error (`SPDL-0001`).
    ConfigError,
    /// Common server error (`SPDL-0002`).
    ServerError,
    /// Common logging error (`SPDL-0003`).
    LoggingError,
    /// Common invalid request error (`SPDL-0004`).
    InvalidRequest,
    /// Policy store error (`SPDL-1001`).
    StoreError,
    /// Policy management entity not found (`SPDL-1002`).
    EntityNotFound,
    /// Policy management entity already exists (`SPDL-1003`).
    EntityAlreadyExists,
    /// Policy management limit exceeded (`SPDL-1004`).
    ExceedLimit,
    /// Policy management serialization error (`SPDL-1005`).
    SerializationError,
    /// Evaluator engine error (`SPDL-2001`).
    EvalEngineError,
    /// Evaluator cache error (`SPDL-2002`).
    EvalCacheError,
    /// Built-in function error (`SPDL-2003`).
    BuiltInFuncError,
    /// Custom function error (`SPDL-2004`).
    CustomerFuncError,
    /// Discover error (`SPDL-2005`).
    DiscoverError,
}

impl ErrorCode {
    /// Returns the canonical `SPDL-xxxx` string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownError => "SPDL-0000",
            Self::ConfigError => "SPDL-0001",
            Self::ServerError => "SPDL-0002",
            Self::LoggingError => "SPDL-0003",
            Self::InvalidRequest => "SPDL-0004",
            Self::StoreError => "SPDL-1001",
            Self::EntityNotFound => "SPDL-1002",
            Self::EntityAlreadyExists => "SPDL-1003",
            Self::ExceedLimit => "SPDL-1004",
            Self::SerializationError => "SPDL-1005",
            Self::EvalEngineError => "SPDL-2001",
            Self::EvalCacheError => "SPDL-2002",
            Self::BuiltInFuncError => "SPDL-2003",
            Self::CustomerFuncError => "SPDL-2004",
            Self::DiscoverError => "SPDL-2005",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ErrorCode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "SPDL-0000" => Ok(Self::UnknownError),
            "SPDL-0001" => Ok(Self::ConfigError),
            "SPDL-0002" => Ok(Self::ServerError),
            "SPDL-0003" => Ok(Self::LoggingError),
            "SPDL-0004" => Ok(Self::InvalidRequest),
            "SPDL-1001" => Ok(Self::StoreError),
            "SPDL-1002" => Ok(Self::EntityNotFound),
            "SPDL-1003" => Ok(Self::EntityAlreadyExists),
            "SPDL-1004" => Ok(Self::ExceedLimit),
            "SPDL-1005" => Ok(Self::SerializationError),
            "SPDL-2001" => Ok(Self::EvalEngineError),
            "SPDL-2002" => Ok(Self::EvalCacheError),
            "SPDL-2003" => Ok(Self::BuiltInFuncError),
            "SPDL-2004" => Ok(Self::CustomerFuncError),
            "SPDL-2005" => Ok(Self::DiscoverError),
            other => Err(format!("unknown error code {other:?}")),
        }
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        ErrorCode::from_str(&s).map_err(serde::de::Error::custom)
    }
}

/// Structured Speedle error carrying an [`ErrorCode`], message, and optional cause chain.
#[derive(Debug)]
pub struct SpeedleError {
    code: ErrorCode,
    message: String,
    cause: Option<Box<dyn Error + Send + Sync + 'static>>,
}

impl SpeedleError {
    /// Constructs a new error with an error code and message.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            cause: None,
        }
    }

    /// Alias for [`SpeedleError::new`].
    pub fn by_message(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(code, message)
    }

    /// Wraps an existing error with an error code and empty message.
    pub fn by_error<E>(code: ErrorCode, err: E) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        Self {
            code,
            message: err.to_string(),
            cause: Some(Box::new(err)),
        }
    }

    /// Wraps an existing error with an error code and contextual message.
    pub fn wrap<E>(err: E, code: ErrorCode, message: impl Into<String>) -> Self
    where
        E: Error + Send + Sync + 'static,
    {
        Self {
            code,
            message: message.into(),
            cause: Some(Box::new(err)),
        }
    }

    /// Wraps an optional boxed error, returning `None` when `err` is `None`.
    pub fn wrap_opt(
        err: Option<Box<dyn Error + Send + Sync + 'static>>,
        code: ErrorCode,
        message: impl Into<String>,
    ) -> Option<Self> {
        err.map(|cause| Self {
            code,
            message: message.into(),
            cause: Some(cause),
        })
    }

    /// Wraps a `Result`'s error into a [`SpeedleError`].
    pub fn wrap_result<T, E>(
        res: std::result::Result<T, E>,
        code: ErrorCode,
        message: impl Into<String>,
    ) -> Result<T>
    where
        E: Error + Send + Sync + 'static,
    {
        res.map_err(|err| Self::wrap(err, code, message))
    }

    /// Returns the [`ErrorCode`] of this error.
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// Returns the message of this error without the `SPDL-xxxx` prefix or cause suffix.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the direct cause of this error, if any.
    pub fn cause(&self) -> Option<&(dyn Error + 'static)> {
        self.cause
            .as_deref()
            .map(|e| e as &(dyn Error + 'static))
    }
}

impl fmt::Display for SpeedleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.code, self.message)?;
        if let Some(ref cause) = self.cause {
            write!(f, ": {cause}")?;
        }
        Ok(())
    }
}

impl Error for SpeedleError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.cause()
    }
}

/// Convenience result alias using [`SpeedleError`].
pub type Result<T> = std::result::Result<T, SpeedleError>;

/// Returns the direct [`ErrorCode`] of `err`, or [`ErrorCode::UnknownError`] if `err` is not a
/// [`SpeedleError`].
pub fn code(err: &(dyn Error + 'static)) -> ErrorCode {
    err.downcast_ref::<SpeedleError>()
        .map(SpeedleError::code)
        .unwrap_or(ErrorCode::UnknownError)
}

/// Returns the deepest legacy `cause` through consecutive [`SpeedleError`] layers,
/// stopping at non-`SpeedleError` wrappers (matching Go `errors.Cause`).
pub fn cause<'a>(mut err: &'a (dyn Error + 'static)) -> Option<&'a (dyn Error + 'static)> {
    loop {
        let Some(spdl) = err.downcast_ref::<SpeedleError>() else {
            return Some(err);
        };
        err = spdl.cause()?;
    }
}
