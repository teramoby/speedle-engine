use std::error::Error;
use std::fmt;
use std::io;
use std::str::FromStr;

use speedle_api::error::{cause, code, ErrorCode, SpeedleError};

#[derive(Debug)]
struct LegacyCause {
    cause: Option<Box<dyn Error + Send + Sync>>,
}

impl fmt::Display for LegacyCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("legacy")
    }
}

impl Error for LegacyCause {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.cause
            .as_deref()
            .map(|e| e as &(dyn Error + 'static))
    }
}

#[derive(Debug)]
struct StdWrapper {
    msg: String,
    inner: Box<dyn Error + Send + Sync>,
}

impl fmt::Display for StdWrapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.msg, self.inner)
    }
}

impl Error for StdWrapper {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.inner.as_ref())
    }
}

#[test]
fn test_new_and_errorf() {
    let err = SpeedleError::new(ErrorCode::StoreError, "store down");
    assert_eq!(err.to_string(), "SPDL-1001 store down");
    assert_eq!(code(&err), ErrorCode::StoreError);
    assert_eq!(err.message(), "store down");

    let err = SpeedleError::by_message(ErrorCode::EntityNotFound, r#"service "app""#);
    assert_eq!(err.to_string(), r#"SPDL-1002 service "app""#);
    assert_eq!(code(&err), ErrorCode::EntityNotFound);

    let io_err = io::Error::other("boom");
    let by_err = SpeedleError::by_error(ErrorCode::StoreError, io_err);
    assert_eq!(by_err.code(), ErrorCode::StoreError);
    assert_eq!(by_err.to_string(), "SPDL-1001 boom: boom");
}

#[test]
fn test_wrap() {
    assert!(SpeedleError::wrap_opt(None, ErrorCode::StoreError, "x").is_none());
    let wrapped_some = SpeedleError::wrap_opt(
        Some(Box::new(io::Error::other("inner"))),
        ErrorCode::StoreError,
        "outer",
    )
    .unwrap();
    assert_eq!(wrapped_some.to_string(), "SPDL-1001 outer: inner");

    let root = io::Error::other("disk full");
    let err = SpeedleError::wrap(root, ErrorCode::StoreError, "write a.json");
    assert_eq!(err.to_string(), "SPDL-1001 write a.json: disk full");
    assert_eq!(code(&err), ErrorCode::StoreError);
    assert_eq!(cause(&err).unwrap().to_string(), "disk full");

    let plain = io::Error::other("plain");
    assert_eq!(code(&plain), ErrorCode::UnknownError);

    let res: Result<(), io::Error> = Err(io::Error::other("fail"));
    let wrapped = SpeedleError::wrap_result(res, ErrorCode::ConfigError, "load").unwrap_err();
    assert_eq!(wrapped.to_string(), "SPDL-0001 load: fail");
}

#[test]
fn test_standard_error_chain() {
    let root = io::Error::new(io::ErrorKind::NotFound, "file does not exist");
    let wrapped = SpeedleError::wrap(root, ErrorCode::StoreError, "read snapshot");
    let outer = StdWrapper {
        msg: "request failed".into(),
        inner: Box::new(wrapped),
    };
    assert_eq!(
        outer.to_string(),
        "request failed: SPDL-1001 read snapshot: file does not exist"
    );

    // Traverse standard source() chain to find SpeedleError & root io::Error
    let spdl = outer.source().unwrap().downcast_ref::<SpeedleError>().unwrap();
    assert_eq!(spdl.code(), ErrorCode::StoreError);
    let inner_io = spdl.source().unwrap().downcast_ref::<io::Error>().unwrap();
    assert_eq!(inner_io.kind(), io::ErrorKind::NotFound);

    // cause() must preserve a standard wrapper and stop there
    assert_eq!(cause(&outer).unwrap().to_string(), outer.to_string());
    assert_eq!(code(&outer), ErrorCode::UnknownError);
}

#[test]
fn test_cause_compatibility_and_preserves_standard_wrappers() {
    let root = io::Error::other("disk full");
    assert_eq!(cause(&root).unwrap().to_string(), "disk full");

    let nested = SpeedleError::wrap(
        SpeedleError::wrap(
            io::Error::other("disk full"),
            ErrorCode::StoreError,
            "inner",
        ),
        ErrorCode::ConfigError,
        "outer",
    );
    assert_eq!(cause(&nested).unwrap().to_string(), "disk full");

    let no_cause = SpeedleError::new(ErrorCode::StoreError, "no cause");
    assert!(cause(&no_cause).is_none());
    assert!(no_cause.source().is_none());

    let legacy = LegacyCause { cause: None };
    assert_eq!(cause(&legacy).unwrap().to_string(), "legacy");

    // Standard wrapper around SpeedleError stops at the standard wrapper
    let wrapped_new = StdWrapper {
        msg: "load".into(),
        inner: Box::new(SpeedleError::new(ErrorCode::StoreError, "no cause")),
    };
    assert_eq!(cause(&wrapped_new).unwrap().to_string(), wrapped_new.to_string());

    let outer_spdl = SpeedleError::wrap(wrapped_new, ErrorCode::ConfigError, "config");
    assert_eq!(
        cause(&outer_spdl).unwrap().to_string(),
        "load: SPDL-1001 no cause"
    );
}

#[test]
fn test_all_error_codes_roundtrip() {
    let all = [
        (ErrorCode::UnknownError, "SPDL-0000"),
        (ErrorCode::ConfigError, "SPDL-0001"),
        (ErrorCode::ServerError, "SPDL-0002"),
        (ErrorCode::LoggingError, "SPDL-0003"),
        (ErrorCode::InvalidRequest, "SPDL-0004"),
        (ErrorCode::StoreError, "SPDL-1001"),
        (ErrorCode::EntityNotFound, "SPDL-1002"),
        (ErrorCode::EntityAlreadyExists, "SPDL-1003"),
        (ErrorCode::ExceedLimit, "SPDL-1004"),
        (ErrorCode::SerializationError, "SPDL-1005"),
        (ErrorCode::EvalEngineError, "SPDL-2001"),
        (ErrorCode::EvalCacheError, "SPDL-2002"),
        (ErrorCode::BuiltInFuncError, "SPDL-2003"),
        (ErrorCode::CustomerFuncError, "SPDL-2004"),
        (ErrorCode::DiscoverError, "SPDL-2005"),
    ];
    for (ec, s) in all {
        assert_eq!(ec.as_str(), s);
        assert_eq!(ec.to_string(), s);
        assert_eq!(ErrorCode::from_str(s).unwrap(), ec);
        let json = serde_json::to_string(&ec).unwrap();
        assert_eq!(json, format!("{s:?}"));
        assert_eq!(serde_json::from_str::<ErrorCode>(&json).unwrap(), ec);
    }
    assert!(ErrorCode::from_str("SPDL-9999").is_err());
    assert!(serde_json::from_str::<ErrorCode>(r#""SPDL-9999""#).is_err());
}
