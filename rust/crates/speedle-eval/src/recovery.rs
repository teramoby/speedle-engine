use futures::FutureExt;
use speedle_api::{ErrorCode, Result, SpeedleError};
use std::{
    future::Future,
    panic::{catch_unwind, AssertUnwindSafe},
};

pub(crate) fn panic_error() -> SpeedleError {
    SpeedleError::new(
        ErrorCode::EvalEngineError,
        "authorization engine recovered an internal panic",
    )
}
pub(crate) fn recover<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(panic_error()))
}
pub(crate) async fn guard<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
    AssertUnwindSafe(future)
        .catch_unwind()
        .await
        .unwrap_or_else(|_| Err(panic_error()))
}
