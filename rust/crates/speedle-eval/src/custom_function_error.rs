use speedle_api::{ErrorCode, SpeedleError};
#[derive(Debug, thiserror::Error)]
#[error("custom function {function:?}: {source}")]
pub struct CustomFunctionError {
    pub function: String,
    pub source: SpeedleError,
}
impl From<CustomFunctionError> for SpeedleError {
    fn from(error: CustomFunctionError) -> Self {
        Self::wrap(
            error,
            ErrorCode::CustomerFuncError,
            "customer function failed",
        )
    }
}
pub fn is_custom_function_error(error: &SpeedleError) -> bool {
    error.code() == ErrorCode::CustomerFuncError
}
pub(crate) fn failure(message: impl Into<String>) -> SpeedleError {
    SpeedleError::new(ErrorCode::CustomerFuncError, message)
}
