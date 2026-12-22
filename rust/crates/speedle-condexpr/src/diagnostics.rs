//! Structured compilation, evaluation, and callback errors.
use speedle_api::{ErrorCode, SpeedleError};
use thiserror::Error;

/// Largest accepted token stream, including parentheses.
pub const MAX_EXPRESSION_TOKENS: usize = 32768;
/// Maximum number of simultaneously open parentheses.
pub const MAX_EXPRESSION_NESTING: usize = 128;

/// A zero-based Unicode character offset, or -1 when unavailable.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct ExpressionError {
    pub message: String,
    pub position: isize,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("expression exceeds {limit} limit {maximum}")]
pub struct ComplexityError {
    pub limit: &'static str,
    pub maximum: usize,
}

/// Callback failures retain the original Speedle code and cause chain.
#[derive(Debug, Error)]
pub enum CondExprError {
    #[error(transparent)]
    Expression(#[from] ExpressionError),
    #[error(transparent)]
    Complexity(#[from] ComplexityError),
    #[error("{0}")]
    Evaluation(String),
    #[error(transparent)]
    Speedle(#[from] SpeedleError),
}

impl CondExprError {
    pub(crate) fn at(pos: usize, message: impl Into<String>) -> Self {
        ExpressionError {
            position: pos as isize,
            message: message.into(),
        }
        .into()
    }

    /// Zero-based character offset or -1 if no position is available.
    pub fn position(&self) -> isize {
        match self {
            Self::Expression(e) => e.position,
            _ => -1,
        }
    }

    /// Original callback code, or EvalEngineError for engine failures.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Speedle(e) => e.code(),
            _ => ErrorCode::EvalEngineError,
        }
    }

    /// A custom function failure must abort the enclosing authorization decision.
    pub fn is_custom_function_error(&self) -> bool {
        self.code() == ErrorCode::CustomerFuncError
    }

    /// Construct an SPDL-2004 error in a host callback.
    pub fn custom_function(message: impl Into<String>) -> Self {
        SpeedleError::new(ErrorCode::CustomerFuncError, message).into()
    }
}

impl From<CondExprError> for SpeedleError {
    fn from(err: CondExprError) -> Self {
        match err {
            CondExprError::Speedle(original) => original,
            other => Self::new(ErrorCode::EvalEngineError, other.to_string()),
        }
    }
}

impl From<ComplexityError> for SpeedleError {
    fn from(err: ComplexityError) -> Self {
        CondExprError::from(err).into()
    }
}

/// Validate the arity of a fixed-argument host callback.
pub fn check_arity(got: usize, expected: usize) -> Result<(), CondExprError> {
    if got == expected {
        return Ok(());
    }
    let which = if got < expected { "few" } else { "many" };
    Err(CondExprError::Evaluation(format!(
        "Too {which} arguments to parameter call: got {got} arguments, expected {expected}"
    )))
}
