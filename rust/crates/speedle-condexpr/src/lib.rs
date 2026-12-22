//! Compile once and evaluate Speedle policy conditions against multiple requests.
//!
//! ```
//! use speedle_condexpr::{builtin_functions, EvaluableExpression, Value};
//! let expr = EvaluableExpression::new_with_functions(
//!     "Max(user.age, 0) >= 18", builtin_functions())?;
//! let request = serde_json::json!({"user": {"age": 21}});
//! assert_eq!(expr.eval(&request)?, Value::Bool(true));
//! # Ok::<(), speedle_condexpr::CondExprError>(())
//! ```

pub mod builtins;
pub mod condition;
pub mod diagnostics;
mod eval;
mod lexer;
mod planner;
mod sql;
mod time;
pub mod token;
pub mod value;

pub use builtins as function;
pub use builtins::{avg, builtin_functions, is_sub_set, max, min, sqrt, sum};
pub use condition::{ConditionError, ConditionName};
pub use diagnostics::{
    check_arity, ComplexityError, CondExprError, ExpressionError, MAX_EXPRESSION_NESTING,
    MAX_EXPRESSION_TOKENS,
};
pub use token::{ExpressionToken, OperatorSymbol, TokenKind};
pub use value::{MapParameters, Parameters, SanitizedParameters, Value};

use std::{borrow::Borrow, collections::HashMap, fmt, sync::Arc};

/// A host callback. Convert a SpeedleError with Into to preserve its code.
pub type ExpressionFunction = Arc<dyn Fn(&[Value]) -> Result<Value, CondExprError> + Send + Sync>;
/// Case-sensitive function registry. A plan keeps only callbacks that it uses.
pub type Functions = HashMap<String, ExpressionFunction>;

/// Settings for plan construction. Defaults retain token metadata.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CompileOptions {
    /// Release metadata after planning. SQL, tokens and vars will be empty.
    pub drop_tokens_after_plan: bool,
}

/// An immutable, reusable instruction sequence and optional source metadata.
#[derive(Clone)]
pub struct EvaluableExpression {
    input: String,
    tokens: Vec<ExpressionToken>,
    code: Vec<planner::Stage>,
    /// Enables full operand diagnostics (default true). Invalid operands
    /// still return errors in the reduced-diagnostic mode.
    pub checks_types: bool,
}

impl EvaluableExpression {
    /// Compile without any registered functions.
    pub fn new(expr: &str) -> Result<Self, CondExprError> {
        Self::new_with_functions(expr, Functions::new())
    }
    /// Compile with a borrowed or owned function registry.
    pub fn new_with_functions(
        expr: &str,
        functions: impl Borrow<Functions>,
    ) -> Result<Self, CondExprError> {
        Self::new_with_functions_and_options(expr, functions, CompileOptions::default())
    }
    /// Compile with optional token release (DropConditionTokens).
    pub fn new_with_functions_and_options(
        expr: &str,
        functions: impl Borrow<Functions>,
        options: CompileOptions,
    ) -> Result<Self, CondExprError> {
        let functions = functions.borrow();
        let mut tokens = lexer::lex(expr, functions)?;
        let code = planner::compile(&mut tokens, functions)?;
        if options.drop_tokens_after_plan {
            tokens = Vec::new();
        }
        Ok(Self {
            input: expr.to_owned(),
            tokens,
            code,
            checks_types: true,
        })
    }
    /// Drop token-derived data without affecting evaluation or the original input.
    pub fn drop_tokens(&mut self) {
        self.tokens = Vec::new();
    }
    /// Parsed tokens in source order, or an empty slice after release.
    pub fn tokens(&self) -> &[ExpressionToken] {
        &self.tokens
    }
    /// Variable tokens in source order, including duplicates, excluding accessors.
    pub fn vars(&self) -> Vec<String> {
        self.tokens
            .iter()
            .filter(|t| t.kind == TokenKind::Variable)
            .map(|t| t.text().to_owned())
            .collect()
    }
    /// Original untrimmed expression, retained even after token release.
    pub fn input_expression(&self) -> &str {
        &self.input
    }
    /// Evaluate with attributes from a map, JSON object, or custom source.
    /// Use &() for a constant expression.
    pub fn eval(&self, params: &dyn Parameters) -> Result<Value, CondExprError> {
        eval::run(
            &self.code,
            &SanitizedParameters::new(params),
            self.checks_types,
        )
    }
    /// Alias of [Self::eval].
    pub fn evaluate(&self, params: &dyn Parameters) -> Result<Value, CondExprError> {
        self.eval(params)
    }
}

impl fmt::Debug for EvaluableExpression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvaluableExpression")
            .field("input", &self.input)
            .field("tokens", &self.tokens)
            .field("checks_types", &self.checks_types)
            .finish_non_exhaustive()
    }
}
impl fmt::Display for EvaluableExpression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.input)
    }
}

#[cfg(test)]
mod unit;
