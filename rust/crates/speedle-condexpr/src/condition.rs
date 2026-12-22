//! SPDL condition validation without resolving host functions.
use crate::{
    lexer::{ident, letter, numeric, quote, Scanner},
    CondExprError, EvaluableExpression, ExpressionFunction, Functions,
};
use std::{fmt, sync::Arc};

/// Condition-level diagnostic with a zero-based character position (-1 if unknown).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionError {
    pub condition: String,
    pub position: isize,
    pub reason: String,
}
impl fmt::Display for ConditionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.position < 0 {
            write!(f, "invalid condition {:?}: {}", self.condition, self.reason)
        } else {
            write!(
                f,
                "invalid condition at character {}: {}\n{}\n{:width$}^",
                self.position + 1,
                self.reason,
                self.condition,
                "",
                width = self.position as usize
            )
        }
    }
}
impl std::error::Error for ConditionError {}

/// Identifier in source order. Brackets suppress keyword interpretation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionName {
    pub name: String,
    pub position: usize,
    pub operator: bool,
}

fn keyword(s: &str) -> bool {
    matches!(s, "in" | "IN" | "true" | "false")
}

fn scan(s: &str, calls: bool) -> Vec<ConditionName> {
    let mut input = Scanner::new(s);
    let mut result = Vec::new();
    while let Some(c) = input.peek() {
        let position = input.pos;
        if quote(c) || c == '[' {
            input.pos += 1;
            let (mut name, incomplete) =
                input.read(|x| if c == '[' { x != ']' } else { !quote(x) });
            input.pos += 1;
            if c == '[' && !calls {
                if incomplete {
                    name.push('\\')
                }
                result.push(ConditionName {
                    name,
                    position,
                    operator: false,
                });
            }
        } else if letter(c) || (calls && c == '_') {
            let name = if calls {
                input.plain_name()
            } else {
                input.read(ident).0
            };
            let operator = keyword(&name);
            input.spaces();
            if !calls || (!operator && input.peek() == Some('(')) {
                result.push(ConditionName {
                    name,
                    position,
                    operator,
                });
            }
        } else if numeric(c) && !calls {
            input.read(numeric);
        } else {
            input.pos += 1;
        }
    }
    result
}

/// Includes keyword tokens and repeated names, even in incomplete input.
pub fn names(condition: &str) -> Vec<ConditionName> {
    scan(condition, false)
}
/// Unquoted call sites, excluding language keywords.
pub fn called_names(condition: &str) -> Vec<String> {
    scan(condition, true).into_iter().map(|n| n.name).collect()
}

/// Validate syntax only. No callback is executed. Empty conditions are valid.
pub fn check(condition: &str) -> Result<(), ConditionError> {
    if condition.trim().is_empty() {
        return Ok(());
    }
    let placeholder: ExpressionFunction = Arc::new(|_| Ok(true.into()));
    let mut functions: Functions = called_names(condition)
        .into_iter()
        .map(|s| (s, placeholder.clone()))
        .collect();
    let mut retries = 0;
    loop {
        let err = match EvaluableExpression::new_with_functions(condition, &functions) {
            Ok(_) => return Ok(()),
            Err(e) => e,
        };
        if let CondExprError::Expression(e) = &err {
            if let Some(name) = e.message.strip_prefix("Undefined function ") {
                if retries < 8 && !functions.contains_key(name) {
                    functions.insert(name.to_owned(), placeholder.clone());
                    retries += 1;
                    continue;
                }
            }
        }
        let end = condition.trim_end_matches([' ', '\t']).chars().count() as isize;
        return Err(ConditionError {
            condition: condition.to_owned(),
            position: err.position().min(end),
            reason: err.to_string().trim().to_owned(),
        });
    }
}
