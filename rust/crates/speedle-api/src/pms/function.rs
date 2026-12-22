// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! Custom function parameter and result type validation mirroring `api/pms/function.go`.

use crate::error::{ErrorCode, Result, SpeedleError};
use crate::pms::types::Function;

pub const FUNCTION_TYPE_STRING: &str = "string";
pub const FUNCTION_TYPE_NUMERIC: &str = "numeric";
pub const FUNCTION_TYPE_BOOL: &str = "bool";
pub const FUNCTION_TYPE_DATETIME: &str = "datetime";

/// Reports whether `name` is a supported custom function parameter or result type:
/// one of `string`, `numeric`, `bool`, `datetime`, optionally followed by `[]`.
/// Lists of lists (`[][]`) are rejected.
pub fn is_function_type(name: &str) -> bool {
    let scalar = name.strip_suffix("[]").unwrap_or(name);
    if name.ends_with("[]") && scalar.ends_with("[]") {
        return false;
    }
    matches!(
        scalar,
        FUNCTION_TYPE_STRING
            | FUNCTION_TYPE_NUMERIC
            | FUNCTION_TYPE_BOOL
            | FUNCTION_TYPE_DATETIME
    )
}

impl Function {
    /// Checks the optional type declarations of a custom function.
    /// Empty `params` or empty `result` declares nothing and is valid.
    pub fn validate_type_declarations(&self) -> Result<()> {
        for (i, param) in self.params.iter().enumerate() {
            if !is_function_type(param) {
                return Err(SpeedleError::new(
                    ErrorCode::InvalidRequest,
                    format!("params[{i}] {param:?} is not a supported type"),
                ));
            }
        }
        if !self.result.is_empty() && !is_function_type(&self.result) {
            return Err(SpeedleError::new(
                ErrorCode::InvalidRequest,
                format!("result {:?} is not a supported type", self.result),
            ));
        }
        Ok(())
    }
}
