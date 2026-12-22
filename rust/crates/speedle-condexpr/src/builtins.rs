//! Case-sensitive Speedle built-ins. All usage and domain errors are SPDL-2003.
use crate::{CondExprError, ExpressionFunction, Value};
use speedle_api::{ErrorCode, SpeedleError};
use std::{
    collections::{HashMap, HashSet},
    mem::discriminant,
    sync::Arc,
};

type Output = Result<Value, CondExprError>;

fn error(reason: &str) -> CondExprError {
    SpeedleError::new(ErrorCode::BuiltInFuncError, reason).into()
}

fn finite(v: &Value, usage: &str) -> Result<f64, CondExprError> {
    v.as_f64()
        .filter(|x| x.is_finite())
        .ok_or_else(|| error(usage))
}

/// Square root of one finite, nonnegative number.
pub fn sqrt(args: &[Value]) -> Output {
    const USAGE: &str = "Usage: Sqrt(x)";
    if let [v] = args {
        let n = finite(v, USAGE)?;
        if n >= 0.0 {
            return Ok(n.sqrt().into());
        }
    }
    Err(error(USAGE))
}

fn extreme(args: &[Value], maximum: bool, usage: &str) -> Output {
    let (first, rest) = args.split_first().ok_or_else(|| error(usage))?;
    let mut best = finite(first, usage)?;
    for v in rest {
        let x = finite(v, usage)?;
        // total_cmp orders signed zeros like math.Min and math.Max.
        if x.total_cmp(&best).is_gt() == maximum {
            best = x;
        }
    }
    Ok(best.into())
}
/// Largest of one or more finite numbers.
pub fn max(args: &[Value]) -> Output {
    extreme(args, true, "Usage: Max(x1, x2, ...), xi must be numeric")
}
/// Smallest of one or more finite numbers.
pub fn min(args: &[Value]) -> Output {
    extreme(args, false, "Usage: Min(x1, x2, ...), xi must be numeric")
}

fn total(args: &[Value], scale: f64, usage: &str) -> Result<f64, CondExprError> {
    let mut result = 0.0;
    for v in args {
        result += finite(v, usage)? / scale;
    }
    Ok(result)
}
/// Sum in argument order. Reject overflow.
pub fn sum(args: &[Value]) -> Output {
    let n = total(args, 1.0, "Usage: Sum(x1, x2, ...), xi must be numeric")?;
    if n.is_finite() {
        Ok(n.into())
    } else {
        Err(error("Sum result is not finite"))
    }
}
/// Mean, retrying with scaled terms only if the ordinary sum overflows.
pub fn avg(args: &[Value]) -> Output {
    const USAGE: &str = "Usage: Avg(x1, x2, ...), xi must be finite numeric";
    if args.is_empty() {
        return Ok(0.0.into());
    }
    let len = args.len() as f64;
    let sum = total(args, 1.0, USAGE)?;
    let result = if sum.is_finite() {
        sum / len
    } else {
        total(args, len, USAGE)?
    };
    if result.is_finite() {
        Ok(result.into())
    } else {
        Err(error("Avg result is not finite"))
    }
}

// Integral doubles in range convert to i128 exactly (including both
// zeros). All remaining finite doubles have unique IEEE encodings and
// cannot equal an input integer, so no rounding or epsilon is needed.
#[derive(PartialEq, Eq, Hash)]
enum Number {
    Integer(i128),
    Bits(u64),
}
#[derive(PartialEq, Eq, Hash)]
enum Key<'a> {
    Text(&'a str),
    Flag(bool),
    Number(Number),
}

const SET_USAGE: &str = "Usage: IsSubSet(S1, S2) - homogeneous scalar sets required";
fn key(v: &Value) -> Result<Key<'_>, CondExprError> {
    Ok(match v {
        Value::String(s) => Key::Text(s),
        Value::Bool(b) => Key::Flag(*b),
        Value::Integer(n) => Key::Number(Number::Integer(*n)),
        Value::Numeric(x) | Value::Time(x) if x.is_finite() => {
            if x.fract() == 0.0 && *x >= i128::MIN as f64 && *x < -(i128::MIN as f64) {
                Key::Number(Number::Integer(*x as i128))
            } else {
                Key::Number(Number::Bits(x.to_bits()))
            }
        }
        _ => return Err(error(SET_USAGE)),
    })
}

/// Tests nonempty homogeneous scalar sets. The first argument can be
/// flattened by the expression comma operator. Direct empty sets return false.
/// In expression syntax, an empty first slice flattens to zero arguments
/// and the remaining single argument fails the arity check, as in Go.
pub fn is_sub_set(args: &[Value]) -> Output {
    let [head @ .., Value::Array(right)] = args else {
        return Err(error(SET_USAGE));
    };
    let left = match head {
        [] => return Err(error(SET_USAGE)),
        [Value::Array(a)] => a.as_slice(),
        values => values,
    };
    let mut kind = None;
    let mut set = HashSet::with_capacity(right.len());
    let mut matches = !left.is_empty() && !right.is_empty();
    for (index, v) in right.iter().chain(left).enumerate() {
        let k = key(v)?;
        let tag = discriminant(&k);
        if *kind.get_or_insert(tag) != tag {
            return Err(error(SET_USAGE));
        }
        if index < right.len() {
            set.insert(k);
        } else {
            matches &= set.contains(&k);
        }
    }
    Ok(matches.into())
}

/// The six built-ins, ready to extend with host callbacks.
pub fn builtin_functions() -> HashMap<String, ExpressionFunction> {
    type Builtin = fn(&[Value]) -> Output;
    let entries: [(&str, Builtin); 6] = [
        ("Sqrt", sqrt),
        ("Max", max),
        ("Min", min),
        ("Sum", sum),
        ("Avg", avg),
        ("IsSubSet", is_sub_set),
    ];
    entries
        .into_iter()
        .map(|(name, f)| (name.to_owned(), Arc::new(f) as ExpressionFunction))
        .collect()
}
