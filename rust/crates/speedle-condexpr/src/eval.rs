use crate::{planner::Stage, CondExprError as Error, OperatorSymbol as Op, Parameters, Value};
use regex::Regex;

type Output = Result<Value, Error>;

// Go's Perl-style classes are ASCII even when matching UTF-8 text.
// Keep Unicode properties and literal UTF-8 enabled elsewhere.
pub(crate) fn pattern(source: &str) -> Result<Regex, String> {
    let mut translated = String::new();
    let mut chars = source.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            translated.push(ch);
            continue;
        }
        match chars.next() {
            Some('d') => translated.push_str("[0-9]"),
            Some('D') => translated.push_str("[^0-9]"),
            Some('w') => translated.push_str("[0-9A-Za-z_]"),
            Some('W') => translated.push_str("[^0-9A-Za-z_]"),
            Some('s') => translated.push_str(r"[\t\n\f\r ]"),
            Some('S') => translated.push_str(r"[^\t\n\f\r ]"),
            Some(c @ ('b' | 'B')) => translated.push_str(&format!("(?-u:\\{c})")),
            Some(c) => {
                translated.push('\\');
                translated.push(c);
            }
            None => translated.push('\\'),
        }
    }
    Regex::new(&translated).map_err(|e| {
        let msg = e.to_string();
        let reason = if msg.contains("unclosed character class") {
            "missing closing ]"
        } else if msg.contains("unclosed group") {
            "missing closing )"
        } else if msg.contains("unopened group") {
            "unexpected )"
        } else if msg.contains("repetition operator missing expression") {
            "missing argument to repetition operator"
        } else if msg.contains("invalid character class range") {
            "invalid character class range"
        } else {
            msg.lines()
                .last()
                .unwrap_or("invalid expression")
                .trim_start_matches("error: ")
        };
        format!("error parsing regexp: {reason}: `{source}`")
    })
}

fn invalid(op: Op, v: &Value, checks: bool) -> Error {
    if !checks {
        return Error::Evaluation(format!("Invalid operand for '{op}'"));
    }
    let label = match op.precedence() {
        2 => "ternary operator",
        3 | 4 => "logical operator",
        5 => "comparator",
        11 => "prefix",
        _ => "modifier",
    };
    let suffix = match op.precedence() {
        2..=4 => ", it is not a bool",
        11 => "",
        _ => ", it is not a number",
    };
    Error::Evaluation(format!(
        "Value '{v}' cannot be used with the {label} '{op}'{suffix}"
    ))
}

fn unary(op: Op, v: Value, checks: bool) -> Output {
    match (op, &v) {
        (Op::Invert, Value::Bool(b)) => Ok((!b).into()),
        (Op::Negate | Op::BitwiseNot, _) => {
            let x = v.as_f64().ok_or_else(|| invalid(op, &v, checks))?;
            Ok(if op == Op::Negate {
                -x
            } else {
                (!(x as i64)) as f64
            }
            .into())
        }
        _ => Err(invalid(op, &v, checks)),
    }
}

fn regex_match(op: Op, value: &Value, re: &Regex, checks: bool) -> Output {
    let s = value.as_str().ok_or_else(|| invalid(op, value, checks))?;
    Ok((re.is_match(s) ^ (op == Op::Nreq)).into())
}

fn binary(op: Op, left: Value, right: Value, checks: bool) -> Output {
    use Op::*;
    let bad = |v: &crate::Value| invalid(op, v, checks);
    match op {
        Separate => {
            let mut a = match left {
                crate::Value::Array(a) => a,
                x => vec![x],
            };
            a.push(right);
            Ok(a.into())
        }
        Eq => Ok((left == right).into()),
        Neq => Ok((left != right).into()),
        Gt | Lt | Gte | Lte => {
            let order = match (left.as_str(), right.as_str()) {
                (Some(a), Some(b)) => Some(a.cmp(b)),
                _ => left
                    .as_f64()
                    .zip(right.as_f64())
                    .ok_or_else(|| bad(&left))
                    .map(|(a, b)| a.partial_cmp(&b))?,
            };
            Ok(order
                .is_some_and(|ord| match op {
                    Gt => ord.is_gt(),
                    Lt => ord.is_lt(),
                    Gte => ord.is_ge(),
                    _ => ord.is_le(),
                })
                .into())
        }
        In => {
            if matches!(
                left,
                crate::Value::Nil | crate::Value::Array(_) | crate::Value::Object(_)
            ) {
                return Err(bad(&left));
            }
            let crate::Value::Array(a) = right else {
                return Err(bad(&right));
            };
            Ok(a.contains(&left).into())
        }
        Req | Nreq => {
            if left.as_str().is_none() {
                return Err(bad(&left));
            }
            let s = right.as_str().ok_or_else(|| bad(&right))?;
            let re = pattern(s).map_err(|e| {
                Error::Evaluation(format!("Unable to compile regexp pattern '{s}': {e}"))
            })?;
            regex_match(op, &left, &re, checks)
        }
        And | Or => {
            let a = left.as_bool().ok_or_else(|| bad(&left))?;
            let b = right.as_bool().ok_or_else(|| bad(&right))?;
            Ok(if op == And { a && b } else { a || b }.into())
        }
        TernaryTrue => {
            if !matches!(left, crate::Value::Bool(true)) {
                return Err(bad(&left));
            }
            Ok(right)
        }
        Coalesce | TernaryFalse => Ok(right),
        Plus if left.as_str().is_some() || right.as_str().is_some() => {
            Ok(format!("{left}{right}").into())
        }
        _ => {
            let a = left.as_f64().ok_or_else(|| bad(&left))?;
            let b = right
                .as_f64()
                .ok_or_else(|| bad(if op == Plus { &left } else { &right }))?;
            let x = match op {
                Plus => a + b,
                Minus => a - b,
                Multiply => a * b,
                Divide => a / b,
                Modulus => a % b,
                Exponent => a.powf(b),
                BitwiseAnd => ((a as i64) & (b as i64)) as f64,
                BitwiseOr => ((a as i64) | (b as i64)) as f64,
                BitwiseXor => ((a as i64) ^ (b as i64)) as f64,
                BitwiseLshift | BitwiseRshift => {
                    let count = b as u64;
                    if count >= 64 {
                        0.0
                    } else if op == BitwiseLshift {
                        ((a as u64) << count) as f64
                    } else {
                        ((a as u64) >> count) as f64
                    }
                }
                _ => unreachable!("only numeric binary operators remain"),
            };
            Ok(x.into())
        }
    }
}

pub(crate) fn run(code: &[Stage], params: &dyn Parameters, checks: bool) -> Output {
    let mut stack = Vec::with_capacity(4);
    let mut pc = 0;
    while pc < code.len() {
        let step = &code[pc];
        pc += 1;
        let value = match step {
            Stage::Push(v) => v.clone(),
            Stage::Load(s) => params.get(s)?,
            Stage::Call(f) => {
                let v = stack.pop().expect("planned argument");
                let args = match &v {
                    Value::Nil => &[][..],
                    Value::Array(a) => a.as_slice(),
                    other => std::slice::from_ref(other),
                };
                f(args)?
            }
            Stage::UnknownMethod(name) => {
                return Err(Error::Evaluation(format!("Undefined function {name}")))
            }
            Stage::Branch(op, target) => {
                let left = stack.last_mut().expect("planned left operand");
                let skip = match op {
                    Op::And => *left == Value::Bool(false),
                    Op::Or => *left == Value::Bool(true),
                    Op::Coalesce | Op::TernaryFalse => *left != Value::Nil,
                    Op::TernaryTrue if *left == Value::Bool(false) => {
                        *left = Value::Nil;
                        true
                    }
                    _ => false,
                };
                if skip {
                    pc = *target
                }
                continue;
            }
            Stage::Match(op, re) => {
                regex_match(*op, &stack.pop().expect("planned subject"), re, checks)?
            }
            Stage::Apply(op) => {
                let right = stack.pop().expect("planned operand");
                if op.precedence() == 11 {
                    unary(*op, right, checks)?
                } else {
                    binary(
                        *op,
                        stack.pop().expect("planned left operand"),
                        right,
                        checks,
                    )?
                }
            }
        };
        stack.push(value);
    }
    debug_assert_eq!(stack.len(), 1);
    Ok(stack.pop().unwrap_or_default())
}
