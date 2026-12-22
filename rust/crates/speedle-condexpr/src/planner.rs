//! Shunting-yard compiler. Emit a flat program so evaluation, cloning and
//! destruction are stack-safe even for a full-length chain of operators.
use crate::{
    eval::pattern, lexer, CondExprError as Error, ExpressionFunction, ExpressionToken, Functions,
    OperatorSymbol as Op, TokenKind as Kind, Value,
};
use regex::Regex;
use std::sync::Arc;

#[derive(Clone)]
pub(crate) enum Stage {
    Push(Value),
    Load(Arc<str>),
    Call(ExpressionFunction),
    UnknownMethod(String),
    Match(Op, Arc<Regex>),
    Branch(Op, usize),
    Apply(Op),
}

enum Pending {
    Open(Option<Stage>),
    Operator(Op, Option<usize>),
}
impl Pending {
    fn finish(self, code: &mut Vec<Stage>) {
        match self {
            Self::Open(Some(call)) => code.push(call),
            Self::Open(None) => {}
            Self::Operator(op, branch) => {
                code.push(Stage::Apply(op));
                if let Some(at) = branch {
                    code[at] = Stage::Branch(op, code.len());
                }
            }
        }
    }
}

pub(crate) fn compile(
    tokens: &mut [ExpressionToken],
    functions: &Functions,
) -> Result<Vec<Stage>, Error> {
    use Kind::*;
    let mut code = Vec::with_capacity(tokens.len());
    let mut pending = Vec::new();
    let mut names = std::collections::HashMap::new();
    let mut i = 0;
    while i < tokens.len() {
        let token = &tokens[i];
        let prev = i.checked_sub(1).map(|j| &tokens[j]);
        let kind = token.kind;
        let next = tokens.get(i + 1);
        // The historical transition table also admits adjacent operands
        // after ')'. Never silently ignore an unconsumed suffix.
        if prev.is_some_and(|t| t.kind == ClauseClose)
            && token.operator().is_none()
            && kind != ClauseClose
        {
            return Err(lexer::transition(prev, token));
        }
        match kind {
            Function => {}
            Accessor if next.is_some_and(|t| t.kind == Clause) => {}
            Clause => {
                let call = prev
                    .filter(|t| matches!(t.kind, Function | Accessor))
                    .map(|t| {
                        functions.get(t.text()).map_or_else(
                            || Stage::UnknownMethod(t.text().to_owned()),
                            |f| Stage::Call(f.clone()),
                        )
                    });
                pending.push(Pending::Open(call));
            }
            ClauseClose => {
                let before = prev.expect("balanced parentheses");
                if before.kind == Clause {
                    code.push(Stage::Push(Value::Nil));
                } else if before.operator().is_some() {
                    return Err(lexer::transition(prev, token));
                }
                while let Some(item) = pending.pop() {
                    let open = matches!(item, Pending::Open(_));
                    item.finish(&mut code);
                    if open {
                        break;
                    }
                }
            }
            Variable | Accessor => {
                let name = names
                    .entry(token.text().to_owned())
                    .or_insert_with(|| Arc::<str>::from(token.text()));
                code.push(Stage::Load(name.clone()));
            }
            Numeric | Boolean | Time | String | Pattern => {
                code.push(Stage::Push(token.value.clone()))
            }
            _ => {
                if kind == Separator && prev.is_some_and(|t| t.kind == Ternary) {
                    return Err(lexer::transition(prev, token));
                }
                let op = token.operator().expect("validated operator");
                // All binary levels associate to the left, including ** and ?:.
                while matches!(
                    pending.last(),
                    Some(Pending::Operator(top, _)) if top.precedence() >= op.precedence()
                ) {
                    pending.pop().unwrap().finish(&mut code);
                }
                if matches!(op, Op::Req | Op::Nreq) && next.is_some_and(|t| t.kind == String) {
                    // A tighter operator (e.g. 'prefix' + suffix) makes the
                    // complete RHS dynamic. Do not match a partial pattern.
                    let compound = tokens
                        .get(i + 2)
                        .and_then(ExpressionToken::operator)
                        .is_some_and(|right| right.precedence() > op.precedence());
                    let rhs = &mut tokens[i + 1];
                    let compiled = pattern(rhs.text()).map_err(Error::Evaluation)?;
                    rhs.kind = Pattern;
                    if !compound {
                        code.push(Stage::Match(op, Arc::new(compiled)));
                        i += 2;
                        continue;
                    }
                }
                let branch = if matches!(
                    op,
                    Op::And | Op::Or | Op::Coalesce | Op::TernaryTrue | Op::TernaryFalse
                ) {
                    let at = code.len();
                    code.push(Stage::Branch(op, 0));
                    Some(at)
                } else {
                    None
                };
                pending.push(Pending::Operator(op, branch));
            }
        }
        i += 1;
    }
    while let Some(item) = pending.pop() {
        item.finish(&mut code);
    }
    Ok(code)
}
