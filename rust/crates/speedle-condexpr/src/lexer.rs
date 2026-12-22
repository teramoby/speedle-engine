use crate::{
    time, ComplexityError, CondExprError as Error, ExpressionToken as Token, Functions,
    OperatorSymbol as Op, TokenKind as Kind, MAX_EXPRESSION_NESTING, MAX_EXPRESSION_TOKENS,
};
use once_cell::sync::Lazy;
use regex::Regex;
use Kind::*;

// Rust's is_alphabetic/is_numeric include more categories than Go Letter/Nd.
fn category(c: char, re: &Regex) -> bool {
    re.is_match(c.encode_utf8(&mut [0; 4]))
}
pub(crate) fn letter(c: char) -> bool {
    static LETTER: Lazy<Regex> = Lazy::new(|| Regex::new(r"\p{L}").unwrap());
    c.is_ascii_alphabetic() || (!c.is_ascii() && category(c, &LETTER))
}
fn digit(c: char) -> bool {
    static DIGIT: Lazy<Regex> = Lazy::new(|| Regex::new(r"\p{Nd}").unwrap());
    c.is_ascii_digit() || (!c.is_ascii() && category(c, &DIGIT))
}
pub(crate) fn numeric(c: char) -> bool {
    digit(c) || c == '.'
}
pub(crate) fn ident(c: char) -> bool {
    letter(c) || numeric(c) || c == '_'
}
pub(crate) fn quote(c: char) -> bool {
    matches!(c, '\'' | '"')
}

pub(crate) struct Scanner {
    chars: Vec<char>,
    pub pos: usize,
}
impl Scanner {
    pub fn new(s: &str) -> Self {
        Self {
            chars: s.chars().collect(),
            pos: 0,
        }
    }
    pub fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    pub fn spaces(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.pos += 1;
        }
    }
    // The call-site pre-scan only recognizes plain names. Escaped calls
    // are resolved by the bounded retry in condition::check.
    pub fn plain_name(&mut self) -> std::string::String {
        let start = self.pos;
        while self.peek().is_some_and(ident) {
            self.pos += 1;
        }
        self.chars[start..self.pos].iter().collect()
    }

    // The delimiter stays in the stream. The boolean reports a trailing
    // unpaired escape so names() can still recover a partial identifier.
    pub fn read(&mut self, accept: impl Fn(char) -> bool) -> (std::string::String, bool) {
        let mut text = std::string::String::new();
        while let Some(c) = self.peek() {
            if c == '\\' {
                self.pos += 1;
                let Some(next) = self.peek() else {
                    return (text, true);
                };
                text.push(next);
            } else if accept(c) {
                text.push(c)
            } else {
                break;
            }
            self.pos += 1;
        }
        (text, false)
    }
    fn take(
        &mut self,
        start: usize,
        accept: impl Fn(char) -> bool,
    ) -> Result<std::string::String, Error> {
        let (s, incomplete) = self.read(accept);
        if incomplete {
            return Err(Error::at(start, "Unexpected end of escape sequence"));
        }
        Ok(s)
    }
    fn token(&mut self, prev: Kind, funcs: &Functions) -> Result<Token, Error> {
        let start = self.pos;
        let c = self.chars[start];
        let mut date = None;
        let (kind, value) = if numeric(c) {
            let x = if c == '0'
                && self.chars.get(start + 1) == Some(&'x')
                && start + 2 < self.chars.len()
            {
                self.pos += 2;
                self.spaces();
                let s = self.take(start, |ch| digit(ch) || ch.is_ascii_hexdigit())?;
                u64::from_str_radix(&s, 16).map_err(|_| {
                    Error::at(
                        start,
                        format!("Unable to parse hex value '{s}' to uint64\n"),
                    )
                })? as f64
            } else {
                let s = self.take(start, numeric)?;
                s.parse::<f64>()
                    .ok()
                    .filter(|x| x.is_finite())
                    .ok_or_else(|| {
                        Error::at(
                            start,
                            format!("Unable to parse numeric value '{s}' to float64\n"),
                        )
                    })?
            };
            (Numeric, x.into())
        } else if quote(c) || c == '[' {
            self.pos += 1;
            let bracket = c == '[';
            let s = self.take(start, |x| if bracket { x != ']' } else { !quote(x) })?;
            if self.peek().is_none() {
                return Err(Error::at(
                    start,
                    if bracket {
                        "Unclosed parameter bracket"
                    } else {
                        "Unclosed string literal"
                    },
                ));
            }
            self.pos += 1;
            if bracket {
                (Variable, s.into())
            } else if let Some(stamp) = time::parse(&s) {
                date = Some(stamp);
                (Time, stamp.into())
            } else {
                (String, s.into())
            }
        } else if letter(c) {
            let name = self.take(start, ident)?;
            if name.contains('.') {
                if name.ends_with('.') || name.contains("..") {
                    return Err(Error::at(
                        start,
                        format!("Hanging accessor on token '{name}'"),
                    ));
                }
                (Accessor, name.into())
            } else if funcs.contains_key(&name) {
                (Function, name.into())
            } else {
                match name.as_str() {
                    "true" | "false" => (Boolean, (name == "true").into()),
                    "in" | "IN" => (Comparator, "in".into()),
                    _ => (Variable, name.into()),
                }
            }
        } else if matches!(c, ',' | '(' | ')') {
            self.pos += 1;
            (
                match c {
                    ',' => Separator,
                    '(' => Clause,
                    _ => ClauseClose,
                },
                c.to_string().into(),
            )
        } else {
            let s = self.take(start, |x| {
                !x.is_whitespace()
                    && !letter(x)
                    && !digit(x)
                    && !quote(x)
                    && !matches!(x, '(' | ')' | '[' | ']')
            })?;
            let op = Op::parse(&s, allowed(prev, Prefix))
                .ok_or_else(|| Error::at(start, format!("Invalid token: '{s}'")))?;
            (op.kind(), op.as_str().into())
        };
        Ok(Token {
            kind,
            value,
            position: start,
            date,
        })
    }
}

fn terminal(k: Kind) -> bool {
    matches!(
        k,
        Numeric | Boolean | String | Pattern | Time | Variable | Accessor | ClauseClose
    )
}
fn allowed(prev: Kind, next: Kind) -> bool {
    let operand = matches!(
        next,
        Prefix | Numeric | Boolean | Variable | Function | Accessor | String | Time | Clause
    );
    match prev {
        Unknown | Separator => operand,
        Clause | LogicalOp | Comparator => operand || next == ClauseClose,
        Modifier => (operand && next != Time) || next == ClauseClose,
        Prefix => matches!(
            next,
            Numeric | Boolean | Variable | Function | Accessor | Clause | ClauseClose
        ),
        Ternary => operand || next == Separator,
        Function => next == Clause,
        _ => {
            matches!(
                next,
                Modifier | Comparator | LogicalOp | ClauseClose | Separator
            ) || (next == Ternary && !matches!(prev, Time | Pattern))
                || (prev == Accessor && next == Clause)
                || (prev == ClauseClose
                    && matches!(next, Numeric | Boolean | Variable | String | Time | Clause))
        }
    }
}

fn describe(t: &Token) -> std::string::String {
    let value = match t.kind {
        Clause => "40".into(),
        ClauseClose => "41".into(),
        Accessor => format!("[{}]", t.text().replace('.', " ")),
        _ => t.value.to_string(),
    };
    format!("{} [{value}]", t.kind)
}
pub(crate) fn transition(prev: Option<&Token>, next: &Token) -> Error {
    let from = prev
        .map(describe)
        .unwrap_or_else(|| "UNKNOWN [<nil>]".into());
    Error::at(
        next.position,
        format!(
            "Cannot transition token types from {from} to {}",
            describe(next)
        ),
    )
}

pub(crate) fn lex(s: &str, funcs: &Functions) -> Result<Vec<Token>, Error> {
    let mut scan = Scanner::new(s);
    let mut tokens = Vec::new();
    let mut prev = Unknown;
    let mut open = Vec::new();
    let mut extra = None;
    loop {
        scan.spaces();
        if scan.peek().is_none() {
            break;
        }
        let token = scan.token(prev, funcs)?;
        if tokens.len() >= MAX_EXPRESSION_TOKENS {
            return Err(ComplexityError {
                limit: "token count",
                maximum: MAX_EXPRESSION_TOKENS,
            }
            .into());
        }
        match token.kind {
            Clause => {
                open.push(token.position);
                if open.len() > MAX_EXPRESSION_NESTING {
                    return Err(ComplexityError {
                        limit: "nesting depth",
                        maximum: MAX_EXPRESSION_NESTING,
                    }
                    .into());
                }
            }
            ClauseClose if open.pop().is_none() => {
                extra.get_or_insert(token.position);
            }
            _ => {}
        }
        prev = token.kind;
        tokens.push(token);
    }
    if let Some(pos) = extra.or_else(|| open.pop()) {
        return Err(Error::at(pos, "Unbalanced parenthesis"));
    }
    let mut last: Option<&Token> = None;
    for t in &tokens {
        let kind = last.map_or(Unknown, |p| p.kind);
        if !allowed(kind, t.kind) {
            if let Some(p) = last.filter(|p| p.kind == Variable && t.kind == Clause) {
                return Err(Error::at(
                    p.position,
                    format!("Undefined function {}", p.value),
                ));
            }
            return Err(transition(last, t));
        }
        last = Some(t);
    }
    if !terminal(prev) {
        return Err(Error::at(scan.pos, "Unexpected end of expression"));
    }
    Ok(tokens)
}
