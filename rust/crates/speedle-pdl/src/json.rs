//! Strict store decoding. PMS serde types deliberately accept unknown fields
//! for ordinary loading. The offline checker needs the original field order,
//! spelling and byte offsets before converting to those types.

use serde::de::IgnoredAny;
use serde_json::{Deserializer, Value};
use std::fmt::Write;

type Result<T> = std::result::Result<T, (usize, String)>;

pub(crate) fn decode(data: &[u8]) -> Result<Value> {
    // Validate syntax before checking types, as encoding/json.Decoder does.
    // IgnoredAny validates without building a second document tree.
    let mut stream = Deserializer::from_slice(data).into_iter::<IgnoredAny>();
    stream
        .next()
        .ok_or_else(|| (0, "EOF".into()))?
        .map_err(|err| syntax(data, 0, err))?;
    let end = stream.byte_offset();
    let mut input = Input {
        data: &data[..end],
        pos: 0,
    };
    let value = input.value(STORE, "", "")?;
    let extra = end + whitespace(&data[end..]);
    if let Some(result) = stream.next() {
        result.map_err(|err| syntax(data, end, err))?;
        return Err((extra, "unexpected data after the policy store".into()));
    }
    Ok(value)
}

fn whitespace(data: &[u8]) -> usize {
    data.iter()
        .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .count()
}

// Go's %q uses two-digit hex escapes for ASCII control bytes and a
// different set of short escapes from Rust Debug.
pub(crate) fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0b' => out.push_str("\\v"),
            '\x0c' => out.push_str("\\f"),
            '\n' | '\r' | '\t' | '\\' | '"' => out.extend(c.escape_default()),
            '\x00'..='\x1f' | '\x7f' => write!(out, "\\x{:02x}", c as u32).unwrap(),
            c if c != ' '
                && (c.is_control()
                    || c.is_whitespace()
                    || c.escape_debug().next() == Some('\\') && c != '\'') =>
            {
                if c as u32 <= 0xffff {
                    write!(out, "\\u{:04x}", c as u32).unwrap();
                } else {
                    write!(out, "\\U{:08x}", c as u32).unwrap();
                }
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn syntax(data: &[u8], start: usize, err: serde_json::Error) -> (usize, String) {
    if err.is_eof() {
        return (start, "unexpected EOF".into());
    }
    let line_start = data
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'\n')
        .take(err.line().saturating_sub(1))
        .last()
        .map_or(0, |(i, _)| i + 1);
    let mut offset = (line_start + err.column())
        .saturating_sub(1)
        .min(data.len());
    let reason = err.to_string();
    let before = &data[..offset];
    let context = match reason.split(" at line ").next().unwrap_or_default() {
        "key must be a string" => "looking for beginning of object key string",
        "expected `:`" => "after object key",
        "expected `,` or `}`" => "after object key:value pair",
        "expected `,` or `]`" => "after array element",
        "expected ident" => {
            let mut detail = String::new();
            for literal in ["true", "false", "null"] {
                for n in 1..literal.len() {
                    if before.ends_with(&literal.as_bytes()[..n]) {
                        detail = format!(
                            "in literal {literal} (expecting '{}')",
                            literal.as_bytes()[n] as char
                        );
                    }
                }
            }
            return invalid(data, offset, &detail, start);
        }
        "invalid number" => match before.last() {
            Some(b'.') => "after decimal point in numeric literal",
            Some(b'e' | b'E' | b'+') => "in exponent of numeric literal",
            Some(b'-') if before.ends_with(b"e-") || before.ends_with(b"E-") => {
                "in exponent of numeric literal"
            }
            _ => "in numeric literal",
        },
        "invalid escape" if offset >= 5 && &before[offset - 5..offset - 3] == b"\\u" => {
            // serde_json consumes all four hex digits before reporting an error.
            offset = (offset - 3..data.len().min(offset + 1))
                .find(|&i| !data[i].is_ascii_hexdigit())
                .unwrap_or(offset);
            "in \\u hexadecimal character escape"
        }
        "invalid escape" => "in string escape code",
        s if s.starts_with("control character") => {
            offset += 1;
            "in string literal"
        }
        _ => "looking for beginning of value",
    };
    invalid(data, offset, context, start)
}

fn invalid(data: &[u8], offset: usize, context: &str, start: usize) -> (usize, String) {
    let Some(&byte) = data.get(offset) else {
        return (start, "unexpected EOF".into());
    };
    let character = match byte {
        b'\'' => "\\'".into(),
        b'"' => "\"".into(),
        _ => {
            let s = quoted(&char::from(byte).to_string());
            s[1..s.len() - 1].to_owned()
        }
    };
    (offset, format!("invalid character '{character}' {context}"))
}

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Bool,
    Integer,
    Metadata,
    List(&'static Kind),
    Object(&'static str, &'static [(&'static str, Kind)]),
}

use Kind::*;

const STRINGS: Kind = List(&Text);
const PERMISSION: Kind = Object(
    "Permission",
    &[
        ("resource", Text),
        ("resourceExpression", Text),
        ("actions", STRINGS),
    ],
);
const POLICY: Kind = Object(
    "Policy",
    &[
        ("id", Text),
        ("name", Text),
        ("effect", Text),
        ("permissions", List(&PERMISSION)),
        ("principals", List(&STRINGS)),
        ("condition", Text),
        ("metadata", Metadata),
    ],
);
const ROLE_POLICY: Kind = Object(
    "RolePolicy",
    &[
        ("id", Text),
        ("name", Text),
        ("effect", Text),
        ("roles", STRINGS),
        ("principals", STRINGS),
        ("resources", STRINGS),
        ("resourceExpressions", STRINGS),
        ("condition", Text),
        ("metadata", Metadata),
    ],
);
const SERVICE: Kind = Object(
    "Service",
    &[
        ("name", Text),
        ("type", Text),
        ("policies", List(&POLICY)),
        ("rolePolicies", List(&ROLE_POLICY)),
        ("metadata", Metadata),
    ],
);
const FUNCTION: Kind = Object(
    "Function",
    &[
        ("name", Text),
        ("description", Text),
        ("funcURL", Text),
        ("localFuncURL", Text),
        ("ca", Text),
        ("resultCachable", Bool),
        ("resultTTL", Integer),
        ("params", STRINGS),
        ("result", Text),
        ("metadata", Metadata),
    ],
);
const STORE: Kind = Object(
    "PolicyStore",
    &[("services", List(&SERVICE)), ("functions", List(&FUNCTION))],
);

impl Kind {
    fn go_type(self) -> String {
        match self {
            Text => "string".into(),
            Bool => "bool".into(),
            Integer => "int64".into(),
            Metadata => "map[string]string".into(),
            List(Object(name, _)) => format!("[]*pms.{name}"),
            List(inner) => format!("[]{}", inner.go_type()),
            Object(name, _) => format!("pms.{name}"),
        }
    }

    fn null(self) -> Value {
        match self {
            // Keep nil entries distinguishable until semantic validation.
            Object("Service" | "Policy" | "RolePolicy", _) => Value::Null,
            Metadata | Object(..) => Value::Object(Default::default()),
            List(_) => Value::Array(Vec::new()),
            Text => Value::String(String::new()),
            Bool => Value::Bool(false),
            Integer => Value::from(0),
        }
    }
}

/// Walk a syntactically valid value, using serde_json for scalar decoding.
/// Recursion is bounded by the fixed PMS schema, independent of input depth.
struct Input<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Input<'_> {
    fn peek(&mut self) -> Option<u8> {
        self.pos += whitespace(&self.data[self.pos..]);
        self.data.get(self.pos).copied()
    }

    fn take(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn scalar<T: serde::de::DeserializeOwned>(&mut self) -> Result<T> {
        let mut stream = Deserializer::from_slice(&self.data[self.pos..]).into_iter::<T>();
        let value = stream
            .next()
            .ok_or_else(|| (self.pos, "unexpected EOF".into()))?
            .map_err(|e| (self.pos, e.to_string()))?;
        self.pos += stream.byte_offset();
        Ok(value)
    }

    fn object(&mut self, kind: Kind, owner: &str, path: &str) -> Result<Value> {
        self.pos += 1;
        let mut fields = serde_json::Map::new();
        while !self.take(b'}') {
            let key: String = self.scalar()?;
            self.take(b':');
            if let Object(name, schema) = kind {
                let Some(&(field, ty)) = schema.iter().find(|(k, _)| k.eq_ignore_ascii_case(&key))
                else {
                    // The Go decoder points at the last occurrence of the quoted key.
                    let quoted = quoted(&key);
                    let offset = self
                        .data
                        .windows(quoted.len())
                        .rposition(|w| w == quoted.as_bytes())
                        .unwrap_or(self.data.len());
                    return Err((offset, format!("json: unknown field {quoted}")));
                };
                let nested = if path.is_empty() {
                    field.into()
                } else {
                    format!("{path}.{field}")
                };
                fields.insert(field.into(), self.value(ty, name, &nested)?);
            } else {
                // Metadata keys are arbitrary and retain their spelling.
                fields.insert(key, self.value(Text, owner, path)?);
            }
            self.take(b',');
        }
        Ok(Value::Object(fields))
    }

    fn value(&mut self, kind: Kind, owner: &str, path: &str) -> Result<Value> {
        let token = self.peek();
        let start = self.pos;
        let actual = match (token, kind) {
            (Some(b'n'), _) => {
                self.pos += 4;
                return Ok(kind.null());
            }
            (Some(b'['), List(inner)) => {
                self.pos += 1;
                let mut items = Vec::new();
                while !self.take(b']') {
                    items.push(self.value(*inner, owner, path)?);
                    self.take(b',');
                }
                return Ok(Value::Array(items));
            }
            (Some(b'{'), Object(..) | Metadata) => return self.object(kind, owner, path),
            (Some(b'['), _) => {
                self.pos += 1;
                "array".into()
            }
            (Some(b'{'), _) => {
                self.pos += 1;
                "object".into()
            }
            (Some(b'"'), Text) | (Some(b't' | b'f'), Bool) => return self.scalar(),
            _ => {
                // Preserve the original number (including exponents and overflow)
                // instead of rounding it through a JSON floating point value.
                self.scalar::<IgnoredAny>()?;
                match token {
                    Some(b'"') => "string".into(),
                    Some(b't' | b'f') => "bool".into(),
                    _ if matches!(kind, Integer) => {
                        let number = String::from_utf8_lossy(&self.data[start..self.pos]);
                        if let Ok(n) = number.parse::<i64>() {
                            return Ok(n.into());
                        }
                        format!("number {number}")
                    }
                    _ => "number".into(),
                }
            }
        };
        let target = if path.is_empty() {
            "Go value".into()
        } else {
            format!("Go struct field {owner}.{path}")
        };
        Err((
            self.pos,
            format!(
                "json: cannot unmarshal {actual} into {target} of type {}",
                kind.go_type()
            ),
        ))
    }
}
