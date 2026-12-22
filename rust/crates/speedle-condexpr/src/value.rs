//! Values and adapters for expression attributes.
use crate::CondExprError;
use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    hash::BuildHasher,
};

/// Numbers and times compare as Unix-second f64s. Integer retains input bits
/// that would be lost in f64 for set membership and JSON round trips.
/// Objects allow map-backed field access without host reflection.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(from = "Json", into = "Json")]
pub enum Value {
    Numeric(f64),
    Bool(bool),
    String(String),
    Time(f64),
    Array(Vec<Value>),
    #[default]
    Nil,
    Integer(i128),
    Object(BTreeMap<String, Value>),
}

impl Value {
    /// Numeric view used by arithmetic, including TIME literals.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Numeric(v) | Self::Time(v) => Some(*v),
            Self::Integer(n) => Some(*n as f64),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        if let Self::Bool(b) = self {
            Some(*b)
        } else {
            None
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        if let Self::String(s) = self {
            Some(s)
        } else {
            None
        }
    }
    fn integer(n: i128) -> Self {
        let x = n as f64;
        if x as i128 == n {
            Self::Numeric(x)
        } else {
            Self::Integer(n)
        }
    }
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::String(a), Self::String(b)) => a == b,
            (Self::Array(a), Self::Array(b)) => a == b,
            (Self::Object(a), Self::Object(b)) => a == b,
            (Self::Nil, Self::Nil) => true,
            (Self::Integer(a), Self::Integer(b)) => a == b,
            (Self::Integer(n), x) | (x, Self::Integer(n)) => x.as_f64().is_some_and(|v| {
                v.fract() == 0.0 && v < -(i128::MIN as f64) && v as i128 == *n && v == *n as f64
            }),
            _ => matches!((self.as_f64(),other.as_f64()), (Some(a),Some(b)) if a==b),
        }
    }
}

// Go's %g uses scientific notation outside [-4, 6) decimal exponents.
fn number(f: &mut fmt::Formatter<'_>, x: f64) -> fmt::Result {
    if x.is_infinite() {
        return f.write_str(if x.is_sign_negative() { "-Inf" } else { "+Inf" });
    }
    if x.is_finite() && x != 0.0 && !(0.0001..1e6).contains(&x.abs()) {
        let s = format!("{x:e}");
        let (mantissa, exp) = s.split_once('e').expect("scientific format");
        return write!(
            f,
            "{mantissa}e{:+03}",
            exp.parse::<i32>().expect("decimal exponent")
        );
    }
    write!(f, "{x}")
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nil => f.write_str("<nil>"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::String(s) => f.write_str(s),
            Self::Numeric(x) | Self::Time(x) => number(f, *x),
            Self::Integer(i) => write!(f, "{i}"),
            Self::Array(a) => {
                f.write_str("[")?;
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        f.write_str(" ")?;
                    }
                    write!(f, "{v}")?;
                }
                f.write_str("]")
            }
            Self::Object(m) => {
                f.write_str("map[")?;
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        f.write_str(" ")?;
                    }
                    write!(f, "{k}:{v}")?;
                }
                f.write_str("]")
            }
        }
    }
}

macro_rules! scalar {
    ($ty:ty, $variant:ident) => {
        impl From<$ty> for Value {
            fn from(v: $ty) -> Self {
                Self::$variant(v)
            }
        }
        impl TryFrom<Value> for $ty {
            type Error = Value;
            fn try_from(v: Value) -> Result<Self, Value> {
                if let Value::$variant(x) = v {
                    Ok(x)
                } else {
                    Err(v)
                }
            }
        }
    };
}
scalar!(bool, Bool);
scalar!(String, String);
scalar!(Vec<Value>, Array);
scalar!(BTreeMap<String, Value>, Object);

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Self::String(s.to_owned())
    }
}
impl<'a> TryFrom<&'a Value> for &'a str {
    type Error = &'a Value;
    fn try_from(v: &'a Value) -> Result<Self, Self::Error> {
        v.as_str().ok_or(v)
    }
}
impl From<f64> for Value {
    fn from(x: f64) -> Self {
        Self::Numeric(x)
    }
}
impl TryFrom<Value> for f64 {
    type Error = Value;
    fn try_from(v: Value) -> Result<Self, Value> {
        v.as_f64().ok_or(v)
    }
}
macro_rules! integers {
    ($($ty:ty),*) => {$(
        impl From<$ty> for Value {
            fn from(n: $ty) -> Self {
                Self::integer(i128::from(n))
            }
        }
        impl TryFrom<Value> for $ty {
            type Error = Value;
            fn try_from(v: Value) -> Result<Self, Value> {
                let n = match v {
                    Value::Integer(n) => n,
                    Value::Numeric(x) | Value::Time(x) if x.fract() == 0.0 => x as i128,
                    _ => return Err(v)
                };
                Self::try_from(n).map_err(|_| v)
            }
        }
    )*}
}
integers!(i32, u32, i64, u64);

impl<T: TimeZone> From<DateTime<T>> for Value {
    fn from(t: DateTime<T>) -> Self {
        Self::Time(t.timestamp() as f64)
    }
}
impl TryFrom<Value> for DateTime<Utc> {
    type Error = Value;
    fn try_from(v: Value) -> Result<Self, Value> {
        let seconds = i64::try_from(v)?;
        Self::from_timestamp(seconds, 0).ok_or(Value::Time(seconds as f64))
    }
}

impl From<Json> for Value {
    fn from(v: Json) -> Self {
        match v {
            Json::Null => Self::Nil,
            Json::Bool(b) => b.into(),
            Json::String(s) => s.into(),
            Json::Number(n) => {
                if let Some(i) = n.as_i64() {
                    i.into()
                } else if let Some(u) = n.as_u64() {
                    u.into()
                } else {
                    Self::Numeric(n.as_f64().expect("JSON number"))
                }
            }
            Json::Array(a) => Self::Array(a.into_iter().map(Self::from).collect()),
            Json::Object(m) => Self::Object(m.into_iter().map(|(k, v)| (k, v.into())).collect()),
        }
    }
}
impl From<&Json> for Value {
    fn from(v: &Json) -> Self {
        v.clone().into()
    }
}
impl From<Value> for Json {
    fn from(v: Value) -> Self {
        match v {
            Value::Nil => Self::Null,
            Value::Bool(b) => b.into(),
            Value::String(s) => s.into(),
            Value::Time(x) | Value::Numeric(x) => x.into(),
            Value::Integer(n) => serde_json::Number::from_i128(n).map_or(Self::Null, Self::Number),
            Value::Array(a) => Self::Array(a.into_iter().map(Self::from).collect()),
            Value::Object(m) => Self::Object(m.into_iter().map(|(k, v)| (k, v.into())).collect()),
        }
    }
}

/// Attribute source. A missing attribute is an error, distinct from a present null.
pub trait Parameters {
    fn get(&self, name: &str) -> Result<Value, CondExprError>;
}

/// Default owned parameter store. Both HashMap and BTreeMap accept Value
/// or serde_json::Value entries. A full key wins over nested traversal.
/// Use Parameters::get(&map, name) for dotted lookup outside evaluation.
pub type MapParameters = HashMap<String, Value>;

fn missing(name: &str) -> CondExprError {
    CondExprError::Evaluation(format!("No parameter '{name}' found."))
}

trait Field: Clone + Into<Value> {
    fn field(&self, key: &str) -> Option<&Self>;
}
impl Field for Value {
    fn field(&self, key: &str) -> Option<&Self> {
        if let Self::Object(m) = self {
            m.get(key)
        } else {
            None
        }
    }
}
impl Field for Json {
    fn field(&self, key: &str) -> Option<&Self> {
        self.get(key)
    }
}

fn lookup<'a, T: Field + 'a>(
    name: &str,
    get: impl Fn(&str) -> Option<&'a T>,
) -> Result<Value, CondExprError> {
    if let Some(v) = get(name) {
        return Ok(v.clone().into());
    }
    if !name.contains('.') {
        return Err(missing(name));
    }
    let mut path = name.split('.');
    let mut value = get(path.next().unwrap_or_default());
    for part in path {
        value = value.and_then(|v| v.field(part));
    }
    value.cloned().map(Into::into).ok_or_else(|| missing(name))
}

impl<T: Field, S: BuildHasher> Parameters for HashMap<String, T, S> {
    fn get(&self, name: &str) -> Result<Value, CondExprError> {
        lookup(name, |s| self.get(s))
    }
}
impl<T: Field> Parameters for BTreeMap<String, T> {
    fn get(&self, name: &str) -> Result<Value, CondExprError> {
        lookup(name, |s| self.get(s))
    }
}
impl Parameters for Json {
    fn get(&self, name: &str) -> Result<Value, CondExprError> {
        lookup(name, |s| self.get(s))
    }
}
impl Parameters for Value {
    fn get(&self, name: &str) -> Result<Value, CondExprError> {
        lookup(name, |s| self.field(s))
    }
}
impl Parameters for () {
    fn get(&self, name: &str) -> Result<Value, CondExprError> {
        Err(missing(name))
    }
}

/// Like Go, coerce scalar integer attributes to doubles, leaving slice
/// elements intact for callbacks that need exact integer comparisons.
#[derive(Clone, Copy)]
pub struct SanitizedParameters<'a>(pub &'a dyn Parameters);
impl<'a> SanitizedParameters<'a> {
    pub fn new(params: &'a dyn Parameters) -> Self {
        Self(params)
    }
}
impl Parameters for SanitizedParameters<'_> {
    fn get(&self, name: &str) -> Result<Value, CondExprError> {
        match self.0.get(name)? {
            Value::Integer(n) => Ok(Value::Numeric(n as f64)),
            value => Ok(value),
        }
    }
}
