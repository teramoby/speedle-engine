//! Token metadata and binding strengths (larger numbers bind more tightly).
use crate::Value;
use chrono::{DateTime, FixedOffset};
use std::fmt;

/// Lexical category. Display uses the Go diagnostic spelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenKind {
    Unknown,
    Prefix,
    Numeric,
    Boolean,
    String,
    Pattern,
    Time,
    Variable,
    Function,
    Separator,
    Accessor,
    Comparator,
    LogicalOp,
    Modifier,
    Clause,
    ClauseClose,
    Ternary,
}
impl fmt::Display for TokenKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == Self::ClauseClose {
            return f.write_str("CLAUSE_CLOSE");
        }
        f.write_str(&format!("{self:?}").to_ascii_uppercase())
    }
}

macro_rules! operators {
    ($($op:ident $text:literal $prec:literal),+ $(,)?) => {
        /// Operation in the expression language, including leaf and call stages.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum OperatorSymbol { $($op),+ }

        impl OperatorSymbol {
            /// Binding strength from 1 (comma) to 12 (primary).
            pub fn precedence(self) -> u8 {
                match self { $(Self::$op => $prec),+ }
            }

            /// Source spelling, or the stage name for a primary.
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$op => $text),+ }
            }

            pub(crate) fn parse(s: &str, prefix: bool) -> Option<Self> {
                match s {
                    "-" if prefix => Some(Self::Negate),
                    "!" | "~" if !prefix => None,
                    $($text if $prec < 12 => Some(Self::$op),)+
                    _ => None,
                }
            }
        }
    }
}
operators! {
    Separate "," 1,
    TernaryTrue "?" 2, TernaryFalse ":" 2, Coalesce "??" 2,
    Or "||" 3, And "&&" 4,
    Eq "==" 5, Neq "!=" 5, Gt ">" 5, Lt "<" 5, Gte ">=" 5, Lte "<=" 5,
    Req "=~" 5, Nreq "!~" 5, In "in" 5,
    BitwiseAnd "&" 6, BitwiseOr "|" 6, BitwiseXor "^" 6,
    BitwiseLshift "<<" 7, BitwiseRshift ">>" 7,
    Plus "+" 8, Minus "-" 8,
    Multiply "*" 9, Divide "/" 9, Modulus "%" 9,
    Exponent "**" 10,
    Negate "-" 11, Invert "!" 11, BitwiseNot "~" 11,
    Value "VALUE" 12, Literal "LITERAL" 12, Noop "NOOP" 12, Functional "FUNCTIONAL" 12, Access "ACCESS" 12,
}
impl OperatorSymbol {
    pub(crate) fn kind(self) -> TokenKind {
        use TokenKind::*;
        match self.precedence() {
            1 => Separator,
            2 => Ternary,
            3 | 4 => LogicalOp,
            5 => Comparator,
            11 => Prefix,
            _ => Modifier,
        }
    }
}
impl fmt::Display for OperatorSymbol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A retained token. Names, operators and patterns keep their source text
/// after unescaping. Positions count Unicode characters starting at zero.
#[derive(Clone, Debug, PartialEq)]
pub struct ExpressionToken {
    pub kind: TokenKind,
    pub value: Value,
    pub position: usize,
    pub(crate) date: Option<DateTime<FixedOffset>>,
}
impl ExpressionToken {
    /// Resolve the operator, distinguishing unary negation from subtraction.
    pub fn operator(&self) -> Option<OperatorSymbol> {
        use TokenKind::*;
        match self.kind {
            Prefix | Modifier | LogicalOp | Comparator | Separator | Ternary => {
                OperatorSymbol::parse(self.text(), self.kind == Prefix)
            }
            _ => None,
        }
    }
    pub(crate) fn text(&self) -> &str {
        self.value.as_str().unwrap_or_default()
    }
}
