use crate::{
    time, CondExprError as Error, EvaluableExpression, ExpressionToken as Token, TokenKind::*,
};

fn next(
    tokens: &mut std::slice::Iter<'_, Token>,
    out: &mut Vec<std::string::String>,
) -> Result<std::string::String, Error> {
    let token = tokens
        .next()
        .ok_or_else(|| Error::Evaluation("Unexpected end of expression".into()))?;
    let text = token.text();
    Ok(match token.kind {
        String | Pattern => format!("'{text}'"),
        Time => format!(
            "'{}'",
            time::sql(token.date.as_ref().expect("TIME metadata"))
        ),
        LogicalOp => if text == "&&" { "AND" } else { "OR" }.into(),
        Boolean => if token.value.as_bool() == Some(true) {
            "1"
        } else {
            "0"
        }
        .into(),
        Variable => format!("[{text}]"),
        Numeric | Clause | ClauseClose | Separator => token.value.to_string(),
        Comparator => match text {
            "==" => "=",
            "!=" => "<>",
            "=~" => "RLIKE",
            "!~" => "NOT RLIKE",
            other => other,
        }
        .into(),
        Prefix if text == "!" => "NOT".into(),
        Prefix => format!("{text}{}", next(tokens, out)?),
        Ternary | Modifier if matches!(text, "??" | "**" | "%") => {
            let name = match text {
                "??" => "COALESCE",
                "**" => "POW",
                _ => "MOD",
            };
            let left = out
                .pop()
                .ok_or_else(|| Error::Evaluation("Missing SQL operand".into()))?;
            let right = next(tokens, out)?;
            format!("{name}({left}, {right})")
        }
        Ternary => {
            return Err(Error::Evaluation(
                "Ternary operators are unsupported in SQL output".into(),
            ))
        }
        Modifier => text.into(),
        kind => {
            return Err(Error::Evaluation(format!(
                "Unrecognized query token '{text}' of kind '{kind}'"
            )))
        }
    })
}

impl EvaluableExpression {
    /// Render the legacy SQL token representation. This is diagnostic text,
    /// not escaped or parameterized SQL suitable for execution.
    pub fn to_sql(&self) -> Result<std::string::String, Error> {
        let mut tokens = self.tokens().iter();
        let mut out = Vec::new();
        while tokens.len() > 0 {
            let item = next(&mut tokens, &mut out)?;
            out.push(item);
        }
        Ok(out.join(" "))
    }
}
