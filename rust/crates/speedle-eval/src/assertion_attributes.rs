use crate::evaluator::TokenAsserter;
use serde_json::Value;
use speedle_api::{ads::RequestContext, ErrorCode, Result, SpeedleError};

pub(crate) fn needs_assertion(ctx: &RequestContext) -> bool {
    ctx.subject
        .as_ref()
        .is_some_and(|s| !s.asserted && !s.token.is_empty() && !s.token_type.is_empty())
}

/// Validate depth before invoking the recursive JSON Clone implementation.
pub(crate) fn check_depth(ctx: &RequestContext) -> Result<()> {
    let mut stack: Vec<_> = ctx.attributes.values().map(|v| (v, 1)).collect();
    while let Some((value, depth)) = stack.pop() {
        if depth > 128 {
            return Err(SpeedleError::new(
                ErrorCode::EvalEngineError,
                "identity assertion attributes exceed the nesting limit",
            ));
        }
        match value {
            Value::Object(m) => stack.extend(m.values().map(|v| (v, depth + 1))),
            Value::Array(a) => stack.extend(a.iter().map(|v| (v, depth + 1))),
            _ => {}
        }
    }
    Ok(())
}
pub(crate) async fn asserted(
    ctx: &RequestContext,
    asserter: &dyn TokenAsserter,
) -> Result<RequestContext> {
    check_depth(ctx)?;
    let mut private = ctx.clone();
    asserter.assert_token(&mut private).await?;
    check_depth(&private)?;
    private
        .subject
        .as_mut()
        .ok_or_else(|| {
            SpeedleError::new(
                ErrorCode::EvalEngineError,
                "identity asserter returned no subject",
            )
        })?
        .asserted = true;
    Ok(private)
}
