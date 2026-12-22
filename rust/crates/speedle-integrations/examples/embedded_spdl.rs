//! Run with cargo run -p speedle-integrations --example embedded_spdl.
use anyhow::{ensure, Result};
use axum::{body::Body, routing::get, Router};
use http::{Request, StatusCode};
use speedle_api::{ads::PolicyEvaluator, pms::Function};
use speedle_integrations::{
    embedded_expenses::{SpeedleAuthzConfig, SpeedleAuthzLayer},
    wasm_host::{eval_spdl_with_host, HostFunctionCaller},
};
use tower::ServiceExt;

const EXPENSES: &str = include_str!("../../../../samples/embedded/expenses/expenses.spdl");

fn reports(user: Option<&str>) -> Request<Body> {
    let mut request = Request::get("/reports");
    if let Some(user) = user {
        request = request.header("x-user", user);
    }
    request.body(Body::empty()).expect("valid example request")
}

#[tokio::main]
async fn main() -> Result<()> {
    let store = speedle_pdl::parse_spdl_str(EXPENSES, "expenses.spdl")?;
    let evaluator = speedle_eval::new_from_policy_store(store)?;
    let config = SpeedleAuthzConfig::new("expenses");
    let mut ctx = config
        .request_context(&reports(Some("alice")))
        .expect("Alice has a user header");
    let decision = evaluator.is_allowed(&ctx).await;
    if let Some(err) = decision.error {
        return Err(err.into());
    }
    println!("expenses.spdl: alice GET /reports -> {}", decision.reason);
    ensure!(decision.allowed);

    // These in-process requests simulate a proxy that already authenticated the user.
    let app = Router::new()
        .route("/reports", get(|| async { "Expense reports" }))
        .layer(SpeedleAuthzLayer::new(evaluator, config));
    for (user, expected) in [
        (Some("alice"), StatusCode::OK),
        (Some("bob"), StatusCode::FORBIDDEN),
        (None, StatusCode::UNAUTHORIZED),
    ] {
        let status = app.clone().oneshot(reports(user)).await?.status();
        println!(
            "Middleware: {} GET /reports -> {status}",
            user.unwrap_or("no identity")
        );
        ensure!(status == expected);
    }

    let host = HostFunctionCaller::new(|function, request| {
        println!("Host callback: {}({})", function.name, request.params[0]);
        Ok((request.params[0].as_f64().is_some_and(|level| level > 0.0)).into())
    });
    let declaration = Function {
        name: "active".into(),
        params: vec!["numeric".into()],
        result: "bool".into(),
        ..Default::default()
    };
    for level in [1, 0] {
        ctx.attributes.insert("level".into(), level.into());
        let result = eval_spdl_with_host(
            "GRANT USER alice get /reports IF active(level)",
            &ctx,
            vec![declaration.clone()],
            host.clone(),
        )
        .await?;
        println!(
            "Host policy: allowed={} ({})",
            result.allowed, result.reason
        );
        ensure!(result.allowed == (level > 0));
    }
    Ok(())
}
