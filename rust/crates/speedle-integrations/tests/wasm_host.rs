//! Host-callback SPDL evaluation: playground statements and full SPDL
//! documents, request validation, store limits and callback behavior.

mod common;

use common::ctx;
use serde_json::{json, Value};
use speedle_api::{
    ads::{EvaluationStatus, Principal, Reason, RequestContext},
    ext::CustomerFunctionRequest,
    pms::Function,
    ErrorCode, SpeedleError,
};
use speedle_integrations::wasm_host::{eval_spdl_with_host, HostFunctionCaller};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

fn no_host() -> HostFunctionCaller {
    HostFunctionCaller::new(|f, _| panic!("unexpected host call to {}", f.name))
}

fn function(name: &str, params: &[&str], result: &str) -> Function {
    Function {
        name: name.into(),
        params: params.iter().map(|p| p.to_string()).collect(),
        result: result.into(),
        ..Default::default()
    }
}

fn playground(who: &str, action: &str, resource: &str) -> RequestContext {
    ctx("", who, action, resource)
}

async fn invalid(spdl: &str, request: &RequestContext, functions: Vec<Function>) -> String {
    let err = eval_spdl_with_host(spdl, request, functions, no_host())
        .await
        .expect_err("expected the evaluation to be rejected");
    assert_eq!(err.code(), ErrorCode::InvalidRequest, "{err}");
    err.to_string()
}

#[tokio::test]
async fn playground_statements_use_line_ids() {
    let spdl = "\
# comment
// another comment

GRANT USER alice get /reports
GRANT ROLE auditor read /reports
GRANT USER alice auditor
DENY USER bob get /reports
";
    let result = eval_spdl_with_host(
        spdl,
        &playground("alice", "get", "/reports"),
        vec![],
        no_host(),
    )
    .await
    .unwrap();
    assert!(result.allowed);
    assert_eq!(result.reason, Reason::GrantPolicyFound);
    assert_eq!(result.granted_roles, ["auditor"]);
    let ids: Vec<_> = result.policies.iter().map(|p| p.id.as_str()).collect();
    assert!(ids.contains(&"line-4"), "{ids:?}");
    let first = result.policies.iter().find(|p| p.id == "line-4").unwrap();
    assert_eq!(first.name, "Line 4");
    assert_eq!(first.status, EvaluationStatus::TakeEffect);
    assert_eq!(result.role_policies[0].id, "line-6");
    assert_eq!(result.role_policies[0].name, "Line 6");
    // The request service defaults to "playground".
    assert_eq!(result.request_ctx.unwrap().service_name, "playground");

    let denied = eval_spdl_with_host(
        spdl,
        &playground("bob", "get", "/reports"),
        vec![],
        no_host(),
    )
    .await
    .unwrap();
    assert!(!denied.allowed);
    assert_eq!(denied.reason, Reason::DenyPolicyFound);

    // Bare statements use the request's own service name when given.
    let named = eval_spdl_with_host(
        "GRANT USER alice get /reports",
        &ctx("billing", "alice", "get", "/reports"),
        vec![],
        no_host(),
    )
    .await
    .unwrap();
    assert!(named.allowed);
    assert_eq!(named.request_ctx.unwrap().service_name, "billing");
}

#[tokio::test]
async fn full_spdl_documents() {
    let spdl = "
# leading comment
[service.expenses]
[policy]
GRANT ROLE employee get /reports
[rolepolicy]
GRANT USER alice employee
GRANT USER alice manager
";
    let result = eval_spdl_with_host(
        spdl,
        &ctx("expenses", "alice", "get", "/reports"),
        vec![],
        no_host(),
    )
    .await
    .unwrap();
    assert!(result.allowed);
    // Granted roles are sorted.
    assert_eq!(result.granted_roles, ["employee", "manager"]);

    let missing = eval_spdl_with_host(
        spdl,
        &playground("alice", "get", "/reports"),
        vec![],
        no_host(),
    )
    .await;
    let err = missing.expect_err("the document has no playground service");
    assert!(err.to_string().contains("playground"), "{err}");
    assert!(eval_spdl_with_host(
        "[service.x]\n[policy]\nGRANT oops",
        &playground("a", "b", "/c"),
        vec![],
        no_host()
    )
    .await
    .is_err());
}

#[tokio::test]
async fn host_callbacks_receive_typed_params() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::<Value>::new()));
    let host = {
        let calls = calls.clone();
        let seen = seen.clone();
        HostFunctionCaller::new(
            move |function: &Function, request: &CustomerFunctionRequest| {
                calls.fetch_add(1, Ordering::SeqCst);
                assert_eq!(function.name, "within");
                seen.lock().unwrap().extend(request.params.iter().cloned());
                let level = request.params[0].as_f64().unwrap();
                let limit = request.params[1].as_f64().unwrap();
                Ok(json!(level <= limit))
            },
        )
    };
    let declaration = function("within", &["numeric", "numeric"], "bool");
    let mut request = playground("alice", "approve", "/expense");
    for (amount, expected) in [(10, true), (900, false)] {
        request.attributes.insert("amount".into(), json!(amount));
        let result = eval_spdl_with_host(
            "GRANT USER alice approve /expense IF within(amount, 500)",
            &request,
            vec![declaration.clone()],
            host.clone(),
        )
        .await
        .unwrap();
        assert_eq!(result.allowed, expected, "amount {amount}");
        assert_eq!(result.attributes.get("amount"), Some(&json!(amount)));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(seen.lock().unwrap()[1], json!(500));
}

#[tokio::test]
async fn host_errors_propagate() {
    let host = HostFunctionCaller::new(|_, _| {
        Err(SpeedleError::new(
            ErrorCode::CustomerFuncError,
            "host is down",
        ))
    });
    let request = playground("alice", "get", "/r");
    let functions = vec![function("check", &[], "bool")];
    for spdl in [
        "GRANT USER alice get /r IF check()",
        // A failing deny condition must not silently fall back to the grant.
        "GRANT USER alice get /r\nDENY USER alice get /r IF check()",
    ] {
        let outcome = eval_spdl_with_host(spdl, &request, functions.clone(), host.clone()).await;
        let err = outcome.expect_err(spdl);
        assert!(err.to_string().contains("host is down"), "{err}");
        assert_eq!(err.code(), ErrorCode::CustomerFuncError);
    }
    // A plain closure is accepted directly as a host too.
    let closure = |_: &Function, _: &CustomerFunctionRequest| Ok(json!(true));
    let result = eval_spdl_with_host(
        "GRANT USER alice get /r IF check()",
        &request,
        functions,
        closure,
    )
    .await
    .unwrap();
    assert!(result.allowed);
}

#[tokio::test]
async fn rejects_invalid_requests() {
    let spdl = "GRANT USER alice get /r";
    let good = playground("alice", "get", "/r");

    let mut r = good.clone();
    r.resource = " ".into();
    assert!(invalid(spdl, &r, vec![])
        .await
        .contains("resource and action are required"));
    let mut r = good.clone();
    r.action = String::new();
    assert!(invalid(spdl, &r, vec![])
        .await
        .contains("resource and action are required"));

    for mutate in [
        (|s: &mut speedle_api::ads::Subject| s.asserted = true) as fn(&mut _),
        |s| s.token = "t".into(),
        |s| s.token_type = "jwt".into(),
    ] {
        let mut r = good.clone();
        mutate(r.subject.as_mut().unwrap());
        assert!(invalid(spdl, &r, vec![]).await.contains("token assertion"));
    }

    let principal = |kind: &str, name: &str| Principal {
        principal_type: kind.into(),
        name: name.into(),
        ..Default::default()
    };
    for principals in [
        vec![principal("role", "admin")],
        vec![principal("user", "")],
        (0..201)
            .map(|i| principal("user", &format!("u{i}")))
            .collect(),
    ] {
        let mut r = good.clone();
        r.subject.as_mut().unwrap().principals = principals;
        assert!(invalid(spdl, &r, vec![]).await.contains("at most 200"));
    }
    // Exactly 200 named principals of every allowed kind are fine.
    let mut r = good.clone();
    let mut many: Vec<_> = (0..197)
        .map(|i| principal("user", &format!("u{i}")))
        .collect();
    many.extend([
        principal("user", "alice"),
        principal("group", "g"),
        principal("entity", "e"),
    ]);
    r.subject.as_mut().unwrap().principals = many;
    assert!(
        eval_spdl_with_host(spdl, &r, vec![], no_host())
            .await
            .unwrap()
            .allowed
    );

    // A request without a subject is evaluated (and simply not granted).
    let mut anonymous = good.clone();
    anonymous.subject = None;
    assert!(
        !eval_spdl_with_host(spdl, &anonymous, vec![], no_host())
            .await
            .unwrap()
            .allowed
    );
}

#[tokio::test]
async fn rejects_invalid_attributes() {
    let spdl = "GRANT USER alice get /r";
    let long = "a".repeat(256);
    for key in [
        "request_user",
        "1abc",
        "_x",
        "",
        "has-dash",
        "sp ace",
        long.as_str(),
    ] {
        let mut r = playground("alice", "get", "/r");
        r.attributes.insert(key.into(), json!("v"));
        assert!(
            invalid(spdl, &r, vec![])
                .await
                .contains("invalid or reserved attribute"),
            "{key:?}"
        );
    }
    for value in [
        json!(null),
        json!({"k": 1}),
        json!([null]),
        json!([[1]]),
        json!(["a", 1]),
        json!([true, "x"]),
        json!([1, false]),
    ] {
        let mut r = playground("alice", "get", "/r");
        r.attributes.insert("k".into(), value.clone());
        assert!(
            invalid(spdl, &r, vec![])
                .await
                .contains("scalar or homogeneous list"),
            "{value}"
        );
    }
    let mut r = playground("alice", "get", "/r");
    let max_key = "a".repeat(255);
    for (key, value) in [
        ("s", json!("x")),
        ("n", json!(1.5)),
        ("b", json!(true)),
        ("empty", json!([])),
        ("strings", json!(["a", "b"])),
        ("bools", json!([true, false])),
        ("numbers", json!([1, 2.5])),
        ("Mixed_Case9", json!(0)),
        (max_key.as_str(), json!("ok")),
    ] {
        r.attributes.insert(key.into(), value);
    }
    let result = eval_spdl_with_host(spdl, &r, vec![], no_host())
        .await
        .unwrap();
    assert!(result.allowed);
}

#[tokio::test]
async fn rejects_invalid_function_declarations() {
    let spdl = "GRANT USER alice get /r";
    let r = playground("alice", "get", "/r");
    let names = "expected unique, non-empty function names";
    assert!(invalid(spdl, &r, vec![function(" ", &[], "bool")])
        .await
        .contains(names));
    assert!(invalid(
        spdl,
        &r,
        vec![
            function("f", &[], "bool"),
            function("f", &["string"], "bool")
        ]
    )
    .await
    .contains(names));
    assert!(invalid(spdl, &r, vec![function("f", &["blob"], "bool")])
        .await
        .contains("not a supported type"));
    assert!(invalid(spdl, &r, vec![function("f", &[], "blob")])
        .await
        .contains("not a supported type"));
}

#[tokio::test]
async fn enforces_document_limits() {
    let r = playground("alice", "get", "/r");
    let huge = format!("GRANT USER alice get /r\n# {}", "x".repeat(256 * 1024));
    assert!(invalid(&huge, &r, vec![]).await.contains("256 KiB"));

    let many = "GRANT USER alice get /r\n".repeat(501);
    assert!(invalid(&many, &r, vec![]).await.contains("at most 500"));
    let mut full = String::from("[service.playground]\n[policy]\n");
    full.push_str(&"GRANT USER alice get /r\n".repeat(501));
    assert!(invalid(&full, &r, vec![]).await.contains("at most 500"));
    // Exactly 500 statements, section headers excluded, are accepted.
    let mut limit = String::from("[service.playground]\n[policy]\n");
    limit.push_str(&"GRANT USER alice get /r\n".repeat(500));
    assert!(
        eval_spdl_with_host(&limit, &r, vec![], no_host())
            .await
            .unwrap()
            .allowed
    );

    for empty in [
        "",
        "   \n# only comments\n// here",
        "[service.playground]\n[policy]\n",
    ] {
        assert!(
            invalid(empty, &r, vec![])
                .await
                .contains("at least one SPDL statement"),
            "{empty:?}"
        );
    }

    let parse = invalid("GRANT USER alice get /r\nthis is not spdl", &r, vec![]).await;
    assert!(parse.contains("line 2"), "{parse}");

    let condition = format!("GRANT USER alice get /r IF a == '{}'", "x".repeat(4100));
    assert!(invalid(&condition, &r, vec![])
        .await
        .contains("condition exceeds 4096 bytes"));
    let role_condition = format!("GRANT USER alice reader IF a == '{}'", "x".repeat(4100));
    assert!(invalid(&role_condition, &r, vec![])
        .await
        .contains("condition exceeds 4096 bytes"));

    let pattern = format!("GRANT USER alice get expr:^/{}$", "a".repeat(1100));
    assert!(invalid(&pattern, &r, vec![]).await.contains("1024 bytes"));
    let role_pattern = format!("GRANT USER alice reader ON expr:^/{}$", "a".repeat(1100));
    assert!(invalid(&role_pattern, &r, vec![])
        .await
        .contains("1024 bytes"));
    // The SPDL parser keeps expressions verbatim; regex errors surface here.
    let bad_regex = invalid("GRANT USER alice get expr:*docs", &r, vec![]).await;
    assert!(bad_regex.contains("repetition"), "{bad_regex}");
    let bad_role_regex = invalid("GRANT USER alice reader ON expr:^/a{2,1}$", &r, vec![]).await;
    assert!(bad_role_regex.contains("repetition"), "{bad_role_regex}");

    // Valid resource expressions on policies and role policies evaluate.
    let spdl = "GRANT ROLE reader get expr:^/docs/.*$\nGRANT USER alice reader ON expr:^/docs/.*$";
    let result = eval_spdl_with_host(
        spdl,
        &playground("alice", "get", "/docs/a"),
        vec![],
        no_host(),
    )
    .await
    .unwrap();
    assert!(result.allowed);
    assert_eq!(result.granted_roles, ["reader"]);
}

#[test]
fn host_function_caller_is_cloneable_and_callable() {
    use speedle_eval::HostFunctionCaller as _;
    let host = HostFunctionCaller::new(|f, r| Ok(json!(format!("{}:{}", f.name, r.params.len()))));
    let copy = host.clone();
    let request = CustomerFunctionRequest {
        params: vec![json!(1), json!(2)],
    };
    assert_eq!(
        copy.call(&function("f", &[], ""), &request).unwrap(),
        json!("f:2")
    );
}
