use crate::{rest::*, PmsService};
use axum::{
    extract::{Path, Query, Request, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use chrono::{Local, SecondsFormat};
use http::Method;
use serde::de::DeserializeOwned;
use serde_json::json;
use speedle_api::{
    discover::DiscoverRequestManager,
    pms::{Function, Policy, RolePolicy, Service, GLOBAL_SERVICE},
    SpeedleError,
};
use speedle_runtime::httputils as utils;
use std::collections::BTreeMap;

pub fn pms_rest_router(service: impl Into<PmsService>) -> Router {
    let api = Router::new()
        .route(
            "/service",
            get(services).post(create_service).delete(delete_services),
        )
        .route(
            "/service/{name}",
            get(service_by_name).delete(delete_service),
        )
        .route("/policy-counts", get(counts))
        .route(
            "/service/{name}/policy",
            get(policies).post(create_policy).delete(delete_policies),
        )
        .route(
            "/service/{name}/policy/{id}",
            get(policy).delete(delete_policy),
        )
        .route(
            "/service/{name}/role-policy",
            get(roles).post(create_role).delete(delete_roles),
        )
        .route(
            "/service/{name}/role-policy/{id}",
            get(role).delete(delete_role),
        )
        .route(
            "/function",
            get(functions)
                .post(create_function)
                .delete(delete_functions),
        )
        .route("/function/{name}", get(function).delete(delete_function))
        .route("/discover-request", get(requests).delete(reset))
        .route("/discover-request/{name}", get(requests).delete(reset))
        .route("/discover-policy", get(generated))
        .route("/discover-policy/{name}", get(generated))
        .route_layer(middleware::from_fn(content_type))
        .with_state(service.into());
    Router::new()
        .nest("/policy-mgmt/v1", api)
        .layer(middleware::from_fn(cors))
}
async fn content_type(request: Request, next: Next) -> Response {
    if request.method() == Method::POST {
        if let Err(status) = utils::verify_content_type(request.headers(), &["application/json"]) {
            return status.into_response();
        }
    }
    next.run(request).await
}
type Metadata = BTreeMap<String, String>;
async fn input<T: DeserializeOwned + Default>(req: Request) -> Result<(T, Metadata), RestError> {
    let mut meta = Metadata::new();
    if let Some(creator) = utils::extract_speedle_principals(req.headers()) {
        meta.insert("createby".into(), creator.into());
    }
    let item = decode(req, usize::MAX, "failed to decode request body").await?;
    meta.insert(
        "createtime".into(),
        Local::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    );
    Ok((item, meta))
}
type Params = Vec<(String, String)>;
fn param<'a>(q: &'a Params, key: &str) -> &'a str {
    q.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or_default()
}
async fn create_service(State(s): State<PmsService>, req: Request) -> Reply {
    let (mut svc, meta) = input::<Service>(req).await?;
    s.limits.check_service(&svc, s.store.as_ref()).await?;
    if s.store.get_service(&svc.name).await.is_ok() {
        return Ok(respond(utils::send_bad_request(
            &json!({"error":"Service already exists."}),
        )));
    }
    if svc.name == GLOBAL_SERVICE && (!svc.policies.is_empty() || !svc.role_policies.is_empty()) {
        return Err(invalid("global policy doesn't support authorization policies").into());
    }
    for policy in &mut svc.policies {
        policy.metadata = meta.clone();
    }
    for policy in &mut svc.role_policies {
        policy.metadata = meta.clone();
    }
    svc.metadata = meta;
    s.store.create_service(&svc).await?;
    // Stores allocate nested IDs on a private copy.
    if !svc.policies.is_empty() || !svc.role_policies.is_empty() {
        svc = s.store.get_service(&svc.name).await?;
    }
    created(svc)
}
async fn services(State(s): State<PmsService>) -> Reply {
    ok(s.store.list_all_services().await?)
}
async fn service_by_name(State(s): State<PmsService>, Path(name): Path<String>) -> Reply {
    ok(s.store.get_service(&name).await?)
}
async fn delete_services(State(s): State<PmsService>) -> Reply {
    s.store.delete_services().await?;
    deleted()
}
async fn delete_service(State(s): State<PmsService>, Path(name): Path<String>) -> Reply {
    s.store.delete_service(&name).await?;
    deleted()
}
async fn counts(State(s): State<PmsService>) -> Reply {
    ok(s.store.get_policy_and_role_policy_counts().await?)
}

async fn create_policy(
    State(s): State<PmsService>,
    Path(name): Path<String>,
    req: Request,
) -> Reply {
    let (mut p, meta) = input::<Policy>(req).await?;
    s.limits.check_policy(&name, &p, s.store.as_ref()).await?;
    p.metadata = meta;
    created(s.store.create_policy(&name, &p).await?)
}
async fn policies(
    State(s): State<PmsService>,
    Path(name): Path<String>,
    Query(q): Query<Params>,
) -> Reply {
    ok(s.store
        .list_all_policies(&name, param(&q, "filter"))
        .await?)
}
async fn policy(State(s): State<PmsService>, Path((name, id)): Path<(String, String)>) -> Reply {
    ok(s.store.get_policy(&name, &id).await?)
}
async fn delete_policy(
    State(s): State<PmsService>,
    Path((name, id)): Path<(String, String)>,
) -> Reply {
    s.store.delete_policy(&name, &id).await?;
    deleted()
}
async fn delete_policies(State(s): State<PmsService>, Path(name): Path<String>) -> Reply {
    s.store.delete_policies(&name).await?;
    deleted()
}

async fn create_role(State(s): State<PmsService>, Path(name): Path<String>, req: Request) -> Reply {
    let (mut p, meta) = input::<RolePolicy>(req).await?;
    if name == GLOBAL_SERVICE {
        return Err(invalid("global policy doesn't support authorization policies").into());
    }
    s.limits
        .check_role_policy(&name, &p, s.store.as_ref())
        .await?;
    p.metadata = meta;
    created(s.store.create_role_policy(&name, &p).await?)
}
async fn roles(
    State(s): State<PmsService>,
    Path(name): Path<String>,
    Query(q): Query<Params>,
) -> Reply {
    ok(s.store
        .list_all_role_policies(&name, param(&q, "filter"))
        .await?)
}
async fn role(State(s): State<PmsService>, Path((name, id)): Path<(String, String)>) -> Reply {
    ok(s.store.get_role_policy(&name, &id).await?)
}
async fn delete_role(
    State(s): State<PmsService>,
    Path((name, id)): Path<(String, String)>,
) -> Reply {
    s.store.delete_role_policy(&name, &id).await?;
    deleted()
}
async fn delete_roles(State(s): State<PmsService>, Path(name): Path<String>) -> Reply {
    s.store.delete_role_policies(&name).await?;
    deleted()
}

async fn create_function(State(s): State<PmsService>, req: Request) -> Reply {
    let (mut f, meta) = input::<Function>(req).await?;
    s.limits.check_function(&f, s.store.as_ref()).await?;
    f.metadata = meta;
    created(s.store.create_function(&f).await?)
}
async fn functions(State(s): State<PmsService>) -> Reply {
    ok(s.store.list_all_functions("").await?)
}
async fn function(State(s): State<PmsService>, Path(name): Path<String>) -> Reply {
    ok(s.store.get_function(&name).await?)
}
async fn delete_function(State(s): State<PmsService>, Path(name): Path<String>) -> Reply {
    s.store.delete_function(&name).await?;
    deleted()
}
async fn delete_functions(State(s): State<PmsService>) -> Reply {
    s.store.delete_functions().await?;
    deleted()
}

fn discovery(s: &PmsService) -> Result<&dyn DiscoverRequestManager, SpeedleError> {
    s.store.as_discover_manager().ok_or_else(|| {
        invalid(format!(
            "{:?} policy store doesn't support discover request management",
            s.store.store_type()
        ))
    })
}
async fn requests(
    State(s): State<PmsService>,
    Path(path): Path<Params>,
    Query(q): Query<Params>,
) -> Reply {
    let mgr = discovery(&s)?;
    let name = param(&path, "name");
    let rev = param(&q, "revision");
    let (items, revision) = if param(&q, "last").eq_ignore_ascii_case("true") {
        let (item, rev) = mgr.get_last_discover_request(name).await?;
        (item.into_iter().collect(), rev)
    } else if rev.is_empty() {
        mgr.get_discover_requests(name).await?
    } else {
        let n = rev
            .parse()
            .map_err(|_| invalid(format!("invlid revision number {rev:?}")))?;
        mgr.get_discover_requests_since_revision(name, n).await?
    };
    ok(json!({"requests":items,"revision":revision}))
}
async fn reset(State(s): State<PmsService>, Path(path): Path<Params>) -> Reply {
    discovery(&s)?
        .reset_discover_requests(param(&path, "name"))
        .await?;
    deleted()
}
async fn generated(
    State(s): State<PmsService>,
    Path(path): Path<Params>,
    Query(q): Query<Params>,
) -> Reply {
    let (items, revision) = discovery(&s)?
        .generate_policies(
            param(&path, "name"),
            param(&q, "principalType"),
            param(&q, "principalName"),
            param(&q, "principalIDD"),
        )
        .await?;
    ok(json!({"services":items.into_values().collect::<Vec<_>>(),"revision":revision}))
}
