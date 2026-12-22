use crate::{rest::*, upstream_headers, AdsService};
use axum::{
    extract::{Request, State},
    middleware,
    response::Response,
    routing::{get, post},
    Router,
};
use chrono::{DateTime, NaiveDateTime};
use http::{
    header::{CACHE_CONTROL, RETRY_AFTER},
    HeaderValue, StatusCode,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use speedle_api::{
    ads::{self, RequestContext},
    gate::{self, Operation},
    pms::Permission,
    Result,
};
use speedle_runtime::httputils as utils;

pub fn ads_rest_router(service: impl Into<AdsService>) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(|| async { probe(json!({"status":"ok"})) }))
        .route(
            "/readyz",
            get(|| async { probe(json!({"ready":true,"servicesTotal":0,"servicesUsable":0})) }),
        );
    for (path, op) in [
        ("is-allowed", Operation::IsAllowed),
        ("all-granted-roles", Operation::AllGrantedRoles),
        ("all-granted-permissions", Operation::AllGrantedPermissions),
        ("diagnose", Operation::Diagnose),
        ("discover", Operation::Discover),
    ] {
        router = router.route(
            &format!("{}{path}", crate::POLICY_ATZ_PATH),
            post(move |State(s), req| handle(s, op, req)),
        );
    }
    router
        .with_state(service.into())
        .layer(middleware::from_fn(cors))
}
fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
fn probe(body: Value) -> Response {
    no_store(respond(utils::send_ok(&body)))
}

// The public REST format has typed attributes, no trusted asserted flag, and
// different omission rules from the evaluator's internal RequestContext.
#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct JsonContext {
    subject: Option<JsonSubject>,
    #[serde(deserialize_with = "nullable")]
    service_name: String,
    #[serde(deserialize_with = "nullable")]
    resource: String,
    #[serde(deserialize_with = "nullable")]
    action: String,
    attributes: Option<Vec<Attribute>>,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct JsonSubject {
    #[serde(skip_serializing_if = "Vec::is_empty", deserialize_with = "nullable")]
    principals: Vec<ads::Principal>,
    #[serde(deserialize_with = "nullable")]
    token_type: String,
    #[serde(deserialize_with = "nullable")]
    token: String,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Attribute {
    #[serde(deserialize_with = "nullable")]
    name: String,
    #[serde(deserialize_with = "nullable")]
    r#type: String,
    value: Value,
}
fn nullable<'de, T: Deserialize<'de> + Default, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<T, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}
fn kind(v: &Value) -> &'static str {
    match v {
        Value::String(_) => "string",
        Value::Number(_) => "float64",
        Value::Bool(_) => "bool",
        Value::Array(_) => "[]interface {}",
        Value::Object(_) => "map[string]interface {}",
        Value::Null => "<nil>",
    }
}
fn datetime(s: &str) -> Result<Value> {
    let stamp = DateTime::parse_from_rfc3339(s)
        .or_else(|_| DateTime::parse_from_str(s, "%a %b %e %T %z %Y"))
        .map(|t| t.timestamp())
        .or_else(|_| {
            NaiveDateTime::parse_from_str(s, "%a %b %e %T %Z %Y").map(|t| t.and_utc().timestamp())
        })
        .map_err(|_| invalid(format!("value {s:?} is not a supported date time")))?;
    Ok(stamp.into())
}
fn single(ty: &str, v: &Value) -> Result<Value> {
    let expected = match ty {
        "" => return Ok(v.clone()),
        "string" | "datetime" => "string",
        "numeric" => "float64",
        "bool" => "bool",
        _ => return Err(invalid(format!("inputted data type {ty} is not supported"))),
    };
    if kind(v) != expected {
        return Err(invalid(format!(
            "value data type {} is not equals to inputted data type {ty}",
            kind(v)
        )));
    }
    if ty == "datetime" {
        datetime(v.as_str().unwrap_or_default())
    } else {
        Ok(v.clone())
    }
}
impl Attribute {
    fn convert(&self) -> Result<Value> {
        match &self.value {
            Value::Null => Err(invalid("null value is not allowed")),
            Value::Array(values) => {
                let mut items = Vec::with_capacity(values.len());
                for v in values {
                    if v.is_null() {
                        return Err(invalid("null value is not allowed in an array"));
                    }
                    let item = single(&self.r#type, v)?;
                    if items.first().is_some_and(|prev| kind(prev) != kind(&item)) {
                        return Err(invalid("types of all items in a array should be same"));
                    }
                    items.push(item);
                }
                Ok(Value::Array(items))
            }
            v => single(&self.r#type, v),
        }
    }
}
impl JsonContext {
    fn context(&self) -> Result<RequestContext> {
        let subject = self
            .subject
            .as_ref()
            .map(|s| ads::Subject {
                principals: s.principals.clone(),
                token_type: s.token_type.clone(),
                token: s.token.clone(),
                asserted: false,
            })
            .unwrap_or_default();
        let mut ctx = RequestContext {
            subject: Some(subject),
            service_name: self.service_name.clone(),
            resource: self.resource.clone(),
            action: self.action.clone(),
            ..Default::default()
        };
        for a in self.attributes.iter().flatten() {
            ctx.attributes.insert(a.name.clone(), a.convert()?);
        }
        Ok(ctx)
    }
}

fn decision(allowed: bool, reason: ads::Reason, error: String) -> Value {
    let mut body = json!({"allowed":allowed,"reason":reason.code()});
    if !error.is_empty() {
        body["errorMessage"] = error.into();
    }
    body
}
fn permissions(items: &[Permission]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|p| json!({"resource":p.resource,"actions":p.actions}))
            .collect(),
    )
}
fn debug_response(input: JsonContext, mut result: ads::EvaluationResult) -> Value {
    result.request_ctx = None;
    let mut response = json!(result);
    response["reason"] = result.reason.as_str().into();
    response["requestContext"] = json!(input);
    for key in ["policies", "rolePolicies"] {
        for entry in response
            .get_mut(key)
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            if let Some(obj) = entry.as_object_mut() {
                obj.entry("condition").or_insert_with(|| json!({}));
                if let Some(expressions) = obj.remove("resourceExpression") {
                    obj.insert("resourceExpressions".into(), expressions);
                }
            }
        }
    }
    response
}

fn upstream(op: Operation, r: gate::Response) -> Response {
    let headers = upstream_headers(&r);
    let mut res = if !r.error_message.is_empty() && op != Operation::IsAllowed {
        respond(utils::send_internal_error(
            &json!({"error":r.error_message}),
        ))
    } else {
        let body = match op {
            Operation::AllGrantedRoles => json!(r.roles),
            Operation::AllGrantedPermissions => permissions(&r.permissions),
            _ => decision(r.allowed, r.reason, r.error_message),
        };
        respond(utils::send_ok(&body))
    };
    res.headers_mut().extend(headers);
    no_store(res)
}

// IsAllowed in Go shares the asserted subject with the handler. The Rust
// evaluator works on a private copy, so assert once here to retain the user
// for the response header. Leave missing-service decisions to the evaluator.
async fn is_allowed(s: &AdsService, ctx: &mut RequestContext) -> ads::Decision {
    if let Some(eval) = &s.native {
        if ctx
            .subject
            .as_ref()
            .is_some_and(|sub| !sub.token.is_empty() && !sub.token_type.is_empty())
            && eval
                .runtime_policy_store()
                .runtime_services
                .contains_key(&ctx.service_name)
        {
            if let Err(e) = eval.assert_token(ctx).await {
                return ads::Decision::with_error(false, ads::Reason::ServiceNotFound, e);
            }
        }
    }
    s.evaluator.is_allowed(ctx).await
}

async fn handle(s: AdsService, op: Operation, req: Request) -> Reply {
    let limit = match op {
        Operation::Discover | Operation::Diagnose => usize::MAX,
        _ => 1 << 20,
    };
    let input: JsonContext = decode(req, limit, "unable to decode request").await?;
    let mut ctx = input.context()?;
    match s.dispatch(op, &ctx, false).await {
        Ok(Some(r)) => return Ok(upstream(op, r)),
        Err(reason) => {
            let mut res = no_store(respond(utils::send_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"error":"authorization_unavailable","reason":reason}),
            )));
            res.headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("30"));
            return Ok(res);
        }
        Ok(None) => {}
    }
    let eval = &s.evaluator;
    match op {
        Operation::IsAllowed | Operation::Discover => {
            let d = if op == Operation::Discover {
                // This endpoint records discoveries even when assertion failed.
                let _ = s.assert_token(&mut ctx).await;
                eval.discover(&ctx).await
            } else {
                is_allowed(&s, &mut ctx).await
            };
            let err = match d.error {
                Some(e)
                    if op == Operation::IsAllowed && speedle_eval::is_custom_function_error(&e) =>
                {
                    return Err(e.into())
                }
                Some(e) => e.to_string(),
                None => String::new(),
            };
            let mut res = respond(utils::send_ok(&decision(d.allowed, d.reason, err)));
            if op == Operation::IsAllowed {
                if let Some(subject) = &ctx.subject {
                    utils::set_speedle_principals(res.headers_mut(), subject)?;
                }
            }
            Ok(res)
        }
        Operation::AllGrantedRoles => ok(eval.get_all_granted_roles(&ctx).await?),
        Operation::AllGrantedPermissions => {
            ok(permissions(&eval.get_all_granted_permissions(&ctx).await?))
        }
        Operation::Diagnose => ok(debug_response(input, eval.diagnose(&ctx).await?)),
    }
}
