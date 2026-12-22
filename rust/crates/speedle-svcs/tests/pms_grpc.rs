//! Ports pkg/svcs/pmsgrpc/impl_test.go: CRUD through the PolicyManager gRPC
//! service, SPDL error code to gRPC status mapping, protobuf conversion,
//! discovery, unsupported stores and panic recovery.
mod common;

use common::MockStore;
use speedle_api::ErrorCode;
use speedle_runtime::pmsimpl::SystemLimitation;
use speedle_store_file::FileStore;
use speedle_svcs::{
    pms_pb::{self as pb, policy_manager_server::PolicyManager as Rpc},
    PmsService,
};
use std::sync::Arc;
use tonic::{Code, Request};

fn file_service() -> (tempfile::TempDir, PmsService) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open(dir.path().join("policies.json")).unwrap());
    (dir, PmsService::from(store))
}
fn mock(store: MockStore) -> PmsService {
    let store: Arc<dyn speedle_api::pms::PolicyStoreManager> = Arc::new(store);
    PmsService::from(store)
}
fn req<T>(t: T) -> Request<T> {
    Request::new(t)
}
fn grant_policy(name: &str) -> pb::Policy {
    pb::Policy {
        name: name.into(),
        effect: pb::Effect::Grant as i32,
        condition: "a > 1".into(),
        principals: vec![pb::AndPrincipals {
            principals: vec!["user:alice".into(), "group:staff".into()],
        }],
        permissions: vec![pb::policy::Permission {
            resource: "doc".into(),
            resource_expression: String::new(),
            actions: vec!["read".into()],
        }],
        ..Default::default()
    }
}

#[tokio::test]
async fn services_lifecycle() {
    let (_dir, svc) = file_service();
    for (name, ty) in [
        ("app", pb::ServiceType::Application as i32),
        ("k8s", pb::ServiceType::K8sCluster as i32),
        ("odd", 42),
    ] {
        let created = svc
            .create_service(req(pb::ServiceRequest {
                name: name.into(),
                r#type: ty,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(created.name, name);
        assert_eq!(created.r#type, i32::from(name == "k8s"));
    }
    let dup = svc
        .create_service(req(pb::ServiceRequest {
            name: "app".into(),
            r#type: 0,
        }))
        .await
        .unwrap_err();
    assert_eq!(dup.code(), Code::AlreadyExists);

    let all = svc
        .query_services(req(pb::ServiceQueryRequest::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(all.services.len(), 3);
    let one = svc
        .query_services(req(pb::ServiceQueryRequest { name: "k8s".into() }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(one.services[0].r#type, pb::ServiceType::K8sCluster as i32);
    let missing = svc
        .query_services(req(pb::ServiceQueryRequest {
            name: "nope".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(missing.code(), Code::NotFound);
    assert!(missing.message().starts_with("SPDL-1002"), "{missing:?}");

    svc.delete_services(req(pb::ServiceQueryRequest { name: "odd".into() }))
        .await
        .unwrap();
    assert_eq!(
        svc.delete_services(req(pb::ServiceQueryRequest { name: "odd".into() }))
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    svc.delete_services(req(pb::ServiceQueryRequest::default()))
        .await
        .unwrap();
    let all = svc
        .query_services(req(pb::ServiceQueryRequest::default()))
        .await
        .unwrap()
        .into_inner();
    assert!(all.services.is_empty());
}

#[tokio::test]
async fn policies_lifecycle() {
    let (_dir, svc) = file_service();
    svc.create_service(req(pb::ServiceRequest {
        name: "demo".into(),
        r#type: 0,
    }))
    .await
    .unwrap();

    let no_service = svc
        .create_policy(req(pb::PolicyRequest {
            service_name: String::new(),
            policy: Some(grant_policy("x")),
        }))
        .await
        .unwrap_err();
    assert_eq!(no_service.code(), Code::InvalidArgument);
    assert_eq!(no_service.message(), "service name is not passed");
    let no_policy = svc
        .create_policy(req(pb::PolicyRequest {
            service_name: "demo".into(),
            policy: None,
        }))
        .await
        .unwrap_err();
    assert_eq!(no_policy.message(), "policy is not passed");
    // An unknown enum value maps to an empty effect, which the limits reject.
    let mut bad = grant_policy("bad");
    bad.effect = 9;
    let bad = svc
        .create_policy(req(pb::PolicyRequest {
            service_name: "demo".into(),
            policy: Some(bad),
        }))
        .await
        .unwrap_err();
    assert_eq!(bad.code(), Code::InvalidArgument);
    assert!(bad.message().contains("no effect provided"), "{bad:?}");

    let grant = svc
        .create_policy(req(pb::PolicyRequest {
            service_name: "demo".into(),
            policy: Some(grant_policy("read-doc")),
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(!grant.id.is_empty());
    assert_eq!(grant.effect, pb::Effect::Grant as i32);
    assert_eq!(grant.principals[0].principals.len(), 2);
    assert_eq!(grant.permissions[0].actions, ["read"]);
    let mut deny = grant_policy("deny-doc");
    deny.effect = pb::Effect::Deny as i32;
    deny.permissions[0].resource_expression = "^doc.*".into();
    let deny = svc
        .create_policy(req(pb::PolicyRequest {
            service_name: "demo".into(),
            policy: Some(deny),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(deny.effect, pb::Effect::Deny as i32);
    assert_eq!(deny.permissions[0].resource_expression, "^doc.*");

    let query = |id: &str, filters: &str| pb::PolicyQueryRequest {
        service_name: "demo".into(),
        policy_id: id.into(),
        filters: filters.into(),
    };
    let by_id = svc
        .query_policies(req(query(&grant.id, "")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(by_id.policies, vec![grant.clone()]);
    // Go returns the raw store error for a single policy lookup.
    assert_eq!(
        svc.query_policies(req(query("missing", "")))
            .await
            .unwrap_err()
            .code(),
        Code::Unknown
    );
    let filtered = svc
        .query_policies(req(query("", "name eq read-doc")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(filtered.policies.len(), 1);
    let all = svc
        .query_policies(req(query("", "ignored")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(all.policies.len(), 2);
    assert_eq!(
        svc.query_policies(req(pb::PolicyQueryRequest::default()))
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        svc.query_policies(req(pb::PolicyQueryRequest {
            service_name: "ghost".into(),
            ..Default::default()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );

    let counts = svc
        .list_policy_counts(req(pb::Empty {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(counts.count_map["demo"].policy_count, 2);
    assert_eq!(counts.count_map["demo"].role_policy_count, 0);

    assert_eq!(
        svc.delete_policies(req(pb::PolicyQueryRequest::default()))
            .await
            .unwrap_err()
            .message(),
        "service name is not passed"
    );
    svc.delete_policies(req(query(&grant.id, "")))
        .await
        .unwrap();
    assert_eq!(
        svc.delete_policies(req(query(&grant.id, "")))
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    svc.delete_policies(req(query("", ""))).await.unwrap();
    let all = svc
        .query_policies(req(query("", "")))
        .await
        .unwrap()
        .into_inner();
    assert!(all.policies.is_empty());
}

#[tokio::test]
async fn role_policies_lifecycle() {
    let (_dir, svc) = file_service();
    svc.create_service(req(pb::ServiceRequest {
        name: "demo".into(),
        r#type: 0,
    }))
    .await
    .unwrap();
    let role = |name: &str, effect: i32| pb::RolePolicy {
        name: name.into(),
        effect,
        roles: vec!["reader".into()],
        principals: vec!["user:alice".into()],
        resources: vec!["doc".into()],
        resource_expressions: vec!["^d.*".into()],
        condition: String::new(),
        ..Default::default()
    };
    assert_eq!(
        svc.create_role_policy(req(pb::RolePolicyRequest {
            service_name: String::new(),
            role_policy: Some(role("x", 0)),
        }))
        .await
        .unwrap_err()
        .message(),
        "service name is not passed"
    );
    assert_eq!(
        svc.create_role_policy(req(pb::RolePolicyRequest {
            service_name: "demo".into(),
            role_policy: None,
        }))
        .await
        .unwrap_err()
        .message(),
        "Policy is not passed"
    );
    assert_eq!(
        svc.create_role_policy(req(pb::RolePolicyRequest {
            service_name: "demo".into(),
            role_policy: Some(role("x", 5)),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    let grant = svc
        .create_role_policy(req(pb::RolePolicyRequest {
            service_name: "demo".into(),
            role_policy: Some(role("reader", pb::Effect::Grant as i32)),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(grant.roles, ["reader"]);
    assert_eq!(grant.resource_expressions, ["^d.*"]);
    let deny = svc
        .create_role_policy(req(pb::RolePolicyRequest {
            service_name: "demo".into(),
            role_policy: Some(role("no-reader", pb::Effect::Deny as i32)),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(deny.effect, pb::Effect::Deny as i32);

    let query = |id: &str, filters: &str| pb::RolePolicyQueryRequest {
        service_name: "demo".into(),
        role_policy_id: id.into(),
        filters: filters.into(),
    };
    let one = svc
        .query_role_policies(req(query(&grant.id, "")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(one.role_policies, vec![grant.clone()]);
    assert_eq!(
        svc.query_role_policies(req(query("missing", "")))
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    let filtered = svc
        .query_role_policies(req(query("", "name eq reader")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(filtered.role_policies.len(), 1);
    let all = svc
        .query_role_policies(req(query("", "")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(all.role_policies.len(), 2);
    assert_eq!(
        svc.query_role_policies(req(pb::RolePolicyQueryRequest::default()))
            .await
            .unwrap_err()
            .message(),
        "service name is not passed."
    );
    assert_eq!(
        svc.query_role_policies(req(pb::RolePolicyQueryRequest {
            service_name: "ghost".into(),
            ..Default::default()
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    assert_eq!(
        svc.delete_role_policies(req(pb::RolePolicyQueryRequest::default()))
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    svc.delete_role_policies(req(query(&grant.id, "")))
        .await
        .unwrap();
    svc.delete_role_policies(req(query("", ""))).await.unwrap();
    assert!(svc
        .query_role_policies(req(query("", "")))
        .await
        .unwrap()
        .into_inner()
        .role_policies
        .is_empty());
}

#[tokio::test]
async fn functions_lifecycle() {
    let (_dir, svc) = file_service();
    let f = pb::Function {
        name: "fn1".into(),
        description: "desc".into(),
        func_url: "https://example.invalid/fn".into(),
        local_func_url: String::new(),
        ca: String::new(),
        result_cachable: true,
        result_ttl: 30,
    };
    let created = svc
        .create_function(req(f.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(created, f);
    assert_eq!(
        svc.create_function(req(f.clone()))
            .await
            .unwrap_err()
            .code(),
        Code::AlreadyExists
    );
    let all = svc
        .query_functions(req(pb::FunctionQueryRequest::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(all.functions, vec![f.clone()]);
    let filtered = svc
        .query_functions(req(pb::FunctionQueryRequest {
            name: String::new(),
            filters: "name eq fn1".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(filtered.functions.len(), 1);
    let one = svc
        .query_functions(req(pb::FunctionQueryRequest {
            name: "fn1".into(),
            filters: String::new(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(one.functions[0].result_ttl, 30);
    assert_eq!(
        svc.query_functions(req(pb::FunctionQueryRequest {
            name: "nope".into(),
            filters: String::new(),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    let both_missing = svc
        .delete_functions(req(pb::FunctionQueryRequest::default()))
        .await
        .unwrap_err();
    assert_eq!(both_missing.code(), Code::InvalidArgument);
    assert_eq!(
        both_missing.message(),
        "both Name and Filters are not passed"
    );
    svc.delete_functions(req(pb::FunctionQueryRequest {
        name: "fn1".into(),
        filters: String::new(),
    }))
    .await
    .unwrap();
    svc.create_function(req(f)).await.unwrap();
    svc.delete_functions(req(pb::FunctionQueryRequest {
        name: String::new(),
        filters: "all".into(),
    }))
    .await
    .unwrap();
    assert!(svc
        .query_functions(req(pb::FunctionQueryRequest::default()))
        .await
        .unwrap()
        .into_inner()
        .functions
        .is_empty());
}

#[tokio::test]
async fn system_limits_map_to_resource_exhausted() {
    let (_dir, mut svc) = file_service();
    svc.limits = SystemLimitation {
        max_service_num: 1,
        max_policy_num: 1,
        max_function_num: 1,
        max_policy_size: -1,
    };
    svc.create_service(req(pb::ServiceRequest {
        name: "one".into(),
        r#type: 0,
    }))
    .await
    .unwrap();
    let err = svc
        .create_service(req(pb::ServiceRequest {
            name: "two".into(),
            r#type: 0,
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
    assert!(err.message().starts_with("SPDL-1004"), "{err:?}");
    svc.create_policy(req(pb::PolicyRequest {
        service_name: "one".into(),
        policy: Some(grant_policy("a")),
    }))
    .await
    .unwrap();
    assert_eq!(
        svc.create_policy(req(pb::PolicyRequest {
            service_name: "one".into(),
            policy: Some(grant_policy("b")),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::ResourceExhausted
    );
    assert_eq!(
        svc.create_role_policy(req(pb::RolePolicyRequest {
            service_name: "one".into(),
            role_policy: Some(pb::RolePolicy {
                name: "r".into(),
                roles: vec!["x".into()],
                ..Default::default()
            }),
        }))
        .await
        .unwrap_err()
        .code(),
        Code::ResourceExhausted
    );
}

/// TestToGRPCStatus: every SPDL error class maps to one gRPC code.
#[tokio::test]
async fn store_error_status_mapping() {
    for (code, expected) in [
        (ErrorCode::EntityNotFound, Code::NotFound),
        (ErrorCode::EntityAlreadyExists, Code::AlreadyExists),
        (ErrorCode::InvalidRequest, Code::InvalidArgument),
        (ErrorCode::ExceedLimit, Code::ResourceExhausted),
        (ErrorCode::StoreError, Code::Internal),
        (ErrorCode::SerializationError, Code::Internal),
        (ErrorCode::ConfigError, Code::Unknown),
        (ErrorCode::UnknownError, Code::Unknown),
    ] {
        let svc = mock(MockStore::failing(code));
        let status = svc.list_policy_counts(req(pb::Empty {})).await.unwrap_err();
        assert_eq!(status.code(), expected, "{code:?}");
        assert!(
            status.message().starts_with(code.to_string().as_str()),
            "{status:?}"
        );
    }
}

/// TestStoreErrors: each handler propagates the store failure.
#[tokio::test]
async fn every_handler_reports_store_errors() {
    let svc = mock(MockStore::failing(ErrorCode::StoreError));
    let internal = |s: tonic::Status| assert_eq!(s.code(), Code::Internal, "{s:?}");
    internal(
        svc.create_function(req(pb::Function::default()))
            .await
            .unwrap_err(),
    );
    for q in [
        pb::FunctionQueryRequest::default(),
        pb::FunctionQueryRequest {
            name: "f".into(),
            filters: String::new(),
        },
    ] {
        internal(svc.query_functions(req(q)).await.unwrap_err());
    }
    for q in [
        pb::FunctionQueryRequest {
            name: "f".into(),
            filters: String::new(),
        },
        pb::FunctionQueryRequest {
            name: String::new(),
            filters: "x".into(),
        },
    ] {
        internal(svc.delete_functions(req(q)).await.unwrap_err());
    }
    internal(
        svc.create_service(req(pb::ServiceRequest::default()))
            .await
            .unwrap_err(),
    );
    for name in ["", "s"] {
        internal(
            svc.query_services(req(pb::ServiceQueryRequest { name: name.into() }))
                .await
                .unwrap_err(),
        );
        internal(
            svc.delete_services(req(pb::ServiceQueryRequest { name: name.into() }))
                .await
                .unwrap_err(),
        );
    }
    internal(
        svc.create_policy(req(pb::PolicyRequest {
            service_name: "s".into(),
            policy: Some(grant_policy("p")),
        }))
        .await
        .unwrap_err(),
    );
    internal(
        svc.create_role_policy(req(pb::RolePolicyRequest {
            service_name: "s".into(),
            role_policy: Some(pb::RolePolicy::default()),
        }))
        .await
        .unwrap_err(),
    );
    for (id, filters) in [("", ""), ("", "name eq x")] {
        internal(
            svc.query_policies(req(pb::PolicyQueryRequest {
                service_name: "s".into(),
                policy_id: id.into(),
                filters: filters.into(),
            }))
            .await
            .unwrap_err(),
        );
        internal(
            svc.query_role_policies(req(pb::RolePolicyQueryRequest {
                service_name: "s".into(),
                role_policy_id: id.into(),
                filters: filters.into(),
            }))
            .await
            .unwrap_err(),
        );
    }
    for id in ["", "id"] {
        internal(
            svc.delete_policies(req(pb::PolicyQueryRequest {
                service_name: "s".into(),
                policy_id: id.into(),
                ..Default::default()
            }))
            .await
            .unwrap_err(),
        );
        internal(
            svc.delete_role_policies(req(pb::RolePolicyQueryRequest {
                service_name: "s".into(),
                role_policy_id: id.into(),
                ..Default::default()
            }))
            .await
            .unwrap_err(),
        );
    }
    internal(
        svc.query_role_policies(req(pb::RolePolicyQueryRequest {
            service_name: "s".into(),
            role_policy_id: "id".into(),
            ..Default::default()
        }))
        .await
        .unwrap_err(),
    );
    for (last, revision) in [(true, 0), (false, 4), (false, 0)] {
        internal(
            svc.get_discover_requests(req(pb::DiscoverRequestsRequest {
                service_name: "s".into(),
                last,
                revision,
            }))
            .await
            .unwrap_err(),
        );
    }
    internal(
        svc.reset_discover_requests(req(pb::ResetRequestsRequest::default()))
            .await
            .unwrap_err(),
    );
    internal(
        svc.get_discover_policies(req(pb::DiscoverPoliciesRequest::default()))
            .await
            .unwrap_err(),
    );
}

/// TestDiscoverUnsupportedStore.
#[tokio::test]
async fn discovery_needs_a_discover_store() {
    let svc = mock(MockStore::default());
    let check = |s: tonic::Status| {
        assert_eq!(s.code(), Code::Unimplemented);
        assert_eq!(s.message(), "policy store does not support Discover");
    };
    check(
        svc.get_discover_requests(req(pb::DiscoverRequestsRequest::default()))
            .await
            .unwrap_err(),
    );
    check(
        svc.reset_discover_requests(req(pb::ResetRequestsRequest::default()))
            .await
            .unwrap_err(),
    );
    check(
        svc.get_discover_policies(req(pb::DiscoverPoliciesRequest::default()))
            .await
            .unwrap_err(),
    );
}

/// TestDiscover and TestConvertAPIRequestContext: attribute values use Go's
/// fmt formatting when converted to protobuf strings.
#[tokio::test]
async fn discover_requests_and_policies() {
    let svc = mock(MockStore {
        discover: true,
        ..Default::default()
    });
    let all = svc
        .get_discover_requests(req(pb::DiscoverRequestsRequest {
            service_name: "svc".into(),
            last: false,
            revision: 0,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(all.revision, 1);
    let r = &all.requests[0];
    assert_eq!(r.service_name, "svc");
    assert_eq!(r.resource, "res");
    assert_eq!(r.action, "get");
    let subject = r.subject.as_ref().unwrap();
    assert_eq!(subject.token, "tok");
    assert_eq!(subject.token_type, "tt");
    assert_eq!(
        subject.principals,
        vec![pb::Principal {
            r#type: "user".into(),
            name: "alice".into(),
            idd: "idd".into(),
        }]
    );
    let attrs = &r.attributes;
    assert_eq!(attrs["s"], "text");
    assert_eq!(attrs["n"], "<nil>");
    assert_eq!(attrs["f"], "1.5");
    assert_eq!(attrs["i"], "7");
    assert_eq!(attrs["b"], "true");
    assert_eq!(attrs["a"], "[x 2.5 <nil>]");
    assert_eq!(attrs["m"], "map[k:v z:[1]]");

    let since = svc
        .get_discover_requests(req(pb::DiscoverRequestsRequest {
            service_name: "svc".into(),
            last: false,
            revision: 5,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(since.revision, 6);
    // Go dereferences a missing last request and recovers with Internal.
    let last = svc
        .get_discover_requests(req(pb::DiscoverRequestsRequest {
            service_name: "svc".into(),
            last: true,
            revision: 0,
        }))
        .await
        .unwrap_err();
    assert_eq!(last.code(), Code::Internal);
    assert_eq!(last.message(), "internal error");

    svc.reset_discover_requests(req(pb::ResetRequestsRequest {
        service_name: "svc".into(),
    }))
    .await
    .unwrap();
    let generated = svc
        .get_discover_policies(req(pb::DiscoverPoliciesRequest {
            service_name: "svc".into(),
            principal_type: "user".into(),
            principal_name: "alice".into(),
            principal_idd: String::new(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(generated.revision, 9);
    assert_eq!(generated.services[0].name, "svc");
}

#[tokio::test]
async fn discover_with_file_store_returns_last_request() {
    let (_dir, svc) = file_service();
    let mgr = svc.store.as_discover_manager().unwrap();
    mgr.save_discover_request(&common::recorded_request())
        .await
        .unwrap();
    let last = svc
        .get_discover_requests(req(pb::DiscoverRequestsRequest {
            service_name: "svc".into(),
            last: true,
            revision: 0,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(last.requests.len(), 1);
    assert_eq!(last.requests[0].attributes["f"], "1.5");
}

/// pkg/svcs recovery: a panicking store becomes an Internal status.
#[tokio::test]
async fn panics_are_recovered() {
    let svc = mock(MockStore {
        panic: true,
        discover: true,
        ..Default::default()
    });
    let status = svc
        .query_services(req(pb::ServiceQueryRequest::default()))
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::Internal);
    assert_eq!(status.message(), "internal error");
    assert_eq!(
        svc.get_discover_policies(req(pb::DiscoverPoliciesRequest::default()))
            .await
            .unwrap_err()
            .code(),
        Code::Internal
    );
}
