mod common;

use common::*;
use speedle_api::{
    ads::{PolicyEvaluator, Reason},
    pms::{
        EventType, Function, Permission, Policy, PolicyStore, RolePolicy, Service,
        StoreChangeEvent, StoreEventContent, StoreUpdateData, SyncReloadData, DENY, GRANT,
    },
    ErrorCode,
};
use speedle_eval::{
    compile_condition, new_from_policy_store, new_with_store_and_options, EvaluatorOptions,
    ExpressionCache, PolicyCacheData, RolePolicyCacheData,
};
use std::collections::{BTreeMap, HashSet};

#[test]
fn expression_cache_refcounting_and_ascii_perl_classes() {
    let mut cache = ExpressionCache::default();
    assert_eq!(cache.size(), 0);
    cache.acquire("/books/x/.*");
    cache.acquire("/books/x/.*");
    cache.acquire("/books/y/.*");
    assert_eq!(cache.size(), 2);

    cache.release("/books/x/.*");
    assert_eq!(cache.size(), 2);
    cache.release("/books/x/.*");
    assert_eq!(cache.size(), 1);
    cache.release("/missing/.*");
    assert_eq!(cache.size(), 1);
    cache.release("/books/y/.*");
    assert_eq!(cache.size(), 0);

    // Matching semantics (cached, uncached miss, invalid regex)
    let cases = [
        ("/books/x/.*", "/books/x/1", Ok(true)),
        ("/books/x/.*", "/shelf/books/x/1", Ok(true)),
        ("^/books/x/.*", "/shelf/books/x/1", Ok(false)),
        ("/books/[0-9]+$", "/books/12", Ok(true)),
        ("/books/[0-9]+$", "/books/12a", Ok(false)),
        ("/books/(", "/books/(", Err(())),
    ];
    let mut populated = ExpressionCache::default();
    for (expr, _, _) in &cases {
        populated.acquire(expr);
    }
    let empty = ExpressionCache::default();
    for (expr, s, want) in &cases {
        for m in [&populated, &empty] {
            let got = m.match_string(expr, s);
            match want {
                Ok(b) => assert_eq!(got.unwrap(), *b, "expr={expr} s={s}"),
                Err(()) => assert!(got.is_err(), "expr={expr} should fail"),
            }
        }
    }

    // ASCII Perl classes & \Q...\E & trailing backslash (Go regexp parity)
    assert!(empty.match_string(r"^\w+$", "abc_123").unwrap());
    assert!(!empty.match_string(r"^\w+$", "café").unwrap()); // ASCII \w must not match é
    assert!(empty.match_string(r"^\W+$", "é!").unwrap());
    assert!(empty.match_string(r"^\d+$", "09").unwrap());
    assert!(!empty.match_string(r"^\d+$", "٢").unwrap()); // Arabic-Indic digit
    assert!(empty.match_string(r"^\D+$", "abc").unwrap());
    assert!(empty.match_string(r"^\s+$", " \t\n\r\x0c").unwrap());
    assert!(empty.match_string(r"^\S+$", "abc").unwrap());
    assert!(empty.match_string(r"\bword\b", "a word b").unwrap());
    assert!(empty.match_string(r"\Bword\B", "awordb").unwrap());
    assert!(empty.match_string(r"^\Q[a+b](c)\E$", "[a+b](c)").unwrap());
    assert!(!empty.match_string(r"^\Q[a+b](c)\E$", "a").unwrap());
    assert!(empty.match_string(r"^a\.b$", "a.b").unwrap());
    assert!(empty.match_string(r"\\", r"\").is_ok());
    assert!(empty.match_string(r"\", r"\").is_err());
}

fn expr_policy(id: &str, exprs: &[&str]) -> Policy {
    Policy {
        id: id.into(),
        name: id.into(),
        effect: GRANT.into(),
        principals: vec![vec!["user:alice".into()]],
        permissions: exprs
            .iter()
            .map(|e| Permission {
                resource_expression: (*e).into(),
                actions: vec!["read".into()],
                ..Permission::default()
            })
            .collect(),
        ..Policy::default()
    }
}

#[test]
fn policy_cache_radix_prefix_suffix_and_fallback() {
    let empty_cache = PolicyCacheData::default();
    assert!(empty_cache.is_empty());

    let p1 = Policy {
        id: "p1".into(),
        effect: GRANT.into(),
        principals: vec![vec!["user:william.cai".into(), "group:Dev".into()]],
        permissions: vec![Permission {
            resource_expression: "k8s:.*:(dev|qa)/core/pods/.*".into(),
            actions: vec!["*".into()],
            ..Permission::default()
        }],
        ..Policy::default()
    };
    let p2 = Policy {
        id: "p2".into(),
        effect: GRANT.into(),
        principals: vec![vec!["user:jianz".into(), "group:Dev".into()]],
        permissions: vec![Permission {
            resource: "/tmp/abc/test".into(),
            actions: vec!["*".into()],
            ..Permission::default()
        }],
        ..Policy::default()
    };
    let p3 = Policy {
        id: "p3".into(),
        effect: GRANT.into(),
        principals: vec![vec!["user:Bill".into(), "group:Dev".into()]],
        permissions: vec![Permission {
            actions: vec!["*".into()],
            ..Permission::default()
        }],
        ..Policy::default()
    };

    let cache = PolicyCacheData::new(&[p1, p2, p3]);
    assert!(!cache.is_empty());
    assert_eq!(cache.candidates(&["group:Dev".into()], None), vec![0, 1, 2]);
    assert_eq!(
        cache.candidates(&["group:Dev".into()], Some("/tmp/abc/test")),
        vec![1, 2]
    );
    assert_eq!(
        cache.candidates(&["group:Dev".into()], Some("k8s:.123:dev/core/pods/.abc")),
        vec![0, 2]
    );

    // Prefix, suffix, split-radix, wildcard, exact, and no-principal policies
    let policies = vec![
        expr_policy("0", &["k8s/core/pods/.*"]),         // unanchored -> regex fallback
        expr_policy("1", &["^k8s/core/pods/.*$"]),       // radix prefix
        expr_policy("2", &["^k8s/core/nodes/.*$"]),      // radix prefix split at pods/nodes
        expr_policy("3", &["^k8s/core/.*"]),             // radix prefix shorter than existing node
        expr_policy("4", &["^k8s/core/pods/v1/.*"]),     // radix prefix extending existing node
        expr_policy("5", &[".*k8s/core/pods/$"]),        // radix suffix
        expr_policy("6", &["^.*k8s/core/pods/$"]),       // radix suffix
        expr_policy("7", &[".*k8s/core/nodes/$"]),       // radix suffix split
        expr_policy("8", &[".*"]),                       // wildcard any
        expr_policy("9", &["^.*$"]),                     // wildcard any
        Policy {
            id: "10".into(),
            effect: GRANT.into(),
            principals: vec![], // anonymous/any principal
            permissions: vec![],
            ..Policy::default()
        },
        Policy {
            id: "11".into(),
            effect: GRANT.into(),
            principals: vec![vec!["user:single".into()]],
            permissions: vec![Permission {
                resource: "/exact".into(),
                ..Permission::default()
            }],
            ..Policy::default()
        },
        Policy {
            id: "12".into(),
            effect: GRANT.into(),
            principals: vec![vec!["user:single_any".into()]],
            permissions: vec![],
            ..Policy::default()
        },
    ];
    let pc = PolicyCacheData::new(&policies);
    assert_eq!(pc.expressions.size(), 10);

    let got_pods: HashSet<_> = pc
        .candidates(&["user:alice".into()], Some("k8s/core/pods/v1/p1"))
        .into_iter()
        .collect();
    assert_eq!(got_pods, HashSet::from([0, 1, 3, 4, 8, 9, 10]));

    let got_suffix: HashSet<_> = pc
        .candidates(&["user:alice".into()], Some("site/k8s/core/pods/"))
        .into_iter()
        .collect();
    assert_eq!(got_suffix, HashSet::from([0, 5, 6, 8, 9, 10]));

    let got_nodes_suffix: HashSet<_> = pc
        .candidates(&["user:alice".into()], Some("site/k8s/core/nodes/"))
        .into_iter()
        .collect();
    assert_eq!(got_nodes_suffix, HashSet::from([7, 8, 9, 10]));

    // Single-policy principal bucket fast-path
    assert_eq!(
        pc.candidates(&["user:single".into()], Some("/exact")),
        vec![10, 11]
    );
    assert_eq!(
        pc.candidates(&["user:single".into()], Some("/other")),
        vec![10]
    );
    assert_eq!(
        pc.candidates(&["user:single_any".into()], Some("/other")),
        vec![10, 12]
    );
    assert_eq!(pc.candidates(&["user:single".into()], None), vec![10, 11]);
}

#[test]
fn role_policy_cache_and_expressions() {
    let rps = vec![
        RolePolicy {
            id: "r1".into(),
            effect: GRANT.into(),
            roles: vec!["role1".into()],
            principals: vec!["group:Dev".into()],
            resource_expressions: vec!["k8s/core/pods/.*".into()],
            ..RolePolicy::default()
        },
        RolePolicy {
            id: "r2".into(),
            effect: GRANT.into(),
            roles: vec!["role2".into()],
            principals: vec!["group:Dev".into()],
            resource_expressions: vec!["^k8s/core/pods/.*$".into()],
            ..RolePolicy::default()
        },
        RolePolicy {
            id: "r3".into(),
            effect: GRANT.into(),
            roles: vec!["role3".into()],
            principals: vec!["group:Dev".into()],
            resource_expressions: vec![".*k8s/core/pods/".into()],
            ..RolePolicy::default()
        },
        RolePolicy {
            id: "r4".into(),
            effect: GRANT.into(),
            roles: vec!["role4".into()],
            principals: vec!["group:Dev".into()],
            resource_expressions: vec!["^.*k8s/core/pods/$".into()],
            ..RolePolicy::default()
        },
        RolePolicy {
            id: "r5".into(),
            effect: GRANT.into(),
            roles: vec!["role5".into()],
            principals: vec!["group:Dev".into()],
            resource_expressions: vec![".*".into()],
            ..RolePolicy::default()
        },
        RolePolicy {
            id: "r6".into(),
            effect: GRANT.into(),
            roles: vec!["role6".into()],
            principals: vec!["group:Dev".into()],
            resource_expressions: vec!["^.*$".into()],
            ..RolePolicy::default()
        },
        RolePolicy {
            id: "r7".into(),
            effect: GRANT.into(),
            roles: vec!["role7".into()],
            principals: vec!["group:Dev".into()],
            resources: vec!["/tmp/abc/test".into()],
            ..RolePolicy::default()
        },
        RolePolicy {
            id: "r8".into(),
            effect: GRANT.into(),
            roles: vec!["role8".into()],
            principals: vec!["group:Dev".into()],
            ..RolePolicy::default()
        },
    ];
    let rpc = RolePolicyCacheData::new(&rps);
    assert!(!rpc.is_empty());
    assert_eq!(
        rpc.candidates(&["group:Dev".into()], "k8s/core/pods/resource1")
            .len(),
        6
    );
    assert_eq!(rpc.candidates(&["group:Dev".into()], "/tmp/abc/test").len(), 4);
    assert_eq!(
        rpc.candidates(&["group:Dev".into()], "site1/k8s/core/pods/")
            .len(),
        6
    );

    // compile_condition checks
    let fns = speedle_condexpr::builtin_functions();
    assert!(compile_condition("", &fns, false).unwrap().is_none());
    let expr = compile_condition("a + 1 == 2", &fns, false)
        .unwrap()
        .unwrap();
    assert!(!expr.tokens().is_empty());
    let dropped = compile_condition("a + 1 == 2", &fns, true)
        .unwrap()
        .unwrap();
    assert!(dropped.tokens().is_empty());

    let deep_cond = format!("{}true{}", "(".repeat(10000), ")".repeat(10000));
    assert_eq!(
        compile_condition(&deep_cond, &fns, false)
            .unwrap_err()
            .code(),
        ErrorCode::EvalEngineError
    );
}

#[tokio::test]
async fn store_change_events_and_sync_reload() {
    let store = MockStore::new(PolicyStore::default());
    let eval = new_with_store_and_options(store.clone(), EvaluatorOptions::default())
        .await
        .unwrap();

    // ServiceAdd
    eval.apply_store_change(StoreChangeEvent::new(
        EventType::ServiceAdd,
        1,
        StoreEventContent::Service(Box::new(Service {
            name: "app".into(),
            policies: vec![make_grant_policy("1", "alice", "r1", &["read"])],
            ..Service::default()
        })),
    ))
    .await
    .unwrap();
    assert_decision(
        &eval,
        &alice_ctx("app", "r1", "read"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;

    // PolicyAdd (including unknown service ignored)
    eval.apply_store_change(StoreChangeEvent::new(
        EventType::PolicyAdd,
        2,
        StoreEventContent::Policies(vec![
            StoreUpdateData {
                service_name: "app".into(),
                data: make_grant_policy("2", "bob", "r2", &["read"]),
            },
            StoreUpdateData {
                service_name: "nope".into(),
                data: make_grant_policy("3", "bob", "r3", &["read"]),
            },
        ]),
    ))
    .await
    .unwrap();
    assert_decision(
        &eval,
        &req_ctx("app", Some(make_subject(&[("user", "bob", "")])), "r2", "read"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;

    // RolePolicyAdd & RolePolicyDelete
    let admin_pol = Policy {
        id: "4".into(),
        effect: GRANT.into(),
        principals: vec![vec!["role:admin".into()]],
        permissions: vec![Permission {
            resource: "r4".into(),
            actions: vec!["write".into()],
            ..Permission::default()
        }],
        ..Policy::default()
    };
    let rp = make_role_policy("5", GRANT, &["admin"], &["user:carol"]);
    eval.apply_store_change(StoreChangeEvent::new(
        EventType::PolicyAdd,
        3,
        StoreEventContent::Policies(vec![StoreUpdateData {
            service_name: "app".into(),
            data: admin_pol,
        }]),
    ))
    .await
    .unwrap();
    eval.apply_store_change(StoreChangeEvent::new(
        EventType::RolePolicyAdd,
        4,
        StoreEventContent::RolePolicies(vec![
            StoreUpdateData {
                service_name: "app".into(),
                data: rp.clone(),
            },
            StoreUpdateData {
                service_name: "nope".into(),
                data: rp.clone(),
            },
        ]),
    ))
    .await
    .unwrap();
    let carol = req_ctx(
        "app",
        Some(make_subject(&[("user", "carol", "")])),
        "r4",
        "write",
    );
    assert!(eval.is_allowed(&carol).await.allowed);

    eval.apply_store_change(StoreChangeEvent::new(
        EventType::RolePolicyDelete,
        5,
        StoreEventContent::RolePolicies(vec![StoreUpdateData {
            service_name: "app".into(),
            data: rp,
        }]),
    ))
    .await
    .unwrap();
    assert!(!eval.is_allowed(&carol).await.allowed);

    // PolicyDelete
    eval.apply_store_change(StoreChangeEvent::new(
        EventType::PolicyDelete,
        6,
        StoreEventContent::Policies(vec![StoreUpdateData {
            service_name: "app".into(),
            data: make_grant_policy("2", "bob", "r2", &["read"]),
        }]),
    ))
    .await
    .unwrap();
    assert!(
        !eval
            .is_allowed(&req_ctx(
                "app",
                Some(make_subject(&[("user", "bob", "")])),
                "r2",
                "read",
            ))
            .await
            .allowed
    );

    // ServiceDelete
    eval.apply_store_change(StoreChangeEvent::new(
        EventType::ServiceDelete,
        7,
        StoreEventContent::ServiceNames(vec!["app".into()]),
    ))
    .await
    .unwrap();
    assert!(!eval
        .runtime_policy_store()
        .runtime_services
        .contains_key("app"));

    // SyncReload success
    let next_snap = PolicyStore {
        functions: vec![Function {
            name: "newf".into(),
            func_url: "http://127.0.0.1:1".into(),
            ..Function::default()
        }],
        services: vec![
            Service {
                name: "app".into(),
                policies: vec![Policy {
                    id: "2".into(),
                    effect: GRANT.into(),
                    principals: vec![vec!["role:new".into()]],
                    permissions: vec![Permission {
                        resource: "r".into(),
                        actions: vec!["read".into()],
                        ..Permission::default()
                    }],
                    ..Policy::default()
                }],
                role_policies: vec![make_role_policy("12", GRANT, &["new"], &["user:bob"])],
                ..Service::default()
            },
            Service {
                name: "added".into(),
                ..Service::default()
            },
        ],
    };
    store.state.lock().snapshot = next_snap;
    eval.sync_runtime_cache(SyncReloadData {
        services: vec!["app".into(), "added".into()],
        policies: BTreeMap::from([(2, "app".into())]),
        role_policies: BTreeMap::from([(12, "app".into())]),
        functions: vec!["newf".into()],
    })
    .await
    .unwrap();
    assert!(
        eval.is_allowed(&req_ctx(
            "app",
            Some(make_subject(&[("user", "bob", "")])),
            "r",
            "read",
        ))
        .await
        .allowed
    );
    assert!(eval.runtime_policy_store().functions.contains_key("newf"));
    assert!(eval
        .runtime_policy_store()
        .runtime_services
        .contains_key("added"));

    // SyncReload again keeping already-cached items
    eval.sync_runtime_cache(SyncReloadData {
        services: vec!["app".into(), "added".into()],
        policies: BTreeMap::from([(2, "app".into())]),
        role_policies: BTreeMap::from([(12, "app".into())]),
        functions: vec!["newf".into()],
    })
    .await
    .unwrap();

    // SyncReload error cases poison cache -> fail closed until FullReload
    for bad in [
        SyncReloadData {
            services: vec!["app".into(), "missing".into()],
            ..SyncReloadData::default()
        },
        SyncReloadData {
            services: vec!["app".into()],
            policies: BTreeMap::from([(999, "app".into())]),
            ..SyncReloadData::default()
        },
        SyncReloadData {
            services: vec!["app".into()],
            policies: BTreeMap::from([(2, "missing_svc".into())]),
            ..SyncReloadData::default()
        },
        SyncReloadData {
            services: vec!["app".into()],
            role_policies: BTreeMap::from([(999, "app".into())]),
            ..SyncReloadData::default()
        },
        SyncReloadData {
            services: vec!["app".into()],
            role_policies: BTreeMap::from([(12, "missing_svc".into())]),
            ..SyncReloadData::default()
        },
        SyncReloadData {
            services: vec!["app".into()],
            functions: vec!["missing_fn".into()],
            ..SyncReloadData::default()
        },
    ] {
        assert!(eval.sync_runtime_cache(bad).await.is_err());
        let d = eval
            .is_allowed(&req_ctx(
                "app",
                Some(make_subject(&[("user", "bob", "")])),
                "r",
                "read",
            ))
            .await;
        assert!(!d.allowed);
        assert_eq!(d.reason, Reason::ErrorInEvaluation);
        assert_eq!(d.error.unwrap().code(), ErrorCode::EvalCacheError);
    }

    // Recover via FullReload with inline snapshot
    let recovered_snap = PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            policies: vec![Policy {
                id: "abc".into(),
                effect: GRANT.into(),
                principals: vec![vec!["user:alice".into()]],
                permissions: vec![Permission {
                    resource: "r".into(),
                    actions: vec!["read".into()],
                    ..Permission::default()
                }],
                ..Policy::default()
            }],
            role_policies: vec![make_role_policy("xyz", DENY, &["x"], &["user:alice"])],
            ..Service::default()
        }],
    };
    eval.apply_store_change(StoreChangeEvent::full_reload(0, Some(recovered_snap)))
        .await
        .unwrap();
    assert!(eval.is_allowed(&alice_ctx("app", "r", "read")).await.allowed);

    // Non-numeric policy ID in SyncReload fails with EvalCacheError
    let err = eval
        .sync_runtime_cache(SyncReloadData {
            services: vec!["app".into()],
            ..SyncReloadData::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::EvalCacheError);

    // Recover with valid numeric IDs, then test non-numeric role policy ID
    eval.apply_store_change(StoreChangeEvent::full_reload(
        0,
        Some(PolicyStore {
            functions: vec![],
            services: vec![Service {
                name: "app".into(),
                policies: vec![make_grant_policy("1", "alice", "r", &["read"])],
                role_policies: vec![make_role_policy("xyz", GRANT, &["r"], &["user:alice"])],
                ..Service::default()
            }],
        }),
    ))
    .await
    .unwrap();
    let err2 = eval
        .sync_runtime_cache(SyncReloadData {
            services: vec!["app".into()],
            policies: BTreeMap::from([(1, "app".into())]),
            ..SyncReloadData::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err2.code(), ErrorCode::EvalCacheError);

    // Memory-only evaluator FullReload(None) & SyncReload error
    let mem = new_from_policy_store(PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            policies: vec![make_grant_policy("1", "alice", "r", &["read"])],
            ..Service::default()
        }],
    })
    .unwrap();
    mem.apply_store_change(StoreChangeEvent::full_reload(0, None))
        .await
        .unwrap();
    assert!(mem.is_allowed(&alice_ctx("app", "r", "read")).await.allowed);
    assert_eq!(
        mem.sync_runtime_cache(SyncReloadData::default())
            .await
            .unwrap_err()
            .code(),
        ErrorCode::EvalCacheError
    );
    assert_eq!(
        mem.apply_store_change(StoreChangeEvent::new(
            EventType::FullReload,
            0,
            StoreEventContent::ServiceNames(vec![]),
        ))
        .await
        .unwrap_err()
        .code(),
        ErrorCode::EvalCacheError
    );
    assert_eq!(
        mem.apply_store_change(StoreChangeEvent::new(
            EventType::SyncReload,
            0,
            StoreEventContent::None,
        ))
        .await
        .unwrap_err()
        .code(),
        ErrorCode::EvalCacheError
    );
    assert_eq!(
        mem.apply_store_change(StoreChangeEvent::new(
            EventType::PolicyAdd,
            0,
            StoreEventContent::None,
        ))
        .await
        .unwrap_err()
        .code(),
        ErrorCode::EvalCacheError
    );
}
