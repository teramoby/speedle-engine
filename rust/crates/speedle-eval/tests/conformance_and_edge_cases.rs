#![cfg(feature = "http-funcs")]

mod common;

use common::*;
use serde_json::json;
use speedle_api::{
    ads::{PolicyEvaluator, Principal, Reason, Subject, PRINCIPAL_TYPE_ROLE},
    pms::{
        storage_change_channel, Function, Permission, Policy, PolicyStore, RolePolicy, Service,
        StoreChangeEvent, SyncReloadData, DENY, GRANT,
    },
    ErrorCode,
};
use speedle_eval::{
    custom_function_types::check_custom_function_arguments,
    new_from_file, new_from_policy_store, new_from_store, new_with_store_and_options,
    EvaluatorOptions, FuncResultCache,
};
use std::{
    collections::{BTreeMap, HashSet},
    path::PathBuf,
    time::Duration,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

#[tokio::test]
async fn testdata_corpora_and_builtin_authorization() {
    // 1. Built-in math & set functions + invalid nested/map set attributes (feature_regression_test.go)
    let builtins: &[(&str, bool)] = &[
        ("Sqrt(4) == 2", true),
        ("Sqrt(9) == 2", false),
        ("Max(1, 5, 3) == 5", true),
        ("Min(1, 5, 3) == 1", true),
        ("Sum(1, 2, 3) == 6", true),
        ("Avg(2, 4, 6) == 4", true),
        ("IsSubSet(('a', 'b'), ('a', 'b', 'c'))", true),
        ("IsSubSet(('a', 'd'), ('a', 'b', 'c'))", false),
    ];
    let policies: Vec<Policy> = builtins
        .iter()
        .enumerate()
        .map(|(i, (expr, _))| Policy {
            id: format!("b{i}"),
            effect: GRANT.into(),
            permissions: vec![Permission {
                resource: format!("r{i}"),
                actions: vec!["read".into()],
                ..Default::default()
            }],
            condition: (*expr).into(),
            ..Default::default()
        })
        .collect();
    let eval = new_from_policy_store(PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "feature-functions".into(),
            policies,
            ..Default::default()
        }],
    })
    .unwrap();
    for (i, (_, want)) in builtins.iter().enumerate() {
        let d = eval
            .is_allowed(&req_ctx("feature-functions", None, &format!("r{i}"), "read"))
            .await;
        assert_eq!(d.allowed, *want);
        assert!(d.error.is_none());
    }

    // Embedded callers supplying nested/map values to IsSubSet fail cleanly without panic
    for bad_x in [json!([["a"]]), json!([{"a": 1}])] {
        let e = eval_from_json(
            r#"{"services":[{"name":"app","policies":[{"id":"p","effect":"grant","permissions":[{"resource":"book","actions":["read"]}],"condition":"IsSubSet(x,x)"}]}]}"#,
        );
        let mut ctx = alice_ctx("app", "book", "read");
        ctx.attributes.insert("x".into(), bad_x);
        let d = e.is_allowed(&ctx).await;
        assert!(!d.allowed);
        assert!(d.error.is_none());
    }

    // 2. Load testdata/engine-policy-conditions.txt and testdata/condition-conformance-expressions.txt
    let root = repo_root();
    let engine_conds =
        std::fs::read_to_string(root.join("pkg/eval/testdata/engine-policy-conditions.txt"))
            .unwrap();
    let conf_conds = std::fs::read_to_string(
        root.join("pkg/eval/testdata/condition-conformance-expressions.txt"),
    )
    .unwrap();
    let dummy_fn = Function {
        name: "f".into(),
        func_url: "http://127.0.0.1:1".into(),
        ..Function::default()
    };
    let mut all_funcs = vec![dummy_fn];
    for name in ["boom", "isOpen", "testsum", "testsum1"] {
        all_funcs.push(Function {
            name: name.into(),
            func_url: "http://127.0.0.1:1".into(),
            ..Function::default()
        });
    }
    let mut corpus_policies = Vec::new();
    for (idx, line) in engine_conds
        .lines()
        .chain(conf_conds.lines())
        .filter(|l| !l.trim().is_empty())
        .enumerate()
    {
        corpus_policies.push(Policy {
            id: format!("c{idx}"),
            effect: GRANT.into(),
            permissions: vec![Permission {
                resource: format!("/c/{idx}"),
                actions: vec!["get".into()],
                ..Default::default()
            }],
            condition: line.to_string(),
            ..Default::default()
        });
    }
    let corpus_eval = new_from_policy_store(PolicyStore {
        functions: all_funcs,
        services: vec![Service {
            name: "corpus".into(),
            policies: corpus_policies,
            ..Default::default()
        }],
    })
    .unwrap();
    // Spot-check constant expressions from corpus
    let mut ctx = alice_ctx("corpus", "/c/8", "get"); // 1 + 2 == 3
    ctx.attributes = BTreeMap::from([("x".into(), json!(5.0)), ("a".into(), json!(1.0))]);
    assert!(corpus_eval.is_allowed(&ctx).await.allowed);
}

#[tokio::test]
async fn factory_new_from_store_and_file_store_methods() {
    let tmp = TempDirGuard::new("speedle_eval_file_ops");
    let json_path = tmp.0.join("store.json");
    let ps = PolicyStore {
        functions: vec![Function {
            name: "fn1".into(),
            func_url: "http://127.0.0.1:1".into(),
            ..Function::default()
        }],
        services: vec![Service {
            name: "app".into(),
            policies: vec![make_grant_policy("1", "alice", "book", &["read"])],
            role_policies: vec![make_role_policy("2", GRANT, &["r1"], &["user:alice"])],
            ..Service::default()
        }],
    };
    std::fs::write(&json_path, serde_json::to_string(&ps).unwrap()).unwrap();

    // Exercise FileSource ADS methods (store_type, as_health_checker, get_policy, get_role_policy, get_function)
    let file_eval = new_from_file(&json_path, true).await.unwrap();
    let ds = file_eval.distribution_store().unwrap();
    assert_eq!(ds.store_type(), "file");
    assert!(ds.as_health_checker().is_some());
    ds.as_health_checker().unwrap().check_health().await.unwrap();
    assert_eq!(ds.get_policy("app", "1").await.unwrap().id, "1");
    assert_eq!(ds.get_role_policy("app", "2").await.unwrap().id, "2");
    assert_eq!(ds.get_function("fn1").await.unwrap().name, "fn1");
    assert_eq!(
        ds.get_policy("app", "missing").await.unwrap_err().code(),
        ErrorCode::EntityNotFound
    );
    assert_eq!(
        ds.get_role_policy("app", "missing").await.unwrap_err().code(),
        ErrorCode::EntityNotFound
    );
    assert_eq!(
        ds.get_function("missing").await.unwrap_err().code(),
        ErrorCode::EntityNotFound
    );

    // SyncReload via FileSource
    file_eval
        .sync_runtime_cache(SyncReloadData {
            services: vec!["app".into()],
            policies: BTreeMap::from([(1, "app".into())]),
            role_policies: BTreeMap::from([(2, "app".into())]),
            functions: vec!["fn1".into()],
        })
        .await
        .unwrap();

    // Delete file while watching -> FileSource::watch emits StoreUnavailable -> evaluator fails closed
    std::fs::remove_file(&json_path).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let d = file_eval.is_allowed(&alice_ctx("app", "book", "read")).await;
        if !d.allowed && d.error.is_some() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "deleted file did not fail closed");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    file_eval.close().await.unwrap();

    // new_from_store convenience constructor
    let store = MockStore::new(ps);
    let eval = new_from_store(store).await.unwrap();
    assert!(eval.is_allowed(&alice_ctx("app", "book", "read")).await.allowed);
    eval.close().await.unwrap();
}

#[tokio::test]
async fn targeted_edge_branches_for_high_coverage() {
    // 1. FuncResultCache::default()
    let def_cache = FuncResultCache::default();
    assert!(def_cache.is_empty());

    // 2. check_custom_function_arguments fallback error (with [] param, unmatched trailing/missing)
    let fn_list = Function {
        name: "f".into(),
        params: vec!["numeric[]".into(), "bool".into()],
        ..Function::default()
    };
    let err = check_custom_function_arguments(&fn_list, &[json!([1])]).unwrap_err();
    assert!(err.to_string().contains("do not match"));

    // 3. Policy with duplicate principal in same rule, unknown effect, invalid condition calling custom func
    let ps = PolicyStore {
        functions: vec![Function {
            name: "f".into(),
            func_url: "http://127.0.0.1:1".into(),
            ..Function::default()
        }],
        services: vec![Service {
            name: "app".into(),
            policies: vec![
                Policy {
                    id: "dup".into(),
                    effect: "unknown_effect".into(),
                    principals: vec![vec!["user:alice".into()], vec!["user:alice".into()]],
                    permissions: vec![Permission {
                        resource: "r".into(),
                        actions: vec!["read".into()],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                Policy {
                    id: "bad_cond_cf".into(),
                    effect: GRANT.into(),
                    principals: vec![vec!["user:alice".into()]],
                    permissions: vec![Permission {
                        resource: "bad".into(),
                        actions: vec!["read".into()],
                        ..Default::default()
                    }],
                    condition: "f( + )".into(),
                    ..Default::default()
                },
            ],
            role_policies: vec![
                RolePolicy {
                    id: "rp_miss_res".into(),
                    effect: GRANT.into(),
                    roles: vec!["r1".into()],
                    principals: vec!["user:alice".into()],
                    resources: vec!["/other".into()],
                    ..Default::default()
                },
                RolePolicy {
                    id: "rp_root".into(),
                    effect: GRANT.into(),
                    roles: vec!["r_root".into()],
                    principals: vec!["user:alice".into()],
                    ..Default::default()
                },
                RolePolicy {
                    id: "rp_deny_unused".into(),
                    effect: DENY.into(),
                    roles: vec!["nonexistent_role".into()],
                    principals: vec!["role:r_root".into()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
    };
    let eval = new_from_policy_store(ps).unwrap();

    // Subject with role principal type (ignored in principals() unless user/entity/group) + condition
    let mut ctx = req_ctx(
        "app",
        Some(Subject {
            principals: vec![
                Principal {
                    principal_type: PRINCIPAL_TYPE_ROLE.into(),
                    name: "ignored".into(),
                    idd: String::new(),
                },
                Principal {
                    principal_type: "user".into(),
                    name: "alice".into(),
                    idd: String::new(),
                },
            ],
            ..Default::default()
        }),
        "r",
        "read",
    );
    assert!(!eval.is_allowed(&ctx).await.allowed);

    ctx.resource = "bad".into();
    let d_bad = eval.is_allowed(&ctx).await;
    assert!(!d_bad.allowed);
    assert_eq!(d_bad.reason, Reason::ErrorInEvaluation);

    // 4. Role graph random reference check (seed 18, 120)
    let mut rps = vec![
        make_role_policy("root", GRANT, &["r0", "leaf"], &["user:alice"]),
        make_role_policy("deny_leaf", DENY, &["leaf"], &["user:alice"]),
    ];
    let mut edges: Vec<(usize, usize)> = Vec::new();
    let mut x = 1234567u64;
    for i in 0..16 {
        for j in 0..16 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            if (x >> 32).is_multiple_of(10) {
                edges.push((i, j));
                rps.push(make_role_policy(
                    &format!("e_{i}_{j}"),
                    GRANT,
                    &[&format!("r{j}")],
                    &[&format!("role:r{i}")],
                ));
            }
        }
    }
    let mut expected = HashSet::from(["r0".to_string()]);
    loop {
        let mut changed = false;
        for &(i, j) in &edges {
            if expected.contains(&format!("r{i}")) && expected.insert(format!("r{j}")) {
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let graph_eval = new_from_policy_store(PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            role_policies: rps,
            ..Default::default()
        }],
    })
    .unwrap();
    let got: HashSet<String> = graph_eval
        .get_all_granted_roles(&alice_ctx("app", "", ""))
        .await
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(got, expected);

    // 5. store_health: probe without health checker, FullReload read failure, watch restart failure recovery
    let store_no_health = MockStore::with_state(|s| {
        s.expose_health = false;
        s.snapshot = PolicyStore {
            functions: vec![],
            services: vec![Service {
                name: "app".into(),
                policies: vec![make_grant_policy("1", "alice", "book", &["read"])],
                ..Default::default()
            }],
        };
    });
    let e_nh = new_with_store_and_options(store_no_health.clone(), EvaluatorOptions::default())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1050)).await;
    assert!(e_nh.is_allowed(&alice_ctx("app", "book", "read")).await.allowed);

    // FullReload read failure -> read_failed branch -> marks unavailable
    store_no_health.state.lock().read_err = Some("db offline".into());
    assert!(e_nh
        .apply_store_change(StoreChangeEvent::full_reload(0, None))
        .await
        .is_err());
    assert!(!e_nh.is_allowed(&alice_ctx("app", "book", "read")).await.allowed);
    e_nh.close().await.unwrap();

    // Watch restart where watch() fails first, then succeeds, and refresh() fails once before succeeding
    let (mut tx1, rx1) = storage_change_channel(4);
    let (_tx2, rx2) = storage_change_channel(4);
    let store_retry = MockStore::with_state(|s| {
        s.next_watch = Some(rx1);
        s.snapshot = PolicyStore {
            functions: vec![],
            services: vec![Service {
                name: "app".into(),
                policies: vec![make_grant_policy("1", "alice", "book", &["read"])],
                ..Default::default()
            }],
        };
    });
    let e_retry = new_with_store_and_options(
        store_retry.clone(),
        EvaluatorOptions::default().with_watch(true),
    )
    .await
    .unwrap();

    {
        let mut st = store_retry.state.lock();
        st.watch_err = Some("watch down".into());
        st.read_err = Some("read down".into());
    }
    tx1.try_send(StoreChangeEvent::store_unavailable()).unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;

    // Now allow watch() to succeed while read_err is still failing -> tests refresh err on restart
    {
        let mut st = store_retry.state.lock();
        st.watch_err = None;
        st.next_watch = Some(rx2);
    }
    tokio::time::sleep(Duration::from_millis(1200)).await;

    // Restore read_err -> watch restart & probe recover.
    // The failed refresh above re-armed the restart, so rx2 has already been
    // dropped; the mock's default watch() returns a channel whose sender is
    // gone, and a closed stream (correctly) fails the engine closed again.
    // Hand out a live channel so the recovered watch stays healthy.
    let (_tx3, rx3) = storage_change_channel(4);
    {
        let mut st = store_retry.state.lock();
        st.read_err = None;
        st.next_watch = Some(rx3);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let mut last_d;
    loop {
        last_d = e_retry.is_allowed(&alice_ctx("app", "book", "read")).await;
        if last_d.allowed {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            // Take the (non-reentrant) parking_lot lock exactly once: locking it
            // repeatedly inside one format expression self-deadlocks.
            let (reads, watches, stops) = {
                let st = store_retry.state.lock();
                (st.read_calls, st.watch_calls, st.stop_calls)
            };
            panic!(
                "watch retry did not recover: last={last_d:?}, \
                 state=(reads={reads}, watches={watches}, stops={stops})"
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    e_retry.close().await.unwrap();
}
