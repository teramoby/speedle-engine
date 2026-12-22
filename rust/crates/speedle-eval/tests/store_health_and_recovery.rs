#![cfg(feature = "http-funcs")]

mod common;

use async_trait::async_trait;
use common::*;
use serde_json::{json, Value};
use speedle_api::{
    ads::{Diagnose, Discover, PolicyEvaluator, Reason, RequestContext},
    ext::CustomerFunctionRequest,
    pms::{
        storage_change_channel, EventType, Function, Policy, PolicyStore, PolicyStoreManagerADS,
        PolicyStoreWatcher, RolePolicy, Service, StorageChangeChannel, StoreChangeEvent,
        StoreEventContent, StoreHealthChecker, StoreUpdateData, SyncReloadData, GRANT,
    },
    ErrorCode, SpeedleError,
};
use speedle_eval::{
    new_from_file, new_from_policy_store, new_from_policy_store_with_options,
    new_with_store_and_options, EvaluatorOptions, HostFunctionCaller, TokenAsserter,
};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

fn nested_json_depth(depth: usize, array: bool) -> Value {
    let mut v = json!(1);
    for _ in 1..depth {
        v = if array {
            json!([v])
        } else {
            json!({"k": v})
        };
    }
    v
}

#[tokio::test]
async fn assertion_attributes_copy_commit_isolation_and_depth_limit() {
    // 1. Failed assertion (error, panic, no-subject) must not leak mutations
    for mode in ["error", "panic", "no-subject"] {
        let eval = eval_from_json(
            r#"{"services":[{"name":"app","policies":[{"id":"p","effect":"grant","permissions":[{"resource":"book","actions":["read"]}],"condition":"isAdmin == true"}]}]}"#,
        );
        eval.set_asserter_func(move |req: &mut RequestContext| {
            req.attributes.insert("isAdmin".into(), json!(true));
            if mode == "panic" {
                panic!("assertion panic");
            }
            if mode == "no-subject" {
                req.subject = None;
                return Ok(());
            }
            Err(SpeedleError::new(ErrorCode::EvalEngineError, "bad token"))
        });

        let mut ctx = alice_ctx("app", "book", "read");
        let subj = ctx.subject.as_mut().unwrap();
        subj.token_type = "bearer".into();
        subj.token = "tok".into();
        ctx.attributes.insert("isAdmin".into(), json!(false));

        let err = eval.assert_token(&mut ctx).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::EvalEngineError);
        assert_eq!(ctx.attributes.get("isAdmin"), Some(&json!(false)));
        assert!(!ctx.subject.as_ref().unwrap().asserted);

        eval.set_token_asserter(None);
        assert!(!eval.is_allowed(&ctx).await.allowed);
    }

    // 2. Successful assertion commits attributes and sets asserted=true (without re-running)
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_bg = calls.clone();
    let eval = eval_from_json(
        r#"{"services":[{"name":"app","policies":[{"id":"p","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"r","actions":["read"]}],"condition":"isAdmin == true"}]}]}"#,
    );
    struct CountingAsserter(Arc<AtomicUsize>);
    #[async_trait]
    impl TokenAsserter for CountingAsserter {
        async fn assert_token(&self, ctx: &mut RequestContext) -> speedle_api::Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            ctx.attributes.insert("isAdmin".into(), json!(true));
            Ok(())
        }
    }
    eval.set_token_asserter(Some(Arc::new(CountingAsserter(calls_bg))));

    let mut ctx = alice_ctx("app", "r", "read");
    ctx.subject.as_mut().unwrap().token_type = "bearer".into();
    ctx.subject.as_mut().unwrap().token = "good".into();
    eval.assert_token(&mut ctx).await.unwrap();
    assert!(ctx.subject.as_ref().unwrap().asserted);
    assert_eq!(ctx.attributes.get("isAdmin"), Some(&json!(true)));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Calling assert_token again on already-asserted subject is a no-op
    eval.assert_token(&mut ctx).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(eval.is_allowed(&ctx).await.allowed);

    // Unasserted context via is_allowed runs asserter internally without mutating caller ctx
    let mut unasserted = req_ctx("app", Some(Default::default()), "r", "read");
    unasserted.subject.as_mut().unwrap().token_type = "bearer".into();
    unasserted.subject.as_mut().unwrap().token = "good".into();
    eval.set_asserter_func(|req: &mut RequestContext| {
        req.subject.as_mut().unwrap().principals.push(
            speedle_api::ads::Principal {
                principal_type: "user".into(),
                name: "alice".into(),
                idd: String::new(),
            },
        );
        req.attributes.insert("isAdmin".into(), json!(true));
        Ok(())
    });
    assert!(eval.is_allowed(&unasserted).await.allowed);
    assert!(!unasserted.subject.as_ref().unwrap().asserted);

    // 3. Depth limit 128 allowed, 129 rejected before asserter & in condition/diagnose/discover
    let called_deep = Arc::new(AtomicBool::new(false));
    let called_deep_bg = called_deep.clone();
    eval.set_asserter_func(move |_| {
        called_deep_bg.store(true, Ordering::SeqCst);
        Ok(())
    });

    let mut ctx_128 = alice_ctx("app", "r", "read");
    ctx_128.subject.as_mut().unwrap().token_type = "bearer".into();
    ctx_128.subject.as_mut().unwrap().token = "tok".into();
    ctx_128
        .attributes
        .insert("ok".into(), nested_json_depth(128, false));
    eval.assert_token(&mut ctx_128).await.unwrap();
    assert!(called_deep.load(Ordering::SeqCst));

    called_deep.store(false, Ordering::SeqCst);
    for arr in [false, true] {
        let mut ctx_129 = alice_ctx("app", "r", "read");
        ctx_129.subject.as_mut().unwrap().token_type = "bearer".into();
        ctx_129.subject.as_mut().unwrap().token = "tok".into();
        ctx_129
            .attributes
            .insert("deep".into(), nested_json_depth(129, arr));
        let err = eval.assert_token(&mut ctx_129).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::EvalEngineError);
        assert!(!called_deep.load(Ordering::SeqCst));
        assert!(!ctx_129.subject.as_ref().unwrap().asserted);
        assert!(eval.diagnose(&ctx_129).await.is_err());
    }

    // Asserter producing depth 129 post-callback is also rejected
    eval.set_asserter_func(|req: &mut RequestContext| {
        req.attributes
            .insert("deep".into(), nested_json_depth(129, true));
        Ok(())
    });
    let mut ctx_post = alice_ctx("app", "r", "read");
    ctx_post.subject.as_mut().unwrap().token_type = "bearer".into();
    ctx_post.subject.as_mut().unwrap().token = "tok".into();
    assert_eq!(
        eval.assert_token(&mut ctx_post).await.unwrap_err().code(),
        ErrorCode::EvalEngineError
    );
    assert!(!ctx_post.subject.as_ref().unwrap().asserted);
}

#[tokio::test]
async fn panic_recovery_and_factory_failure_paths() {
    // 1. Panic inside HostFunctionCaller (policy condition and role policy condition)
    let panicking_host: Arc<dyn HostFunctionCaller> =
        Arc::new(|_: &Function, _: &CustomerFunctionRequest| -> speedle_api::Result<Value> {
            panic!("secret-panic-payload");
        });
    let store = MockStore::new(PolicyStore {
        functions: vec![Function {
            name: "crash".into(),
            func_url: "https://example.invalid".into(),
            ..Function::default()
        }],
        services: vec![Service {
            name: "app".into(),
            policies: vec![
                Policy {
                    id: "fallback".into(),
                    effect: GRANT.into(),
                    principals: vec![vec!["user:alice".into()]],
                    ..Policy::default()
                },
                Policy {
                    id: "broken".into(),
                    effect: GRANT.into(),
                    principals: vec![vec!["user:alice".into()]],
                    condition: "crash()".into(),
                    ..Policy::default()
                },
            ],
            role_policies: vec![RolePolicy {
                id: "rp".into(),
                effect: GRANT.into(),
                roles: vec!["r".into()],
                principals: vec!["user:alice".into()],
                condition: "crash()".into(),
                ..RolePolicy::default()
            }],
            ..Service::default()
        }],
    });
    let eval = new_with_store_and_options(
        store.clone(),
        EvaluatorOptions::default().with_host_function_caller(panicking_host),
    )
    .await
    .unwrap();
    let d = eval.is_allowed(&alice_ctx("app", "book", "read")).await;
    assert!(!d.allowed);
    assert_eq!(d.reason, Reason::ErrorInEvaluation);
    assert!(d.error.is_some());
    assert!(eval
        .get_all_granted_roles(&alice_ctx("app", "", ""))
        .await
        .is_err());

    // Evaluator remains usable and write lock is not leaked after panic recovery
    eval.apply_store_change(StoreChangeEvent::full_reload(
        0,
        Some(PolicyStore {
            functions: vec![],
            services: vec![Service {
                name: "app".into(),
                policies: vec![make_grant_policy("healthy", "alice", "book", &["read"])],
                ..Service::default()
            }],
        }),
    ))
    .await
    .unwrap();
    assert!(eval.is_allowed(&alice_ctx("app", "book", "read")).await.allowed);

    // 2. Panic inside TokenAsserter during is_allowed
    eval.set_asserter_func(|_| panic!("asserter boom"));
    let mut tok_ctx = alice_ctx("app", "book", "read");
    tok_ctx.subject.as_mut().unwrap().token_type = "bearer".into();
    tok_ctx.subject.as_mut().unwrap().token = "tok".into();
    let d_tok = eval.is_allowed(&tok_ctx).await;
    assert!(!d_tok.allowed);
    assert_eq!(d_tok.reason, Reason::ErrorInEvaluation);
    assert_eq!(d_tok.error.unwrap().code(), ErrorCode::EvalEngineError);
    eval.set_token_asserter(None);

    // 3. Panic inside read_policy_store during refresh() recovers cleanly
    store.state.lock().panic_on_read = true;
    assert_eq!(
        eval.refresh().await.unwrap_err().code(),
        ErrorCode::EvalEngineError
    );
    store.state.lock().panic_on_read = false;

    // 4. new_from_policy_store_with_options rejects enable_watch=true
    let err = new_from_policy_store_with_options(
        PolicyStore::default(),
        EvaluatorOptions::default().with_watch(true),
    )
    .err()
    .unwrap();
    assert_eq!(err.code(), ErrorCode::ConfigError);

    // 5. Close idempotency & post-close errors
    eval.stop_watch().await;
    eval.close().await.unwrap();
    eval.close().await.unwrap();
    let d_closed = eval.is_allowed(&alice_ctx("app", "book", "read")).await;
    assert!(!d_closed.allowed);
    assert_eq!(d_closed.reason, Reason::ErrorInEvaluation);
    assert_eq!(d_closed.error.unwrap().code(), ErrorCode::EvalCacheError);
    assert_eq!(
        eval.refresh().await.unwrap_err().code(),
        ErrorCode::EvalCacheError
    );

    // 6. Startup failure after watch() stops watch even if stop_watch panics
    for panic_stop in [false, true] {
        let s = MockStore::with_state(|st| {
            st.panic_on_stop = panic_stop;
            st.watch_err = None;
        });
        // First read succeeds, second read_policy_store_for_reload fails!
        struct FailSecondReadStore {
            inner: Arc<MockStore>,
        }
        #[async_trait]
        impl PolicyStoreWatcher for FailSecondReadStore {
            async fn watch(&self) -> speedle_api::Result<StorageChangeChannel> {
                self.inner.watch().await
            }
            async fn stop_watch(&self) {
                self.inner.stop_watch().await
            }
        }
        #[async_trait]
        impl PolicyStoreManagerADS for FailSecondReadStore {
            fn store_type(&self) -> &str {
                "fail-second"
            }
            async fn read_policy_store(&self) -> speedle_api::Result<PolicyStore> {
                self.inner.read_policy_store().await
            }
            async fn read_policy_store_for_reload(
                &self,
            ) -> speedle_api::Result<(PolicyStore, Option<speedle_api::pms::ReloadAck>)> {
                Err(SpeedleError::new(ErrorCode::StoreError, "reload read failed"))
            }
            async fn get_service(&self, n: &str) -> speedle_api::Result<Service> {
                self.inner.get_service(n).await
            }
            async fn get_policy(&self, n: &str, id: &str) -> speedle_api::Result<Policy> {
                self.inner.get_policy(n, id).await
            }
            async fn get_role_policy(&self, n: &str, id: &str) -> speedle_api::Result<RolePolicy> {
                self.inner.get_role_policy(n, id).await
            }
            async fn get_function(&self, n: &str) -> speedle_api::Result<Function> {
                self.inner.get_function(n).await
            }
        }
        let fail_store = Arc::new(FailSecondReadStore { inner: s.clone() });
        let res = new_with_store_and_options(
            fail_store,
            EvaluatorOptions::default().with_watch(true),
        )
        .await;
        assert!(res.is_err());
        assert_eq!(s.state.lock().stop_calls, 1);
    }
}

#[tokio::test]
async fn store_require_watch_and_grace_period_health_probes() {
    // RequireWatch rejects non-zero grace period, forces watch=true
    let req_store = MockStore::with_state(|s| {
        s.require_watch = true;
    });
    let err = new_with_store_and_options(
        req_store.clone(),
        EvaluatorOptions::default().with_store_failure_grace_period(Duration::from_secs(1)),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.code(), ErrorCode::ConfigError);

    let eval_req = new_with_store_and_options(req_store.clone(), EvaluatorOptions::default())
        .await
        .unwrap();
    assert_eq!(req_store.state.lock().watch_calls, 1);
    eval_req.close().await.unwrap();
    assert_eq!(req_store.state.lock().stop_calls, 1);

    // Without require_watch: watch stays off even with grace period
    let opt_store = MockStore::new(PolicyStore::default());
    let eval_opt = new_with_store_and_options(
        opt_store.clone(),
        EvaluatorOptions::default().with_store_failure_grace_period(Duration::from_secs(1)),
    )
    .await
    .unwrap();
    assert_eq!(opt_store.state.lock().watch_calls, 0);
    eval_opt.close().await.unwrap();

    // Grace period 0s vs 300ms with health probe
    let initial = PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            policies: vec![make_grant_policy("grant", "alice", "book", &["read"])],
            ..Service::default()
        }],
    };
    let s = MockStore::new(initial.clone());
    let e0 = new_with_store_and_options(s.clone(), EvaluatorOptions::default())
        .await
        .unwrap();
    assert!(e0.is_allowed(&alice_ctx("app", "book", "read")).await.allowed);

    // Trigger StoreUnavailable via event -> grace=0s fails closed immediately across all APIs
    e0.apply_store_change(StoreChangeEvent::store_unavailable())
        .await
        .unwrap();
    let d_unavail = e0.is_allowed(&alice_ctx("app", "book", "read")).await;
    assert!(!d_unavail.allowed);
    assert_eq!(d_unavail.reason, Reason::ErrorInEvaluation);
    assert_eq!(d_unavail.error.unwrap().code(), ErrorCode::EvalCacheError);
    assert!(e0.get_all_granted_roles(&alice_ctx("app", "", "")).await.is_err());
    assert!(e0
        .get_all_granted_permissions(&alice_ctx("app", "", ""))
        .await
        .is_err());
    assert!(e0.diagnose(&alice_ctx("app", "book", "read")).await.is_err());
    assert!(e0
        .discover(&alice_ctx("app", "book", "read"))
        .await
        .error
        .is_some());

    // Wait >1s so next ensure_available() probes health -> healthy store auto-reloads & revokes old grant
    s.state.lock().snapshot = PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            ..Service::default()
        }],
    };
    tokio::time::sleep(Duration::from_millis(1050)).await;
    let d_rec = e0.is_allowed(&alice_ctx("app", "book", "read")).await;
    assert!(!d_rec.allowed);
    assert_eq!(d_rec.reason, Reason::NoApplicablePolicies);
    assert!(d_rec.error.is_none());
    e0.close().await.unwrap();

    // Explicit grace period (1200ms) allows within grace, fails closed after grace
    let s2 = MockStore::new(initial);
    let e_grace = new_with_store_and_options(
        s2.clone(),
        EvaluatorOptions::default().with_store_failure_grace_period(Duration::from_millis(400)),
    )
    .await
    .unwrap();
    e_grace
        .apply_store_change(StoreChangeEvent::store_unavailable())
        .await
        .unwrap();
    assert!(
        e_grace
            .is_allowed(&alice_ctx("app", "book", "read"))
            .await
            .allowed
    );
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(
        e_grace
            .is_allowed(&alice_ctx("app", "book", "read"))
            .await
            .error
            .is_some()
    );
    e_grace.close().await.unwrap();
}

#[tokio::test]
async fn blocking_health_probe_does_not_stall_concurrent_requests() {
    struct BlockingHealthStore {
        snapshot: PolicyStore,
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }
    #[async_trait]
    impl PolicyStoreWatcher for BlockingHealthStore {
        async fn watch(&self) -> speedle_api::Result<StorageChangeChannel> {
            let (_tx, rx) = storage_change_channel(1);
            Ok(rx)
        }
        async fn stop_watch(&self) {}
    }
    #[async_trait]
    impl StoreHealthChecker for BlockingHealthStore {
        async fn check_health(&self) -> speedle_api::Result<()> {
            self.started.notify_one();
            self.release.notified().await;
            Err(SpeedleError::new(ErrorCode::StoreError, "offline"))
        }
    }
    #[async_trait]
    impl PolicyStoreManagerADS for BlockingHealthStore {
        fn store_type(&self) -> &str {
            "blocking-health"
        }
        async fn read_policy_store(&self) -> speedle_api::Result<PolicyStore> {
            Ok(self.snapshot.clone())
        }
        async fn get_service(&self, _: &str) -> speedle_api::Result<Service> {
            Err(SpeedleError::new(ErrorCode::EntityNotFound, "no"))
        }
        async fn get_policy(&self, _: &str, _: &str) -> speedle_api::Result<Policy> {
            Err(SpeedleError::new(ErrorCode::EntityNotFound, "no"))
        }
        async fn get_role_policy(&self, _: &str, _: &str) -> speedle_api::Result<RolePolicy> {
            Err(SpeedleError::new(ErrorCode::EntityNotFound, "no"))
        }
        async fn get_function(&self, _: &str) -> speedle_api::Result<Function> {
            Err(SpeedleError::new(ErrorCode::EntityNotFound, "no"))
        }
        fn as_health_checker(&self) -> Option<&dyn StoreHealthChecker> {
            Some(self)
        }
    }

    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let store = Arc::new(BlockingHealthStore {
        snapshot: PolicyStore {
            functions: vec![],
            services: vec![Service {
                name: "app".into(),
                policies: vec![make_grant_policy("g", "alice", "book", &["read"])],
                ..Service::default()
            }],
        },
        started: started.clone(),
        release: release.clone(),
    });
    let eval = new_with_store_and_options(store, EvaluatorOptions::default())
        .await
        .unwrap();

    // Advance past 1s probe interval
    tokio::time::sleep(Duration::from_millis(1050)).await;
    let eval_clone = eval.clone();
    let probe_task = tokio::spawn(async move { eval_clone.is_allowed(&alice_ctx("app", "book", "read")).await });
    started.notified().await;

    // Concurrent request while probe is blocked must decide immediately using prior availability
    let concurrent = tokio::time::timeout(
        Duration::from_millis(300),
        eval.is_allowed(&alice_ctx("app", "book", "read")),
    )
    .await
    .expect("request stalled behind health probe");
    assert!(concurrent.allowed);

    release.notify_one();
    let after_probe = probe_task.await.unwrap();
    assert!(!after_probe.allowed);
    assert!(after_probe.error.is_some());
    eval.close().await.unwrap();
}

#[tokio::test]
async fn watch_burst_coalescing_resubscription_and_file_watch() {
    // 1. Watch burst coalesces 500 events into <= a few reads and loads final revoked state
    let initial = PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            policies: vec![make_grant_policy("g", "alice", "book", &["read"])],
            ..Service::default()
        }],
    };
    let revoked = PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            ..Service::default()
        }],
    };
    let (mut tx, rx) = storage_change_channel(1024);
    let store = MockStore::with_state(|s| {
        s.snapshot = initial.clone();
        s.next_watch = Some(rx);
    });
    let eval = new_with_store_and_options(
        store.clone(),
        EvaluatorOptions::default().with_watch(true),
    )
    .await
    .unwrap();
    assert!(eval.is_allowed(&alice_ctx("app", "book", "read")).await.allowed);

    store.state.lock().snapshot = revoked.clone();
    for _ in 0..500 {
        tx.try_send(StoreChangeEvent::full_reload(0, Some(initial.clone())))
            .unwrap();
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let d = eval.is_allowed(&alice_ctx("app", "book", "read")).await;
        if !d.allowed && d.error.is_none() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "final revocation not loaded: {d:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let reads = store.state.lock().read_calls;
    assert!(reads <= 5, "500 burst events caused {reads} reads");

    // 2. Broken watch (StoreUnavailable) -> resubscribes and recovers on next tick
    let (_tx2, rx2) = storage_change_channel(16);
    {
        let mut st = store.state.lock();
        st.next_watch = Some(rx2);
        st.snapshot = initial.clone();
    }
    tx.try_send(StoreChangeEvent::store_unavailable()).unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let d = eval.is_allowed(&alice_ctx("app", "book", "read")).await;
        if d.allowed && d.error.is_none() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "watch did not resubscribe & recover: {d:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(store.state.lock().watch_calls >= 2);
    eval.close().await.unwrap();

    // 3. new_from_file for .spdl and .json (including watch live reload)
    let tmp = TempDirGuard::new("speedle_eval_file");
    let spdl_path = tmp.0.join("expenses.spdl");
    std::fs::write(
        &spdl_path,
        "[service.expenses]\n[policy]\nGRANT ROLE employee get /reports\n[rolepolicy]\nGRANT USER alice employee\n",
    )
    .unwrap();
    let spdl_eval = new_from_file(&spdl_path, false).await.unwrap();
    assert!(spdl_eval
        .is_allowed(&alice_ctx("expenses", "/reports", "get"))
        .await
        .allowed);
    assert!(spdl_eval
        .distribution_store()
        .unwrap()
        .get_service("expenses")
        .await
        .is_ok());

    let json_path = tmp.0.join("policies.json");
    std::fs::write(
        &json_path,
        serde_json::to_string(&initial).unwrap(),
    )
    .unwrap();
    let watched_file = new_from_file(&json_path, true).await.unwrap();
    assert!(watched_file
        .is_allowed(&alice_ctx("app", "book", "read"))
        .await
        .allowed);
    std::fs::write(&json_path, serde_json::to_string(&revoked).unwrap()).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let d = watched_file
            .is_allowed(&alice_ctx("app", "book", "read"))
            .await;
        if !d.allowed && d.error.is_none() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "file watch did not reload revocation: {d:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    watched_file.close().await.unwrap();

    // Invalid JSON file fails cleanly
    let bad_json = tmp.0.join("bad.json");
    std::fs::write(&bad_json, "{not valid json").unwrap();
    assert_eq!(
        new_from_file(&bad_json, false).await.err().unwrap().code(),
        ErrorCode::SerializationError
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_reads_during_live_reloads_and_stress_sets() {
    let make_gen = |gen: usize| PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            policies: vec![Policy {
                id: "1".into(),
                effect: GRANT.into(),
                principals: vec![vec![format!("role:role{gen}")]],
                permissions: vec![speedle_api::pms::Permission {
                    resource: "book".into(),
                    actions: vec!["read".into()],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            role_policies: vec![make_role_policy(
                "1",
                GRANT,
                &[&format!("role{gen}")],
                &["user:alice"],
            )],
            ..Service::default()
        }],
    };

    let store = MockStore::new(make_gen(0));
    let eval = new_with_store_and_options(store.clone(), EvaluatorOptions::default())
        .await
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let e = eval.clone();
        let st = stop.clone();
        let fail = failed.clone();
        readers.push(tokio::spawn(async move {
            while !st.load(Ordering::Relaxed) {
                let d = e.is_allowed(&alice_ctx("app", "book", "read")).await;
                if !d.allowed || d.error.is_some() {
                    fail.store(true, Ordering::SeqCst);
                }
            }
        }));
    }

    for gen in 1..=20 {
        store.state.lock().snapshot = make_gen(gen);
        if gen % 2 == 0 {
            eval.refresh().await.unwrap();
        } else {
            eval.sync_runtime_cache(SyncReloadData {
                services: vec!["app".into()],
                policies: BTreeMap::from([(1, "app".into())]),
                role_policies: BTreeMap::from([(1, "app".into())]),
                functions: vec![],
            })
            .await
            .unwrap();
        }
        // Also test direct StoreUpdateData mutations concurrently
        eval.apply_store_change(StoreChangeEvent::new(
            EventType::PolicyAdd,
            gen as i64,
            StoreEventContent::Policies(vec![StoreUpdateData {
                service_name: "app".into(),
                data: make_grant_policy("999", "bob", "other", &["read"]),
            }]),
        ))
        .await
        .unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    for r in readers {
        r.await.unwrap();
    }
    assert!(!failed.load(Ordering::SeqCst), "reader observed mixed snapshot");
    eval.close().await.unwrap();

    // Stress: 1500 policies + 1500 role policies + 500-deep role chain + 1000-term condition
    let size = 1500;
    let mut policies = Vec::with_capacity(size);
    let mut role_policies = Vec::with_capacity(size);
    for i in 0..size {
        policies.push(Policy {
            id: format!("p{i}"),
            effect: GRANT.into(),
            principals: vec![vec![format!("role:r{i}")]],
            permissions: vec![speedle_api::pms::Permission {
                resource: format!("book{i}"),
                actions: vec!["read".into()],
                ..Default::default()
            }],
            condition: "amount < 100 && risk < 50".into(),
            ..Default::default()
        });
        role_policies.push(make_role_policy(
            &format!("r{i}"),
            GRANT,
            &[&format!("r{i}")],
            &[&format!("user:u{i}")],
        ));
    }
    let stress_eval = new_from_policy_store(PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            policies,
            role_policies,
            ..Default::default()
        }],
    })
    .unwrap();
    for idx in [0, size / 2, size - 1] {
        let mut ctx = req_ctx(
            "app",
            Some(make_subject(&[("user", &format!("u{idx}"), "")])),
            &format!("book{idx}"),
            "read",
        );
        ctx.attributes = BTreeMap::from([("amount".into(), json!(1.0)), ("risk".into(), json!(1.0))]);
        assert!(stress_eval.is_allowed(&ctx).await.allowed);
        ctx.attributes.insert("amount".into(), json!(1000.0));
        assert!(!stress_eval.is_allowed(&ctx).await.allowed);
    }

    // 500-deep role hierarchy (no stack overflow)
    let depth = 500;
    let deep_rps: Vec<RolePolicy> = (0..depth)
        .map(|i| {
            let princ = if i == 0 {
                "user:alice".to_string()
            } else {
                format!("role:r{}", i - 1)
            };
            make_role_policy(&i.to_string(), GRANT, &[&format!("r{i}")], &[&princ])
        })
        .collect();
    let deep_eval = new_from_policy_store(PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            policies: vec![Policy {
                id: "p".into(),
                effect: GRANT.into(),
                principals: vec![vec![format!("role:r{}", depth - 1)]],
                permissions: vec![speedle_api::pms::Permission {
                    resource: "book".into(),
                    actions: vec!["read".into()],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            role_policies: deep_rps,
            ..Default::default()
        }],
    })
    .unwrap();
    assert!(deep_eval.is_allowed(&alice_ctx("app", "book", "read")).await.allowed);

    // 1000-term condition
    let long_cond = format!("{}true", "(x > 0 || y < 0) && ".repeat(1000));
    let long_eval = new_from_policy_store(PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            policies: vec![Policy {
                id: "p".into(),
                effect: GRANT.into(),
                permissions: vec![speedle_api::pms::Permission {
                    resource: "book".into(),
                    actions: vec!["read".into()],
                    ..Default::default()
                }],
                condition: long_cond,
                ..Default::default()
            }],
            ..Default::default()
        }],
    })
    .unwrap();
    let mut c_ok = alice_ctx("app", "book", "read");
    c_ok.attributes = BTreeMap::from([("x".into(), json!(1.0)), ("y".into(), json!(1.0))]);
    assert!(long_eval.is_allowed(&c_ok).await.allowed);
    c_ok.attributes.insert("x".into(), json!(-1.0));
    assert!(!long_eval.is_allowed(&c_ok).await.allowed);
}
