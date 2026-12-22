use async_trait::async_trait;
use speedle_api::{
    ads::{PolicyEvaluator, Principal, RequestContext, Subject, PRINCIPAL_TYPE_USER},
    pms::{
        into_ads_store, Function, FunctionManager, Policy, PolicyManager, PolicyStore,
        PolicyStoreManager, PolicyStoreManagerADS, PolicyStoreWatcher, ReloadAck, RolePolicy,
        RolePolicyManager, Service, ServiceManager, StorageChangeChannel, StoreHealthChecker,
        StoreManager, GRANT,
    },
    ErrorCode, Result,
};
use speedle_eval::{new_with_store_and_options, EvaluatorOptions, PolicyEvalImpl};
use speedle_store_file::FileStore;
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tempfile::TempDir;

/// Wrapper that suppresses `as_health_checker()` so evaluator availability
/// changes are driven strictly by `FileStore::watch()` events.
struct WatchOnlyAds(FileStore);

#[async_trait]
impl PolicyStoreWatcher for WatchOnlyAds {
    async fn watch(&self) -> Result<StorageChangeChannel> {
        self.0.watch().await
    }

    async fn stop_watch(&self) {
        self.0.stop_watch().await
    }
}

#[async_trait]
impl PolicyStoreManagerADS for WatchOnlyAds {
    fn store_type(&self) -> &str {
        StoreManager::store_type(&self.0)
    }

    async fn read_policy_store(&self) -> Result<PolicyStore> {
        StoreManager::read_policy_store(&self.0).await
    }

    async fn get_service(&self, service_name: &str) -> Result<Service> {
        ServiceManager::get_service(&self.0, service_name).await
    }

    async fn get_policy(&self, service_name: &str, id: &str) -> Result<Policy> {
        PolicyManager::get_policy(&self.0, service_name, id).await
    }

    async fn get_role_policy(&self, service_name: &str, id: &str) -> Result<RolePolicy> {
        RolePolicyManager::get_role_policy(&self.0, service_name, id).await
    }

    async fn get_function(&self, func_name: &str) -> Result<Function> {
        FunctionManager::get_function(&self.0, func_name).await
    }

    async fn read_policy_store_for_reload(&self) -> Result<(PolicyStore, Option<ReloadAck>)> {
        PolicyStoreManager::read_policy_store_for_reload(&self.0).await
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn alice_ctx(service: &str) -> RequestContext {
    RequestContext {
        subject: Some(Subject {
            principals: vec![Principal {
                principal_type: PRINCIPAL_TYPE_USER.to_string(),
                name: "alice".to_string(),
                idd: String::new(),
            }],
            ..Default::default()
        }),
        service_name: service.to_string(),
        resource: "/r".to_string(),
        action: "read".to_string(),
        attributes: BTreeMap::new(),
    }
}

fn grant_json(service: &str) -> String {
    format!(
        r#"{{"services":[{{"name":"{service}","policies":[{{"id":"p1","name":"p1","effect":"grant","permissions":[{{"resource":"/r","actions":["read"]}}],"principals":[["user:alice"]]}}]}}]}}"#
    )
}

fn empty_service_json(service: &str) -> String {
    format!(r#"{{"services":[{{"name":"{service}"}}]}}"#)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Allow,
    Deny,
    ServiceMissing,
    StoreUnavailable,
}

async fn eval_for(store: FileStore) -> PolicyEvalImpl {
    let ads: Arc<dyn PolicyStoreManagerADS> = Arc::new(WatchOnlyAds(store));
    new_with_store_and_options(
        ads,
        EvaluatorOptions::default()
            .with_watch(true)
            .with_store_failure_grace_period(Duration::ZERO),
    )
    .await
    .unwrap()
}

async fn wait_for_decision(
    eval: &PolicyEvalImpl,
    ctx: &RequestContext,
    expected: Expect,
    label: &str,
) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let d = eval.is_allowed(ctx).await;
        let code = d.error.as_ref().map(|e| e.code());
        let matched = match expected {
            Expect::Allow => d.allowed && code.is_none(),
            Expect::Deny => !d.allowed && code.is_none(),
            Expect::ServiceMissing => !d.allowed && code == Some(ErrorCode::EvalEngineError),
            Expect::StoreUnavailable => code == Some(ErrorCode::EvalCacheError),
        };
        if matched {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {label}: last=({}, {:?}), expected={expected:?}",
            d.allowed,
            d.error
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn check_health_reports_available_and_unavailable_states() {
    let dir = TempDir::new().unwrap();
    let json_path = dir.path().join("health.json");
    let store = FileStore::open(&json_path).unwrap();
    let checker: &dyn StoreHealthChecker = &store;

    checker.check_health().await.unwrap();

    // Corrupt JSON fails health check.
    fs::write(&json_path, b"{not valid json").unwrap();
    let err = checker.check_health().await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::StoreError);

    // Restored JSON passes.
    fs::write(&json_path, br#"{"services":[]}"#).unwrap();
    checker.check_health().await.unwrap();

    // Removed file fails health check.
    fs::remove_file(&json_path).unwrap();
    let err = checker.check_health().await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::StoreError);

    // Directory target fails health check.
    let dir_store = FileStore::new(dir.path());
    let err = dir_store.check_health().await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::StoreError);

    // Valid SPDL passes health check.
    let spdl_store = FileStore::open(repo_root().join("pkg/store/file/spdl_test.spdl")).unwrap();
    spdl_store.check_health().await.unwrap();
}

#[tokio::test]
async fn watch_rejects_missing_or_non_regular_file() {
    let dir = TempDir::new().unwrap();
    let missing = FileStore::new(dir.path().join("missing.json"));
    let err = missing.watch().await.err().unwrap();
    assert_eq!(err.code(), ErrorCode::StoreError);

    let dir_store = FileStore::new(dir.path());
    let err = dir_store.watch().await.err().unwrap();
    assert_eq!(err.code(), ErrorCode::StoreError);

    let root_store = FileStore::new("/");
    let err = root_store.watch().await.err().unwrap();
    assert_eq!(err.code(), ErrorCode::StoreError);
}

#[tokio::test]
async fn watch_reloads_on_store_mutations_atomic_renames_and_inplace_writes() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("policy.json");
    let store = FileStore::open(&path).unwrap();

    // Also verify into_ads_store works cleanly with FileStore.
    let eval = new_with_store_and_options(
        into_ads_store(Arc::new(store.clone())),
        EvaluatorOptions::default()
            .with_watch(true)
            .with_store_failure_grace_period(Duration::ZERO),
    )
    .await
    .unwrap();
    let ctx = alice_ctx("app1");
    let init = eval.is_allowed(&ctx).await;
    assert!(!init.allowed);
    assert_eq!(
        init.error.as_ref().map(|e| e.code()),
        Some(ErrorCode::EvalEngineError)
    );

    // 1. Mutation through FileStore API triggers FullReload.
    store
        .create_service(&Service {
            name: "app1".to_string(),
            policies: vec![Policy {
                name: "p1".to_string(),
                effect: GRANT.to_string(),
                principals: vec![vec!["user:alice".to_string()]],
                permissions: vec![speedle_api::pms::Permission {
                    resource: "/r".to_string(),
                    actions: vec!["read".to_string()],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    wait_for_decision(&eval, &ctx, Expect::Allow, "create_service reload").await;

    // 2. Delete service triggers FullReload.
    store.delete_service("app1").await.unwrap();
    wait_for_decision(&eval, &ctx, Expect::ServiceMissing, "delete_service reload").await;

    // 3. External atomic rename triggers FullReload.
    let tmp = dir.path().join("policy.json.tmp");
    for _ in 0..2 {
        fs::write(&tmp, grant_json("app1")).unwrap();
        fs::rename(&tmp, &path).unwrap();
        wait_for_decision(&eval, &ctx, Expect::Allow, "external atomic rename").await;

        // In-place write after atomic replace is also detected.
        fs::write(&path, empty_service_json("app1")).unwrap();
        wait_for_decision(&eval, &ctx, Expect::Deny, "in-place write after rename").await;
    }

    eval.close().await.unwrap();
}

#[tokio::test]
async fn watch_reports_unavailable_on_missing_and_corrupt_file_and_recovers() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ps.json");
    fs::write(&path, empty_service_json("recovered")).unwrap();

    let store = FileStore::open(&path).unwrap();
    let eval = eval_for(store.clone()).await;
    let ctx = alice_ctx("recovered");
    let init = eval.is_allowed(&ctx).await;
    assert!(!init.allowed && init.error.is_none());

    // Removing the file must emit STORE_UNAVAILABLE.
    fs::remove_file(&path).unwrap();
    wait_for_decision(&eval, &ctx, Expect::StoreUnavailable, "missing file unavailable").await;

    // Prolonged loss (>2.2s, matching Go TestWatchMissingFileDoesNotExitAndRecovers)
    // must keep the watcher alive without exiting.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let still_unavail = eval.is_allowed(&ctx).await;
    assert_eq!(
        still_unavail.error.as_ref().map(|e| e.code()),
        Some(ErrorCode::EvalCacheError)
    );

    // Recreating the file triggers FULL_RELOAD and recovery.
    fs::write(&path, grant_json("recovered")).unwrap();
    wait_for_decision(&eval, &ctx, Expect::Allow, "recovery after prolonged loss").await;

    // Corrupt JSON triggers STORE_UNAVAILABLE and recovers once valid JSON returns.
    fs::write(&path, b"{corrupt").unwrap();
    wait_for_decision(&eval, &ctx, Expect::StoreUnavailable, "corrupt json unavailable").await;

    fs::write(&path, empty_service_json("recovered")).unwrap();
    wait_for_decision(&eval, &ctx, Expect::Deny, "recovery after corrupt json").await;

    // Unreadable file permissions (0000) triggers STORE_UNAVAILABLE on non-root.
    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        wait_for_decision(&eval, &ctx, Expect::StoreUnavailable, "chmod 0000 unavailable").await;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&path, grant_json("recovered")).unwrap();
        wait_for_decision(&eval, &ctx, Expect::Allow, "recovery after chmod 0644").await;
    }

    eval.close().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn watch_tracks_symlink_retargeted_to_another_directory() {
    let dir = TempDir::new().unwrap();
    let dir_a = dir.path().join("a");
    let dir_b = dir.path().join("b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    let file_a = dir_a.join("a.json");
    let file_b = dir_b.join("b.json");
    fs::write(&file_a, empty_service_json("retarget")).unwrap();
    fs::write(&file_b, grant_json("retarget")).unwrap();

    let link = dir.path().join("active.json");
    std::os::unix::fs::symlink(&file_a, &link).unwrap();

    let store = FileStore::open(&link).unwrap();
    let eval = eval_for(store.clone()).await;
    let ctx = alice_ctx("retarget");
    let init = eval.is_allowed(&ctx).await;
    assert!(!init.allowed && init.error.is_none());

    // Atomically swap symlink target to dir_b/b.json (outside original target dir).
    let link_tmp = dir.path().join("active.json.tmp");
    std::os::unix::fs::symlink(&file_b, &link_tmp).unwrap();
    fs::rename(&link_tmp, &link).unwrap();

    wait_for_decision(&eval, &ctx, Expect::Allow, "symlink retarget reload").await;
    eval.close().await.unwrap();
}

#[tokio::test]
async fn watch_multiple_subscribers_closed_receiver_and_nonblocking_stop() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("multi.json");
    fs::write(&path, empty_service_json("multi")).unwrap();
    let store = FileStore::open(&path).unwrap();

    // Subscriber 1: unconsumed slow channel (capacity 1, never polled).
    let _slow_unconsumed = store.watch().await.unwrap();

    // Subscriber 2: dropped receiver (must be pruned cleanly on next flush).
    let dropped = store.watch().await.unwrap();
    drop(dropped);

    // Subscriber 3: active evaluator consuming Watch events.
    let eval = eval_for(store.clone()).await;
    let ctx = alice_ctx("multi");
    let init = eval.is_allowed(&ctx).await;
    assert!(!init.allowed && init.error.is_none());

    // Emit two reloads to fill futures::mpsc channel (capacity 1 + 1 sender slot)
    // before triggering StoreUnavailable on the unconsumed slow subscriber.
    fs::write(&path, grant_json("multi")).unwrap();
    wait_for_decision(&eval, &ctx, Expect::Allow, "active subscriber sees reload 1").await;

    fs::write(&path, empty_service_json("multi")).unwrap();
    wait_for_decision(&eval, &ctx, Expect::Deny, "active subscriber sees reload 2").await;

    fs::remove_file(&path).unwrap();
    wait_for_decision(&eval, &ctx, Expect::StoreUnavailable, "active subscriber sees unavailable").await;

    fs::write(&path, empty_service_json("multi")).unwrap();
    wait_for_decision(&eval, &ctx, Expect::Deny, "active subscriber sees recovery").await;

    // stop_watch must not block even with an unconsumed subscriber channel,
    // and calling stop_watch twice is idempotent.
    let stop_fut = async {
        store.stop_watch().await;
        store.stop_watch().await;
    };
    tokio::time::timeout(Duration::from_secs(1), stop_fut)
        .await
        .expect("stop_watch blocked with unconsumed subscriber");
}
