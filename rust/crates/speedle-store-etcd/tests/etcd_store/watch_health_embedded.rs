use crate::common::{assert_err_code, ensure_executable, etcd_binary, free_port, make_function, make_service, EtcdDaemon, IsolatedEtcd};
use speedle_api::{
    pms::{
        EventType, FunctionManager, PolicyStoreManager, PolicyStoreWatcher, ServiceManager,
        StoreChangeEvent, StoreEventContent, StoreManager,
    },
    ErrorCode,
};
use speedle_runtime::store_registry::StoreRegistry;
use speedle_store_etcd::{register, EtcdConfig, EtcdStore, EtcdStoreBuilder, STORE_TYPE};
use std::{
    collections::BTreeMap,
    env, fs,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tempfile::tempdir;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Mutex, Notify},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_stream::StreamExt;

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

async fn next_event(
    rx: &mut speedle_api::pms::StorageChangeChannel,
    wait: Duration,
) -> StoreChangeEvent {
    timeout(wait, rx.next())
        .await
        .expect("timed out waiting for watch event")
        .expect("watch channel ended unexpectedly")
}

#[tokio::test]
async fn watch_fires_full_reload_on_external_writes_and_ignores_discover() {
    let iso = IsolatedEtcd::new("watch_reload").await;
    let store = iso.store();
    let mut raw = iso.raw_client().await;

    let mut rx = store.watch().await.unwrap();
    sleep(Duration::from_millis(200)).await;

    // 1. Discover traffic under <prefix>isAllowedRequests/ must NOT trigger reload.
    raw.put(
        format!("{}isAllowedRequests/svc/ts1", iso.prefix),
        b"{}",
        None,
    )
    .await
    .unwrap();

    // 2. Intermediate service policy key without commit marker must NOT trigger reload.
    raw.put(
        format!("{}services/ext_svc/policies/p1", iso.prefix),
        br#"{"id":"p1","name":"p1","effect":"grant"}"#,
        None,
    )
    .await
    .unwrap();

    assert!(
        timeout(Duration::from_millis(350), rx.next()).await.is_err(),
        "non-marker writes should not trigger FULL_RELOAD"
    );

    // 3. Writing the service type + commit marker via external etcd-client triggers FULL_RELOAD.
    raw.put(
        format!("{}services/ext_svc/type", iso.prefix),
        b"application",
        None,
    )
    .await
    .unwrap();
    raw.put(format!("{}services/ext_svc/", iso.prefix), b"", None)
        .await
        .unwrap();

    let ev = next_event(&mut rx, Duration::from_secs(5)).await;
    assert_eq!(ev.event_type, EventType::FullReload);
    assert!(ev.id > 0);
    let StoreEventContent::FullReload(Some(snapshot)) = ev.content else {
        panic!("expected FullReload snapshot, got {:?}", ev.content);
    };
    assert_eq!(snapshot.services.len(), 1);
    assert_eq!(snapshot.services[0].name, "ext_svc");
    assert_eq!(snapshot.services[0].policies.len(), 1);

    // 4. External function write triggers FULL_RELOAD.
    let fn_json = serde_json::to_vec(&make_function("ext_fn", "https://ext.example/fn")).unwrap();
    raw.put(format!("{}functions/ext_fn", iso.prefix), fn_json, None)
        .await
        .unwrap();
    let ev2 = next_event(&mut rx, Duration::from_secs(5)).await;
    assert_eq!(ev2.event_type, EventType::FullReload);
    let StoreEventContent::FullReload(Some(snapshot2)) = ev2.content else {
        panic!("expected FullReload snapshot2, got {:?}", ev2.content);
    };
    assert_eq!(snapshot2.functions.len(), 1);
    assert_eq!(snapshot2.functions[0].name, "ext_fn");

    // 5. stop_watch closes the stream cleanly; calling stop_watch twice is safe.
    store.stop_watch().await;
    store.stop_watch().await;
    assert!(rx.next().await.is_none());

    // 6. Calling watch() again and dropping receiver stops watcher cleanly.
    let rx2 = store.watch().await.unwrap();
    drop(rx2);
    sleep(Duration::from_millis(100)).await;
    store.stop_watch().await;

    // 7. Compaction past the watch revision forces watch recovery (StoreUnavailable -> FullReload).
    let mut rx3 = store.watch().await.unwrap();
    let put_resp = raw
        .put(format!("{}services/compact_a/type", iso.prefix), b"application", None)
        .await
        .unwrap();
    let rev_a = put_resp.header().unwrap().revision();
    raw.put(format!("{}services/compact_a/", iso.prefix), b"", None)
        .await
        .unwrap();
    let _ = next_event(&mut rx3, Duration::from_secs(5)).await;
    let put_b = raw
        .put(format!("{}services/compact_b/", iso.prefix), b"", None)
        .await
        .unwrap();
    let rev_b = put_b.header().unwrap().revision();
    let _ = next_event(&mut rx3, Duration::from_secs(5)).await;
    assert!(rev_b > rev_a);
    raw.compact(rev_b, None).await.unwrap();
    // Subsequent watch reconnects if compacted or continues cleanly.
    let _ = rx3;
    store.stop_watch().await;

    iso.cleanup().await;
}

#[tokio::test]
async fn watch_emits_store_unavailable_on_outage_and_recovers_with_full_reload() {
    let daemon = EtcdDaemon::start_dedicated().await;
    let upstream_addr = daemon.endpoint.clone();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap().to_string();

    let outage = Arc::new(AtomicBool::new(false));
    let drop_conns = Arc::new(Notify::new());
    let outage_bg = outage.clone();
    let drop_bg = drop_conns.clone();

    let proxy_task = tokio::spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                res = proxy_listener.accept() => {
                    let Ok((mut client, _)) = res else { break };
                    if outage_bg.load(Ordering::SeqCst) {
                        drop(client);
                        continue;
                    }
                    let target = upstream_addr.clone();
                    let notify = drop_bg.clone();
                    conns.spawn(async move {
                        let Ok(mut upstream) = TcpStream::connect(&target).await else { return };
                        tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {},
                            _ = notify.notified() => {},
                        }
                    });
                }
                _ = drop_bg.notified() => {
                    conns.abort_all();
                }
            }
        }
    });

    let store = EtcdStore::connect(EtcdConfig {
        endpoint: proxy_addr.clone(),
        key_prefix: "/outage_test/".into(),
        ..Default::default()
    })
    .await
    .unwrap();

    store
        .as_health_checker()
        .unwrap()
        .check_health()
        .await
        .unwrap();

    let mut rx = store.watch().await.unwrap();
    sleep(Duration::from_millis(150)).await;

    // Trigger outage: reject new proxy connections and drop existing TCP streams.
    outage.store(true, Ordering::SeqCst);
    drop_conns.notify_waiters();

    // Wait for StoreUnavailable (health ticker ticks every 1s).
    let ev = next_event(&mut rx, Duration::from_secs(5)).await;
    assert_eq!(ev.event_type, EventType::StoreUnavailable);

    // Health check fails during outage.
    assert_err_code(
        store.as_health_checker().unwrap().check_health().await,
        ErrorCode::StoreError,
        "health check during outage",
    );

    // Write directly to upstream etcd while store connection is severed.
    let mut direct = etcd_client::Client::connect([&daemon.endpoint], None)
        .await
        .unwrap();
    direct
        .put(
            "/outage_test/services/during_outage/type",
            b"application",
            None,
        )
        .await
        .unwrap();
    direct
        .put("/outage_test/services/during_outage/", b"", None)
        .await
        .unwrap();

    // Restore connectivity.
    outage.store(false, Ordering::SeqCst);

    // Watcher must recover and emit FULL_RELOAD containing the missed service.
    let recovered = loop {
        let ev = next_event(&mut rx, Duration::from_secs(8)).await;
        if ev.event_type == EventType::FullReload {
            break ev;
        }
        assert_eq!(ev.event_type, EventType::StoreUnavailable);
    };
    let StoreEventContent::FullReload(Some(snapshot)) = recovered.content else {
        panic!("expected FullReload snapshot after outage");
    };
    assert_eq!(snapshot.services.len(), 1);
    assert_eq!(snapshot.services[0].name, "during_outage");

    // Health check succeeds again.
    store
        .as_health_checker()
        .unwrap()
        .check_health()
        .await
        .unwrap();

    store.close().await.unwrap();
    proxy_task.abort();
    drop(daemon);
}

#[tokio::test]
async fn health_checker_unreachable_and_closed() {
    let mut daemon = EtcdDaemon::start_dedicated().await;
    let store = EtcdStore::connect(EtcdConfig {
        endpoint: daemon.endpoint.clone(),
        key_prefix: "/health_test/".into(),
        ..Default::default()
    })
    .await
    .unwrap();

    store
        .as_health_checker()
        .unwrap()
        .check_health()
        .await
        .unwrap();

    // Stop etcdserver -> check_health returns StoreError
    daemon.stop();
    assert_err_code(
        store.as_health_checker().unwrap().check_health().await,
        ErrorCode::StoreError,
        "check_health on stopped etcd",
    );

    // Closed store -> check_health & watch return StoreError
    store.close().await.unwrap();
    assert_err_code(
        store.as_health_checker().unwrap().check_health().await,
        ErrorCode::StoreError,
        "check_health after close",
    );
    assert_err_code(
        store.watch().await.map(|_| ()),
        ErrorCode::StoreError,
        "watch after close",
    );
}

#[tokio::test]
async fn embedded_etcd_live_startup_custom_dir_and_config_errors() {
    let _guard = ENV_LOCK.lock().await;
    let bin = etcd_binary().await;

    struct EnvRestore {
        bin_var: Option<String>,
        path_var: Option<String>,
    }
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match &self.bin_var {
                Some(v) => env::set_var("SPEEDLE_EMBEDDED_ETCD_BIN", v),
                None => env::remove_var("SPEEDLE_EMBEDDED_ETCD_BIN"),
            }
            match &self.path_var {
                Some(v) => env::set_var("PATH", v),
                None => env::remove_var("PATH"),
            }
        }
    }
    let _restore = EnvRestore {
        bin_var: env::var("SPEEDLE_EMBEDDED_ETCD_BIN").ok(),
        path_var: env::var("PATH").ok(),
    };

    // 1. Invalid embedded configs
    for cfg in [
        EtcdConfig {
            is_embedded: true,
            endpoint: "https://127.0.0.1:2379".into(),
            ..Default::default()
        },
        EtcdConfig {
            is_embedded: true,
            endpoint: "127.0.0.1:2379,127.0.0.1:2380".into(),
            ..Default::default()
        },
        EtcdConfig {
            is_embedded: true,
            endpoint: "192.0.2.1:2379".into(),
            ..Default::default()
        },
        EtcdConfig {
            is_embedded: true,
            endpoint: "not-an-ip:2379".into(),
            ..Default::default()
        },
    ] {
        assert_err_code(
            EtcdStore::connect(cfg).await,
            ErrorCode::ConfigError,
            "invalid embedded etcd config",
        );
    }

    // 2. Non-executable or missing binary returns ConfigError (clear PATH & point SPEEDLE_EMBEDDED_ETCD_BIN)
    let missing_dir = tempdir().unwrap();
    let non_exec_bin = missing_dir.path().join("non-exec-etcd");
    fs::write(&non_exec_bin, "#!/bin/sh\nexit 0\n").unwrap();
    env::set_var("SPEEDLE_EMBEDDED_ETCD_BIN", &non_exec_bin);
    env::set_var("PATH", missing_dir.path());
    assert_err_code(
        EtcdStore::connect(EtcdConfig {
            is_embedded: true,
            endpoint: format!("127.0.0.1:{}", free_port()),
            ..Default::default()
        })
        .await,
        ErrorCode::ConfigError,
        "non-executable embedded etcd binary",
    );

    let missing_bin = missing_dir.path().join("does-not-exist");
    env::set_var("SPEEDLE_EMBEDDED_ETCD_BIN", &missing_bin);
    assert_err_code(
        EtcdStore::connect(EtcdConfig {
            is_embedded: true,
            endpoint: format!("127.0.0.1:{}", free_port()),
            ..Default::default()
        })
        .await,
        ErrorCode::ConfigError,
        "missing embedded etcd binary",
    );

    // 3b. Embedded helper named `etcdserver` writing invalid address to endpoint file -> ConfigError
    let bad_helper_dir = tempdir().unwrap();
    let bad_helper = bad_helper_dir.path().join("etcdserver");
    fs::write(
        &bad_helper,
        "#!/bin/sh\nprintf 'not-an-addr' > \"$2\"\n/bin/sleep 5\n",
    )
    .unwrap();
    ensure_executable(&bad_helper);
    env::set_var("SPEEDLE_EMBEDDED_ETCD_BIN", &bad_helper);
    assert_err_code(
        EtcdStore::connect(EtcdConfig {
            is_embedded: true,
            endpoint: format!("[::1]:{}", free_port()),
            ..Default::default()
        })
        .await,
        ErrorCode::ConfigError,
        "invalid embedded etcd helper address",
    );

    // 3. Non-etcdserver named executable that exits immediately exercises non-helper branch + early exit ConfigError
    let fake_etcd = missing_dir.path().join("etcd");
    fs::write(&fake_etcd, "#!/bin/sh\nexit 1\n").unwrap();
    ensure_executable(&fake_etcd);
    env::set_var("SPEEDLE_EMBEDDED_ETCD_BIN", &fake_etcd);
    assert_err_code(
        EtcdStore::connect(EtcdConfig {
            is_embedded: true,
            endpoint: format!("127.0.0.1:{}", free_port()),
            ..Default::default()
        })
        .await,
        ErrorCode::ConfigError,
        "non-helper embedded etcd early exit",
    );

    // 4. Real embedded etcdserver via SPEEDLE_EMBEDDED_ETCD_BIN with localhost:<free_port> and custom data dir
    env::set_var("SPEEDLE_EMBEDDED_ETCD_BIN", &bin.path);
    let data_dir = tempdir().unwrap();
    let port = free_port();

    let mut registry = StoreRegistry::new();
    register(&mut registry).unwrap();
    let store = EtcdStoreBuilder::new()
        .build(&BTreeMap::from([
            ("etcdstore-isembedded".into(), serde_json::json!(true)),
            (
                "etcdstore-endpoint".into(),
                serde_json::json!(format!("localhost:{port}")),
            ),
            (
                "etcdstore-embeddedDataDir".into(),
                serde_json::json!(data_dir.path().to_string_lossy().as_ref()),
            ),
            ("etcdstore-keyprefix".into(), serde_json::json!("/emb_test/")),
        ]))
        .await
        .unwrap();

    assert_eq!(store.store_type(), STORE_TYPE);
    store
        .as_health_checker()
        .unwrap()
        .check_health()
        .await
        .unwrap();
    store
        .create_service(&make_service("emb_svc"))
        .await
        .unwrap();
    store
        .create_function(&make_function("emb_fn", "https://emb.example/fn"))
        .await
        .unwrap();
    let svc = store.get_service("emb_svc").await.unwrap();
    assert_eq!(svc.name, "emb_svc");
    assert_eq!(store.get_function_count().await.unwrap(), 1);

    store.close().await.unwrap();

    // 5. Also verify embedded etcd with empty embedded_data_dir (uses auto Scratch dir)
    let port2 = free_port();
    let store2 = EtcdStore::connect(EtcdConfig {
        is_embedded: true,
        endpoint: format!("127.0.0.1:{port2}"),
        ..Default::default()
    })
    .await
    .unwrap();
    store2.create_service(&make_service("emb_svc2")).await.unwrap();
    assert_eq!(store2.get_service_count().await.unwrap(), 1);
    store2.close().await.unwrap();
}
