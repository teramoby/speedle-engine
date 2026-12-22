use speedle_api::{
    ads::{
        Principal, RequestContext, Subject, BUILTIN_ROLE_ANONYMOUS, PRINCIPAL_TYPE_GROUP,
        PRINCIPAL_TYPE_USER,
    },
    discover::{DiscoverPolicyGenerator, DiscoverRequestManager},
    pms::PolicyStoreManager,
    ErrorCode,
};
use speedle_store_file::{
    FileStore, DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST,
    DEFAULT_MAX_DISCOVER_REQUEST_NUM, DISCOVER_STORE_FILE_NAME,
};
use std::{collections::BTreeMap, fs, io::Write};
use tempfile::TempDir;

fn req(service: &str, resource: &str, action: &str, user: Option<&str>) -> RequestContext {
    let subject = user.map(|name| Subject {
        principals: vec![Principal {
            principal_type: PRINCIPAL_TYPE_USER.to_string(),
            name: name.to_string(),
            idd: String::new(),
        }],
        ..Default::default()
    });
    RequestContext {
        subject,
        service_name: service.to_string(),
        resource: resource.to_string(),
        action: action.to_string(),
        attributes: BTreeMap::new(),
    }
}

#[tokio::test]
async fn discover_lifecycle_last_since_reset_and_counts() {
    assert_eq!(DISCOVER_STORE_FILE_NAME, "speedle_discover_requests.json");
    assert_eq!(DEFAULT_MAX_DISCOVER_REQUEST_NUM, 50_000);
    assert_eq!(DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST, 100);

    let dir = TempDir::new().unwrap();
    let policy_path = dir.path().join("policies.json");
    let discover_path = dir.path().join(DISCOVER_STORE_FILE_NAME);
    let store = FileStore::open(&policy_path).unwrap();
    assert!(store.as_discover_manager().is_some());

    // Discovery log is initialized lazily on first discovery call, not on open.
    assert!(!discover_path.exists());
    assert_eq!(store.get_discover_request_count("").await.unwrap(), 0);
    assert!(discover_path.is_file());

    // Empty-log queries return EntityNotFound; reset on empty log is a no-op.
    store.reset_discover_requests("").await.unwrap();
    for res in [
        store.get_last_discover_request("").await.map(|_| ()),
        store.get_discover_requests("").await.map(|_| ()),
        store
            .get_discover_requests_since_revision("", 0)
            .await
            .map(|_| ()),
        store.generate_policies("", "", "", "").await.map(|_| ()),
    ] {
        assert_eq!(res.unwrap_err().code(), ErrorCode::EntityNotFound);
    }

    // Save 100 requests across 10 services, verifying get_last_discover_request at each step.
    for i in 0..100usize {
        let svc = format!("erp{}", i % 10);
        let res = format!("/res{i}");
        let user = format!("user{}", i % 10);
        store
            .save_discover_request(&req(&svc, &res, "read", Some(&user)))
            .await
            .unwrap();
        let (last, rev) = store.get_last_discover_request(&svc).await.unwrap();
        assert_eq!(last.unwrap().resource, res);
        assert_eq!(rev, i as i64);
    }

    assert_eq!(store.get_discover_request_count("").await.unwrap(), 100);
    assert_eq!(store.get_discover_request_count("erp0").await.unwrap(), 10);

    let (all_last, all_rev) = store.get_last_discover_request("").await.unwrap();
    assert_eq!(all_last.unwrap().resource, "/res99");
    assert_eq!(all_rev, 99);

    let err = store
        .get_last_discover_request("unknown")
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::EntityNotFound);

    // Non-empty log with non-matching service returns empty list + current revision.
    let (none_for_unknown, rev) = store.get_discover_requests("unknown").await.unwrap();
    assert!(none_for_unknown.is_empty());
    assert_eq!(rev, 99);

    // Continuous get_last + since_revision (mirrors Go TestGetLastRequestContinously).
    for i in 0..5 {
        store
            .save_discover_request(&req("erp", &format!("/res{i}"), "read", Some("user0")))
            .await
            .unwrap();
    }
    let (last_erp, mid_rev) = store.get_last_discover_request("erp").await.unwrap();
    assert_eq!(last_erp.unwrap().resource, "/res4");
    for i in 5..10 {
        store
            .save_discover_request(&req("erp", &format!("/res{i}"), "read", Some("user0")))
            .await
            .unwrap();
    }
    let (since, end_rev) = store
        .get_discover_requests_since_revision("erp", mid_rev)
        .await
        .unwrap();
    assert_eq!(since.len(), 5);
    assert!(end_rev > mid_rev);
    for (idx, item) in since.iter().enumerate() {
        assert_eq!(item.resource, format!("/res{}", idx + 5));
    }

    // Verify JSON file schema parity on disk.
    let raw: serde_json::Value =
        serde_json::from_slice(&fs::read(&discover_path).unwrap()).unwrap();
    let arr = raw["requests"].as_array().unwrap();
    assert_eq!(arr.len(), 110);
    assert_eq!(arr[0]["index"].as_i64(), Some(0));
    assert_eq!(arr[0]["request"]["serviceName"].as_str(), Some("erp0"));

    // Reset single service keeps others intact.
    store.reset_discover_requests("erp0").await.unwrap();
    let (erp0_after, _) = store.get_discover_requests("erp0").await.unwrap();
    assert!(erp0_after.is_empty());
    assert_eq!(
        store
            .get_last_discover_request("erp0")
            .await
            .unwrap_err()
            .code(),
        ErrorCode::EntityNotFound
    );
    let (erp1_after, _) = store.get_discover_requests("erp1").await.unwrap();
    assert_eq!(erp1_after.len(), 10);

    // Reset all clears the log.
    store.reset_discover_requests("").await.unwrap();
    assert_eq!(store.get_discover_request_count("").await.unwrap(), 0);
    assert_eq!(
        store.get_discover_requests("").await.unwrap_err().code(),
        ErrorCode::EntityNotFound
    );
}

#[tokio::test]
async fn discover_generate_policies_filters_and_aggregates() {
    let dir = TempDir::new().unwrap();
    let store = FileStore::open(dir.path().join("policies.json")).unwrap();

    let alice = Principal {
        principal_type: PRINCIPAL_TYPE_USER.to_string(),
        name: "alice".to_string(),
        idd: "corp".to_string(),
    };
    let devs = Principal {
        principal_type: PRINCIPAL_TYPE_GROUP.to_string(),
        name: "devs".to_string(),
        idd: String::new(),
    };

    let samples = [
        RequestContext {
            service_name: "svc".to_string(),
            resource: "/a".to_string(),
            action: "get".to_string(),
            subject: Some(Subject {
                principals: vec![devs.clone(), alice.clone()],
                ..Default::default()
            }),
            ..Default::default()
        },
        RequestContext {
            service_name: "svc".to_string(),
            resource: "/a".to_string(),
            action: "put".to_string(),
            subject: Some(Subject {
                principals: vec![alice.clone()],
                ..Default::default()
            }),
            ..Default::default()
        },
        // Duplicate action is deduplicated.
        RequestContext {
            service_name: "svc".to_string(),
            resource: "/a".to_string(),
            action: "put".to_string(),
            subject: Some(Subject {
                principals: vec![alice.clone()],
                ..Default::default()
            }),
            ..Default::default()
        },
        // Anonymous requests (None subject and empty principals).
        req("svc", "/b", "get", None),
        RequestContext {
            service_name: "svc".to_string(),
            resource: "/b".to_string(),
            action: "put".to_string(),
            subject: Some(Subject::default()),
            ..Default::default()
        },
        // Other service.
        req("other", "/x", "post", Some("bob")),
    ];

    for r in &samples {
        store.save_discover_request(r).await.unwrap();
    }

    let (services, rev) = store
        .generate_policies("svc", PRINCIPAL_TYPE_USER, "alice", "corp")
        .await
        .unwrap();
    assert_eq!(rev, (samples.len() - 1) as i64);
    let svc = services.get("svc").unwrap();
    assert_eq!(svc.role_policies.len(), 1);
    assert_eq!(svc.role_policies[0].principals, vec!["idd=corp:user:alice"]);

    let alice_policy = svc
        .policies
        .iter()
        .find(|p| p.principals[0][0] == "role:role_idd=corp:user:alice")
        .unwrap();
    assert_eq!(alice_policy.permissions[0].resource, "/a");
    assert_eq!(alice_policy.permissions[0].actions, vec!["get", "put"]);

    let anon_policy = svc
        .policies
        .iter()
        .find(|p| p.principals[0][0] == format!("role:{BUILTIN_ROLE_ANONYMOUS}"))
        .unwrap();
    assert_eq!(anon_policy.permissions[0].resource, "/b");
    assert_eq!(anon_policy.permissions[0].actions, vec!["get", "put"]);

    let (all_for_svc, _) = store.generate_policies("svc", "", "", "").await.unwrap();
    assert_eq!(all_for_svc.get("svc").unwrap().role_policies.len(), 2);

    let (all_services, _) = store.generate_policies("", "", "", "").await.unwrap();
    assert_eq!(all_services.len(), 2);
}

fn write_seeded_discover_file(path: &std::path::Path, start_index: i64, count: usize) {
    let f = fs::File::create(path).unwrap();
    let mut w = std::io::BufWriter::new(f);
    w.write_all(br#"{"requests":["#).unwrap();
    for i in 0..count {
        if i > 0 {
            w.write_all(b",").unwrap();
        }
        let idx = start_index + i as i64;
        write!(
            w,
            r#"{{"index":{idx},"request":{{"serviceName":"svc","resource":"/r{i}","action":"get"}}}}"#
        )
        .unwrap();
    }
    w.write_all(br#"]}"#).unwrap();
    w.flush().unwrap();
}

#[tokio::test]
async fn discover_eviction_at_max_cap_oversized_go_log_and_revision_overflow() {
    let cap = DEFAULT_MAX_DISCOVER_REQUEST_NUM as usize;
    let delete_num = DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST as usize;

    // 1. Exact cap eviction: 50,000 entries -> saving 1 evicts oldest 100 and appends 1.
    let dir = TempDir::new().unwrap();
    let discover_path = dir.path().join(DISCOVER_STORE_FILE_NAME);
    write_seeded_discover_file(&discover_path, 0, cap);

    let store = FileStore::open(dir.path().join("policies.json")).unwrap();
    store
        .save_discover_request(&req("svc", "/after-cap", "post", Some("alice")))
        .await
        .unwrap();

    let (all, rev) = store.get_discover_requests("").await.unwrap();
    assert_eq!(all.len(), cap - delete_num + 1);
    assert_eq!(rev, cap as i64);
    assert_eq!(all.first().unwrap().resource, format!("/r{delete_num}"));
    assert_eq!(all.last().unwrap().resource, "/after-cap");

    // 2. Oversized log imported from uncapped Go store (cap + 25 entries) gets bounded cleanly.
    let dir2 = TempDir::new().unwrap();
    let discover_path2 = dir2.path().join(DISCOVER_STORE_FILE_NAME);
    write_seeded_discover_file(&discover_path2, 0, cap + 25);

    let store2 = FileStore::open(dir2.path().join("policies.json")).unwrap();
    store2
        .save_discover_request(&req("svc", "/bounded", "get", None))
        .await
        .unwrap();
    let (all2, rev2) = store2.get_discover_requests("").await.unwrap();
    assert_eq!(all2.len(), cap - delete_num + 1);
    assert_eq!(rev2, (cap + 25) as i64);
    assert_eq!(
        all2.first().unwrap().resource,
        format!("/r{}", 25 + delete_num)
    );
    assert_eq!(all2.last().unwrap().resource, "/bounded");

    // 3. Revision overflow at i64::MAX returns ExceedLimit.
    let dir3 = TempDir::new().unwrap();
    let discover_path3 = dir3.path().join(DISCOVER_STORE_FILE_NAME);
    write_seeded_discover_file(&discover_path3, i64::MAX, 1);

    let store3 = FileStore::open(dir3.path().join("policies.json")).unwrap();
    let err = store3
        .save_discover_request(&req("svc", "/overflow", "get", None))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ExceedLimit);
}

#[tokio::test]
async fn discover_handles_null_requests_and_corrupt_json() {
    let dir = TempDir::new().unwrap();
    let discover_path = dir.path().join(DISCOVER_STORE_FILE_NAME);
    fs::write(&discover_path, br#"{"requests": null}"#).unwrap();

    let store = FileStore::open(dir.path().join("policies.json")).unwrap();
    assert_eq!(store.get_discover_request_count("").await.unwrap(), 0);
    store
        .save_discover_request(&req("svc", "/ok", "get", None))
        .await
        .unwrap();
    assert_eq!(store.get_discover_request_count("").await.unwrap(), 1);

    // Corrupt JSON returns SerializationError.
    fs::write(&discover_path, b"{corrupt").unwrap();
    let err = store.get_discover_requests("").await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::SerializationError);

    // Removing the initialized discover file causes StoreError (not silent recreation).
    fs::remove_file(&discover_path).unwrap();
    let err = store.get_discover_requests("").await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::StoreError);
}
