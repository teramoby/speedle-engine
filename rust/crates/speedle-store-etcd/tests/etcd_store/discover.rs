use crate::common::{assert_err_code, make_discover_request, IsolatedEtcd};
use etcd_client::{GetOptions, Txn, TxnOp};
use speedle_api::{
    ads::{Principal, RequestContext, Subject},
    discover::{
        DiscoverPolicyGenerator, DiscoverRequestManager,
        DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST, DEFAULT_MAX_DISCOVER_REQUEST_NUM,
    },
    ErrorCode,
};
use std::collections::BTreeMap;

#[tokio::test]
async fn discover_requests_last_since_revision_paging_and_reset() {
    let iso = IsolatedEtcd::new("discover").await;
    let s = iso.store();

    // Port of TestGetLastRequestContinously
    for i in 0..5 {
        let req = make_discover_request("erp", &format!("/res{i}"), "read", &format!("user{i}"));
        s.save_discover_request(&req).await.unwrap();
    }
    let (last_req, revision) = s.get_last_discover_request("erp").await.unwrap();
    assert_eq!(last_req.unwrap().resource, "/res4");

    for i in 5..10 {
        let req = make_discover_request("erp", &format!("/res{i}"), "read", &format!("user{i}"));
        s.save_discover_request(&req).await.unwrap();
    }
    let (since, new_rev) = s
        .get_discover_requests_since_revision("erp", revision)
        .await
        .unwrap();
    assert!(new_rev > revision);
    assert_eq!(since.len(), 5);
    for (idx, req) in since.iter().enumerate() {
        assert_eq!(req.resource, format!("/res{}", idx + 5));
    }

    // Missing service returns EntityNotFound on get_last_discover_request
    assert_err_code(
        s.get_last_discover_request("missing-svc").await,
        ErrorCode::EntityNotFound,
        "missing service last discover request",
    );
    assert_err_code(
        s.get_last_discover_request("bad/svc").await,
        ErrorCode::InvalidRequest,
        "invalid service name in discover",
    );

    // Port of TestResetDiscoverRequests
    s.reset_discover_requests("").await.unwrap();
    for i in 0..30 {
        let svc = format!("erp{}", i % 10);
        let req = make_discover_request(&svc, &format!("/res{i}"), "read", &format!("user{}", i % 10));
        s.save_discover_request(&req).await.unwrap();
    }
    let (erp0_reqs, _) = s.get_discover_requests("erp0").await.unwrap();
    assert_eq!(erp0_reqs.len(), 3);

    s.reset_discover_requests("erp0").await.unwrap();
    let (zero_erp0, _) = s.get_discover_requests("erp0").await.unwrap();
    assert!(zero_erp0.is_empty());

    let (all_last, _) = s.get_last_discover_request("").await.unwrap();
    assert!(all_last.is_some());

    s.reset_discover_requests("").await.unwrap();
    let (zero_all, _) = s.get_discover_requests("").await.unwrap();
    assert!(zero_all.is_empty());

    iso.cleanup().await;
}

#[tokio::test]
async fn discover_requests_paged_over_1000_and_generate_policies() {
    let iso = IsolatedEtcd::new("disc_gen").await;
    let s = iso.store();

    // Insert 1050 discover requests via batched etcd txns under <prefix>isAllowedRequests/ to exercise PAGE=1000 scan.
    let mut raw = iso.raw_client().await;
    let disc_prefix = format!("{}isAllowedRequests/", iso.prefix);
    let sample_bytes = serde_json::to_vec(&make_discover_request("bulk", "/r0", "read", "u")).unwrap();
    let mut ops = Vec::new();
    for i in 0..1050 {
        ops.push(TxnOp::put(
            format!("{disc_prefix}bulk/2026-01-01 00:00:{i:06} +0000 UTC"),
            sample_bytes.clone(),
            None,
        ));
        if ops.len() == 100 {
            raw.txn(Txn::new().and_then(std::mem::take(&mut ops)))
                .await
                .unwrap();
        }
    }
    if !ops.is_empty() {
        raw.txn(Txn::new().and_then(ops)).await.unwrap();
    }
    let (bulk_reqs, _) = s.get_discover_requests("bulk").await.unwrap();
    assert_eq!(bulk_reqs.len(), 1050);

    s.reset_discover_requests("").await.unwrap();

    // Port of TestGeneratePolicies
    for (svc, user, action, range) in [
        ("erp", "user1", "read", 0..5),
        ("erp", "user2", "write", 5..10),
        ("erp1", "user1", "write", 0..5),
        ("erp1", "user2", "read", 5..10),
    ] {
        for i in range {
            let req = make_discover_request(svc, &format!("/res{i}"), action, user);
            s.save_discover_request(&req).await.unwrap();
        }
    }

    let (svc_map, _) = s.generate_policies("erp", "", "user1", "").await.unwrap();
    assert_eq!(svc_map["erp"].policies.len(), 5);
    assert_eq!(svc_map["erp"].policies[0].permissions[0].actions, vec!["read"]);

    let (svc_map, _) = s.generate_policies("erp1", "", "user1", "").await.unwrap();
    assert_eq!(svc_map["erp1"].policies.len(), 5);
    assert_eq!(
        svc_map["erp1"].policies[0].permissions[0].actions,
        vec!["write"]
    );

    let (svc_map, _) = s.generate_policies("erp", "", "user2", "").await.unwrap();
    assert_eq!(svc_map["erp"].policies.len(), 5);
    assert_eq!(
        svc_map["erp"].policies[0].permissions[0].actions,
        vec!["write"]
    );

    let (svc_map, _) = s.generate_policies("erp1", "", "user2", "").await.unwrap();
    assert_eq!(svc_map["erp1"].policies.len(), 5);
    assert_eq!(
        svc_map["erp1"].policies[0].permissions[0].actions,
        vec!["read"]
    );

    let (svc_map, _) = s.generate_policies("erp", "", "", "").await.unwrap();
    assert_eq!(svc_map["erp"].role_policies.len(), 2);
    assert_eq!(svc_map["erp"].policies.len(), 10);

    let (svc_map, _) = s.generate_policies("erp1", "", "", "").await.unwrap();
    assert_eq!(svc_map["erp1"].role_policies.len(), 2);
    assert_eq!(svc_map["erp1"].policies.len(), 10);

    // Anonymous subject also generates anonymous_role policies
    s.save_discover_request(&RequestContext {
        subject: Some(Subject::default()),
        service_name: "anon".into(),
        resource: "/public".into(),
        action: "get".into(),
        attributes: BTreeMap::new(),
    })
    .await
    .unwrap();
    let (anon_map, _) = s.generate_policies("anon", "", "", "").await.unwrap();
    assert_eq!(anon_map["anon"].policies.len(), 1);

    iso.cleanup().await;
}

#[tokio::test]
async fn discover_prefix_isolation_default_legacy_path_and_max_pruning() {
    // Port of TestDiscoverRequestsStayWithTheirKeyPrefix
    let first_iso = IsolatedEtcd::new("disc_first").await;
    let first = first_iso.store();
    let second = first_iso.open_another("/discover-second/").await;

    let scoped_req = make_discover_request("scoped", "res", "read", "alice");
    first.save_discover_request(&scoped_req).await.unwrap();

    let (second_reqs, _) = second.get_discover_requests("scoped").await.unwrap();
    assert!(second_reqs.is_empty());

    second.reset_discover_requests("").await.unwrap();
    let (first_reqs, _) = first.get_discover_requests("scoped").await.unwrap();
    assert_eq!(first_reqs.len(), 1);

    // Verify custom prefix wrote under <prefix>isAllowedRequests/scoped/...
    let mut raw = first_iso.raw_client().await;
    let custom_keys = raw
        .get(
            format!("{}isAllowedRequests/scoped/", first_iso.prefix),
            Some(GetOptions::new().with_prefix().with_keys_only()),
        )
        .await
        .unwrap();
    assert_eq!(custom_keys.count(), 1);

    second.close().await.unwrap();
    first_iso.cleanup().await;

    // Port of TestDefaultKeyPrefixKeepsEarlierDiscoverRequests on a dedicated etcdserver
    let def_iso = IsolatedEtcd::new_dedicated_default_prefix().await;
    let s = def_iso.store();
    let mut raw = def_iso.raw_client().await;

    let legacy_req = RequestContext {
        subject: Some(Subject {
            principals: vec![Principal {
                principal_type: "user".into(),
                name: "alice".into(),
                idd: String::new(),
            }],
            ..Default::default()
        }),
        service_name: "legacy".into(),
        resource: "res".into(),
        action: "read".into(),
        attributes: BTreeMap::new(),
    };
    let legacy_bytes = serde_json::to_vec(&legacy_req).unwrap();
    raw.put(
        "/isAllowedRequests/legacy/2026-01-01 00:00:00 +0000 UTC",
        legacy_bytes,
        None,
    )
    .await
    .unwrap();
    let (got_legacy, _) = s.get_last_discover_request("legacy").await.unwrap();
    assert_eq!(got_legacy.unwrap().service_name, "legacy");

    // Verify put_request writes to /isAllowedRequests/<svc>/<timestamp> when using default /speedle_ps/ prefix
    s.put_request(&make_discover_request("svc_def", "/r1", "get", "bob"))
        .await
        .unwrap();
    let keys = raw
        .get(
            "/isAllowedRequests/svc_def/",
            Some(GetOptions::new().with_prefix().with_keys_only()),
        )
        .await
        .unwrap();
    assert_eq!(keys.count(), 1);

    // Exercise max-request pruning (>= DEFAULT_MAX_DISCOVER_REQUEST_NUM = 50_000)
    // Pre-populate 49,999 keys under /isAllowedRequests/prune/ via 100-op txns, then call put_request once!
    s.reset_discover_requests("").await.unwrap();
    let total_pre = (DEFAULT_MAX_DISCOVER_REQUEST_NUM - 1) as usize;
    let payload = b"{}".to_vec();
    let mut ops = Vec::with_capacity(100);
    for i in 0..total_pre {
        ops.push(TxnOp::put(
            format!("/isAllowedRequests/prune/k_{i:06}"),
            payload.clone(),
            None,
        ));
        if ops.len() == 100 {
            raw.txn(Txn::new().and_then(std::mem::take(&mut ops)))
                .await
                .unwrap();
        }
    }
    if !ops.is_empty() {
        raw.txn(Txn::new().and_then(ops)).await.unwrap();
    }

    let count_at_insert = s
        .put_request(&make_discover_request("prune_latest", "/newest", "get", "alice"))
        .await
        .unwrap();
    assert_eq!(count_at_insert, DEFAULT_MAX_DISCOVER_REQUEST_NUM);

    let remaining = raw
        .get(
            "/isAllowedRequests/",
            Some(GetOptions::new().with_prefix().with_count_only()),
        )
        .await
        .unwrap()
        .count();
    assert_eq!(
        remaining,
        DEFAULT_MAX_DISCOVER_REQUEST_NUM - DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST
    );

    let (newest, _) = s.get_last_discover_request("prune_latest").await.unwrap();
    assert_eq!(newest.unwrap().resource, "/newest");

    def_iso.cleanup().await;
}
