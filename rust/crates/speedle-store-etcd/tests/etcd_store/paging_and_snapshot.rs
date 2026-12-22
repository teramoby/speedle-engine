use crate::common::{assert_err_code, make_function, IsolatedEtcd};
use speedle_api::{
    pms::{
        FunctionManager, Policy, PolicyManager, RolePolicy, RolePolicyManager, Service,
        ServiceManager, DENY, GRANT, TYPE_APPLICATION, TYPE_K8S_CLUSTER,
    },
    ErrorCode,
};
use std::collections::HashSet;

#[tokio::test]
async fn get_service_itself_matches_whole_names() {
    let iso = IsolatedEtcd::new("svc_itself").await;
    let s = iso.store();

    s.create_service(&Service {
        name: "app2".into(),
        service_type: TYPE_K8S_CLUSTER.into(),
        ..Default::default()
    })
    .await
    .unwrap();

    // "app" is a prefix of "app2" but not a service.
    assert_err_code(
        s.get_service_itself("app").await,
        ErrorCode::EntityNotFound,
        "prefix-only service name",
    );
    let svc = s.get_service_itself("app2").await.unwrap();
    assert_eq!(svc.name, "app2");
    assert_eq!(svc.service_type, TYPE_K8S_CLUSTER);

    iso.cleanup().await;
}

#[tokio::test]
async fn get_services_and_rules_pages_and_large_cursor_scan() {
    let iso = IsolatedEtcd::new("paging").await;
    let s = iso.store();

    // Port of TestGetServicesPages
    for name in ["a", "b", "c"] {
        s.create_service(&Service {
            name: name.into(),
            policies: vec![Policy {
                name: "p".into(),
                effect: GRANT.into(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    }
    let (page1, next) = s.get_services("", 2, false).await.unwrap();
    assert_eq!(page1.len(), 2);
    assert_eq!(next, "c");
    assert!(page1[0].policies.is_empty());

    let (page2, next2) = s.get_services(&next, -1, true).await.unwrap();
    assert_eq!(page2.len(), 1);
    assert_eq!(page2[0].name, "c");
    assert!(next2.is_empty());
    assert_eq!(page2[0].policies.len(), 1);

    // Port of TestGetPoliciesAndRolePoliciesPages
    s.create_service(&Service {
        name: "app".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    for i in 0..3 {
        s.create_policy(
            "app",
            &Policy {
                name: format!("p{i}"),
                effect: GRANT.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        s.create_role_policy(
            "app",
            &RolePolicy {
                name: format!("rp{i}"),
                effect: GRANT.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    }

    let (pol1, pol_next) = s.get_policies("app", "", 2).await.unwrap();
    assert_eq!(pol1.len(), 2);
    assert!(!pol_next.is_empty());
    let (pol2, pol_last) = s.get_policies("app", &pol_next, 2).await.unwrap();
    assert_eq!(pol2.len(), 1);
    assert!(pol_last.is_empty());
    assert_err_code(
        s.get_policies("app", "", 0).await,
        ErrorCode::InvalidRequest,
        "get_policies amount 0",
    );

    let (rp1, rp_next) = s.get_role_policies("app", "", 2).await.unwrap();
    assert_eq!(rp1.len(), 2);
    assert!(!rp_next.is_empty());
    let (rp2, rp_last) = s.get_role_policies("app", &rp_next, 3).await.unwrap();
    assert_eq!(rp2.len(), 1);
    assert!(rp_last.is_empty());
    assert_err_code(
        s.get_role_policies("app", "", -1).await,
        ErrorCode::InvalidRequest,
        "get_role_policies amount -1",
    );

    // Also verify unexpected/orphan keys under services/ are ignored cleanly during snapshot & counts.
    let mut raw = iso.raw_client().await;
    raw.put(format!("{}services/orphan/type", iso.prefix), b"application", None)
        .await
        .unwrap();
    raw.put(format!("{}services/app/extra", iso.prefix), b"ignored", None)
        .await
        .unwrap();
    let snap2 = s.read_snapshot().await.unwrap();
    assert_eq!(snap2.services.len(), 4);
    assert_eq!(s.get_service_count().await.unwrap(), 4);

    iso.cleanup().await;
}

#[tokio::test]
async fn recovery_snapshot_and_paged_scan_include_prefix_related_ids() {
    let iso = IsolatedEtcd::new("snapshot").await;
    let s = iso.store();

    // Port of TestRecoverySnapshotIncludesPrefixRelatedIDsAcrossPages:
    // 1200 * 2 = 2400 policies with prefix-related IDs ("0000" and "00000") across PAGE=1000 scans.
    let mut service = Service {
        name: "app".into(),
        service_type: TYPE_APPLICATION.into(),
        ..Default::default()
    };
    let mut expected_ids = HashSet::new();
    for i in 0..1200 {
        let id = format!("{i:04}");
        let id_ext = format!("{id}0");
        expected_ids.insert(id.clone());
        expected_ids.insert(id_ext.clone());
        service.policies.push(Policy {
            id,
            effect: DENY.into(),
            principals: vec![vec!["user:alice".into()]],
            ..Default::default()
        });
        service.policies.push(Policy {
            id: id_ext,
            effect: GRANT.into(),
            principals: vec![vec!["user:bob".into()]],
            ..Default::default()
        });
    }
    service.role_policies.push(RolePolicy {
        id: "reader".into(),
        effect: GRANT.into(),
        principals: vec!["user:alice".into()],
        roles: vec!["reader".into()],
        ..Default::default()
    });
    s.create_service(&service).await.unwrap();
    s.create_function(&make_function("f", "http://127.0.0.1:1"))
        .await
        .unwrap();

    let snapshot = s.read_snapshot().await.unwrap();
    assert_eq!(snapshot.services.len(), 1);
    assert_eq!(snapshot.services[0].policies.len(), 2400);
    assert_eq!(snapshot.services[0].role_policies.len(), 1);
    assert_eq!(snapshot.functions.len(), 1);

    let seen: HashSet<String> = snapshot.services[0]
        .policies
        .iter()
        .map(|p| p.id.clone())
        .collect();
    assert_eq!(seen, expected_ids);

    // Also exercise Db::page inner continuation loop (amount > 999)
    let (paged_pols, next_cursor) = s.get_policies("app", "", 1500).await.unwrap();
    assert_eq!(paged_pols.len(), 1500);
    assert!(!next_cursor.is_empty());
    let (rest_pols, end_cursor) = s.get_policies("app", &next_cursor, 1500).await.unwrap();
    assert_eq!(rest_pols.len(), 900);
    assert!(end_cursor.is_empty());

    iso.cleanup().await;
}
