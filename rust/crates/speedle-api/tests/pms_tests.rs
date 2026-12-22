use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use futures::StreamExt;
use speedle_api::error::{ErrorCode, Result, SpeedleError};
use speedle_api::pms::{
    into_ads_store, is_function_type, storage_change_channel, EventType, Function,
    FunctionManager, Permission, Policy, PolicyAndRolePolicyCount, PolicyManager, PolicyStore,
    PolicyStoreManager, PolicyStoreManagerADS, PolicyStoreWatcher, RolePolicy, RolePolicyManager,
    Service, ServiceManager, StorageChangeChannel, StoreChangeEvent, StoreEventContent,
    StoreManager, StoreUpdateData, SyncReloadData, DENY, FUNCTION_TYPE_BOOL,
    FUNCTION_TYPE_DATETIME, FUNCTION_TYPE_NUMERIC, FUNCTION_TYPE_STRING, GLOBAL_SERVICE, GRANT,
    TYPE_APPLICATION, TYPE_K8S_CLUSTER,
};

#[test]
fn test_is_function_type() {
    let valid = [
        FUNCTION_TYPE_STRING,
        FUNCTION_TYPE_NUMERIC,
        FUNCTION_TYPE_BOOL,
        FUNCTION_TYPE_DATETIME,
        "string[]",
        "numeric[]",
        "bool[]",
        "datetime[]",
    ];
    for name in valid {
        assert!(is_function_type(name), "{name:?} should be accepted");
    }

    let invalid = [
        "",
        "String",
        "integer",
        "number",
        "object",
        "string[][]",
        "[]",
        "string[",
        "string ]",
        " string",
    ];
    for name in invalid {
        assert!(!is_function_type(name), "{name:?} should be rejected");
    }
}

#[test]
fn test_validate_type_declarations() {
    let cases = [
        (Function::default(), true),
        (
            Function {
                params: vec![],
                result: String::new(),
                ..Default::default()
            },
            true,
        ),
        (
            Function {
                params: vec!["numeric".into(), "string[]".into()],
                result: "bool".into(),
                ..Default::default()
            },
            true,
        ),
        (
            Function {
                params: vec!["numeric".into(), "integer".into()],
                ..Default::default()
            },
            false,
        ),
        (
            Function {
                result: "object".into(),
                ..Default::default()
            },
            false,
        ),
        (
            Function {
                result: "string[][]".into(),
                ..Default::default()
            },
            false,
        ),
    ];

    for (func, valid) in cases {
        let res = func.validate_type_declarations();
        assert_eq!(res.is_ok(), valid, "func={func:?}, res={res:?}");
        if let Err(err) = res {
            assert_eq!(err.code(), ErrorCode::InvalidRequest);
        }
    }
}

#[test]
fn test_function_type_declarations_json() {
    let plain = Function {
        name: "f".into(),
        func_url: "https://f".into(),
        ..Default::default()
    };
    let json = serde_json::to_string(&plain).unwrap();
    assert_eq!(json, r#"{"name":"f","funcURL":"https://f"}"#);

    let full = Function {
        name: "f".into(),
        func_url: "https://f".into(),
        params: vec!["numeric".into(), "string[]".into()],
        result: "bool".into(),
        ..Default::default()
    };
    let data = serde_json::to_string(&full).unwrap();
    let decoded: Function = serde_json::from_str(&data).unwrap();
    assert_eq!(decoded.params, vec!["numeric", "string[]"]);
    assert_eq!(decoded.result, "bool");
}

#[test]
fn test_pms_json_wire_compatibility_and_null_handling() {
    assert_eq!(GRANT, "grant");
    assert_eq!(DENY, "deny");
    assert_eq!(TYPE_K8S_CLUSTER, "k8s-cluster");
    assert_eq!(TYPE_APPLICATION, "application");
    assert_eq!(GLOBAL_SERVICE, "global");

    let policy = Policy {
        id: "p1".into(),
        name: "".into(),
        effect: GRANT.into(),
        permissions: vec![Permission {
            resource: "res".into(),
            resource_expression: String::new(),
            actions: vec!["get".into()],
        }],
        principals: vec![vec!["user:alice".into()]],
        condition: String::new(),
        metadata: BTreeMap::new(),
    };
    let p_json = serde_json::to_string(&policy).unwrap();
    assert_eq!(
        p_json,
        r#"{"id":"p1","name":"","effect":"grant","permissions":[{"resource":"res","actions":["get"]}],"principals":[["user:alice"]]}"#
    );

    let rp = RolePolicy {
        id: "rp1".into(),
        name: "rp".into(),
        effect: DENY.into(),
        roles: vec!["admin".into()],
        principals: vec!["user:bob".into()],
        resources: vec!["r".into()],
        resource_expressions: vec!["r.*".into()],
        condition: "1 == 1".into(),
        metadata: BTreeMap::from([("k".into(), "v".into())]),
    };
    let rp_json = serde_json::to_string(&rp).unwrap();
    assert!(rp_json.contains(r#""resourceExpressions":["r.*"]"#));
    let rp_roundtrip: RolePolicy = serde_json::from_str(&rp_json).unwrap();
    assert_eq!(rp_roundtrip, rp);

    let svc = Service {
        name: "app".into(),
        service_type: TYPE_APPLICATION.into(),
        policies: vec![policy.clone()],
        role_policies: vec![rp.clone()],
        metadata: BTreeMap::new(),
    };
    let svc_json = serde_json::to_string(&svc).unwrap();
    assert!(svc_json.contains(r#""rolePolicies""#));
    assert!(svc_json.contains(r#""type":"application""#));

    let store = PolicyStore {
        functions: vec![Function {
            name: "fn1".into(),
            description: "d".into(),
            func_url: "http://u".into(),
            local_func_url: "http://l".into(),
            ca: "pem".into(),
            result_cachable: true,
            result_ttl: 60,
            params: vec!["string".into()],
            result: "bool".into(),
            metadata: BTreeMap::from([("m".into(), "1".into())]),
        }],
        services: vec![svc],
    };
    let store_json = serde_json::to_string(&store).unwrap();
    let decoded_store: PolicyStore = serde_json::from_str(&store_json).unwrap();
    assert_eq!(decoded_store, store);

    let counts = PolicyAndRolePolicyCount {
        policy_count: 3,
        role_policy_count: 2,
    };
    assert_eq!(
        serde_json::to_string(&counts).unwrap(),
        r#"{"policycount":3,"rolePolicycount":2}"#
    );
    assert_eq!(
        serde_json::to_string(&PolicyAndRolePolicyCount::default()).unwrap(),
        "{}"
    );

    // Go nil slices/maps serialize as null; verify null deserializes cleanly to defaults.
    let null_json = r#"{
        "name": "s",
        "type": null,
        "policies": null,
        "rolePolicies": null,
        "metadata": null
    }"#;
    let from_null: Service = serde_json::from_str(null_json).unwrap();
    assert_eq!(from_null.name, "s");
    assert!(from_null.policies.is_empty());
    assert!(from_null.role_policies.is_empty());
    assert!(from_null.metadata.is_empty());
}

#[test]
fn test_store_change_event_and_channel() {
    let ev_reload = StoreChangeEvent::full_reload(42, Some(PolicyStore::default()));
    assert_eq!(ev_reload.event_type, EventType::FullReload);
    assert_eq!(ev_reload.id, 42);
    assert!(matches!(ev_reload.content, StoreEventContent::FullReload(Some(_))));

    let ev_unavail = StoreChangeEvent::store_unavailable();
    assert_eq!(ev_unavail.event_type, EventType::StoreUnavailable);
    assert_eq!(ev_unavail.content, StoreEventContent::None);

    let ev_policy = StoreChangeEvent::new(
        EventType::PolicyAdd,
        7,
        StoreEventContent::Policies(vec![StoreUpdateData {
            service_name: "svc".into(),
            data: Policy {
                id: "1".into(),
                ..Default::default()
            },
        }]),
    );
    assert_eq!(ev_policy.event_type, EventType::PolicyAdd);

    let sync = SyncReloadData {
        services: vec!["svc".into()],
        policies: BTreeMap::from([(1, "svc".into())]),
        role_policies: BTreeMap::from([(2, "svc".into())]),
        functions: vec!["fn1".into()],
    };
    let ev_sync = StoreChangeEvent::new(
        EventType::SyncReload,
        9,
        StoreEventContent::SyncReload(sync.clone()),
    );
    assert_eq!(ev_sync.content, StoreEventContent::SyncReload(sync));

    let (mut tx, mut rx) = storage_change_channel(4);
    tx.try_send(ev_unavail.clone()).unwrap();
    drop(tx);
    let received = futures::executor::block_on(rx.next());
    assert_eq!(received, Some(ev_unavail));
}

struct DummyStore;

#[async_trait]
impl StoreManager for DummyStore {
    async fn read_policy_store(&self) -> Result<PolicyStore> {
        Ok(PolicyStore {
            services: vec![Service {
                name: "s1".into(),
                ..Default::default()
            }],
            ..Default::default()
        })
    }
    async fn write_policy_store(&self, _store: &PolicyStore) -> Result<()> {
        Ok(())
    }
    fn store_type(&self) -> &str {
        "dummy"
    }
}

#[async_trait]
impl FunctionManager for DummyStore {
    async fn create_function(&self, function: &Function) -> Result<Function> {
        Ok(function.clone())
    }
    async fn delete_function(&self, _func_name: &str) -> Result<()> {
        Ok(())
    }
    async fn delete_functions(&self) -> Result<()> {
        Ok(())
    }
    async fn get_function(&self, func_name: &str) -> Result<Function> {
        Ok(Function {
            name: func_name.into(),
            ..Default::default()
        })
    }
    async fn list_all_functions(&self, _filter: &str) -> Result<Vec<Function>> {
        Ok(vec![])
    }
    async fn get_function_count(&self) -> Result<i64> {
        Ok(0)
    }
}

#[async_trait]
impl ServiceManager for DummyStore {
    async fn create_service(&self, _service: &Service) -> Result<()> {
        Ok(())
    }
    async fn delete_service(&self, _service_name: &str) -> Result<()> {
        Ok(())
    }
    async fn delete_services(&self) -> Result<()> {
        Ok(())
    }
    async fn get_service(&self, service_name: &str) -> Result<Service> {
        Ok(Service {
            name: service_name.into(),
            ..Default::default()
        })
    }
    async fn list_all_services(&self) -> Result<Vec<Service>> {
        Ok(vec![])
    }
    async fn get_service_count(&self) -> Result<i64> {
        Ok(0)
    }
    async fn get_service_names(&self) -> Result<Vec<String>> {
        Ok(vec![])
    }
    async fn get_policy_and_role_policy_counts(
        &self,
    ) -> Result<BTreeMap<String, PolicyAndRolePolicyCount>> {
        Ok(BTreeMap::new())
    }
}

#[async_trait]
impl PolicyManager for DummyStore {
    async fn create_policy(&self, _service_name: &str, policy: &Policy) -> Result<Policy> {
        Ok(policy.clone())
    }
    async fn delete_policy(&self, _service_name: &str, _id: &str) -> Result<()> {
        Ok(())
    }
    async fn delete_policies(&self, _service_name: &str) -> Result<()> {
        Ok(())
    }
    async fn get_policy(&self, _service_name: &str, id: &str) -> Result<Policy> {
        Ok(Policy {
            id: id.into(),
            ..Default::default()
        })
    }
    async fn list_all_policies(&self, _service_name: &str, _filter: &str) -> Result<Vec<Policy>> {
        Ok(vec![])
    }
    async fn get_policy_count(&self, _service_name: &str) -> Result<i64> {
        Ok(0)
    }
}

#[async_trait]
impl RolePolicyManager for DummyStore {
    async fn create_role_policy(
        &self,
        _service_name: &str,
        policy: &RolePolicy,
    ) -> Result<RolePolicy> {
        Ok(policy.clone())
    }
    async fn delete_role_policy(&self, _service_name: &str, _id: &str) -> Result<()> {
        Ok(())
    }
    async fn delete_role_policies(&self, _service_name: &str) -> Result<()> {
        Ok(())
    }
    async fn get_role_policy(&self, _service_name: &str, id: &str) -> Result<RolePolicy> {
        Ok(RolePolicy {
            id: id.into(),
            ..Default::default()
        })
    }
    async fn list_all_role_policies(
        &self,
        _service_name: &str,
        _filter: &str,
    ) -> Result<Vec<RolePolicy>> {
        Ok(vec![])
    }
    async fn get_role_policy_count(&self, _service_name: &str) -> Result<i64> {
        Ok(0)
    }
}

#[async_trait]
impl PolicyStoreWatcher for DummyStore {
    async fn watch(&self) -> Result<StorageChangeChannel> {
        Err(SpeedleError::new(ErrorCode::StoreError, "unimplemented"))
    }
    async fn stop_watch(&self) {}
}

#[async_trait]
impl PolicyStoreManager for DummyStore {}

#[test]
fn test_policy_store_manager_ads_adapter_and_defaults() {
    let store: Arc<dyn PolicyStoreManager> = Arc::new(DummyStore);
    assert!(store.as_health_checker().is_none());
    assert!(store.as_discover_manager().is_none());
    assert!(store.as_gate_provider().is_none());
    assert!(!store.require_watch());

    let ads_store: Arc<dyn PolicyStoreManagerADS> = into_ads_store(store);
    assert_eq!(ads_store.store_type(), "dummy");
    assert!(ads_store.as_health_checker().is_none());
    assert!(ads_store.as_discover_manager().is_none());
    assert!(ads_store.as_gate_provider().is_none());
    assert!(!ads_store.require_watch());

    futures::executor::block_on(async {
        let ps_direct = ads_store.read_policy_store().await.unwrap();
        assert_eq!(ps_direct.services.len(), 1);
        let (ps, ack) = ads_store.read_policy_store_for_reload().await.unwrap();
        assert_eq!(ps.services.len(), 1);
        assert!(ack.is_none());
        assert_eq!(ads_store.get_service("s1").await.unwrap().name, "s1");
        assert_eq!(ads_store.get_policy("s1", "p1").await.unwrap().id, "p1");
        assert_eq!(
            ads_store.get_role_policy("s1", "rp1").await.unwrap().id,
            "rp1"
        );
        assert_eq!(ads_store.get_function("f1").await.unwrap().name, "f1");
        assert!(ads_store.watch().await.is_err());
        ads_store.stop_watch().await;
    });

    // Cover blanket impl `PolicyStoreManagerADS for DummyStore`
    let concrete = DummyStore;
    let ads_ref: &dyn PolicyStoreManagerADS = &concrete;
    assert_eq!(ads_ref.store_type(), "dummy");
    assert!(ads_ref.as_health_checker().is_none());
    assert!(ads_ref.as_discover_manager().is_none());
    assert!(ads_ref.as_gate_provider().is_none());
    assert!(!ads_ref.require_watch());
    futures::executor::block_on(async {
        assert_eq!(ads_ref.read_policy_store().await.unwrap().services.len(), 1);
        assert!(ads_ref.read_policy_store_for_reload().await.unwrap().1.is_none());
        assert_eq!(ads_ref.get_service("s1").await.unwrap().name, "s1");
        assert_eq!(ads_ref.get_policy("s1", "p1").await.unwrap().id, "p1");
        assert_eq!(ads_ref.get_role_policy("s1", "rp1").await.unwrap().id, "rp1");
        assert_eq!(ads_ref.get_function("f1").await.unwrap().name, "f1");
    });

    // Cover default methods on `PolicyStoreManagerADS` directly
    struct DirectAdsStore;
    #[async_trait]
    impl PolicyStoreWatcher for DirectAdsStore {
        async fn watch(&self) -> Result<StorageChangeChannel> {
            Err(SpeedleError::new(ErrorCode::StoreError, "unimplemented"))
        }
        async fn stop_watch(&self) {}
    }
    #[async_trait]
    impl PolicyStoreManagerADS for DirectAdsStore {
        fn store_type(&self) -> &str {
            "direct-ads"
        }
        async fn read_policy_store(&self) -> Result<PolicyStore> {
            Ok(PolicyStore::default())
        }
        async fn get_service(&self, service_name: &str) -> Result<Service> {
            Ok(Service {
                name: service_name.into(),
                ..Default::default()
            })
        }
        async fn get_policy(&self, _service_name: &str, id: &str) -> Result<Policy> {
            Ok(Policy {
                id: id.into(),
                ..Default::default()
            })
        }
        async fn get_role_policy(&self, _service_name: &str, id: &str) -> Result<RolePolicy> {
            Ok(RolePolicy {
                id: id.into(),
                ..Default::default()
            })
        }
        async fn get_function(&self, func_name: &str) -> Result<Function> {
            Ok(Function {
                name: func_name.into(),
                ..Default::default()
            })
        }
    }

    let direct_ads = DirectAdsStore;
    assert!(direct_ads.as_health_checker().is_none());
    assert!(direct_ads.as_discover_manager().is_none());
    assert!(direct_ads.as_gate_provider().is_none());
    assert!(!direct_ads.require_watch());
    futures::executor::block_on(async {
        let (_, ack) = direct_ads.read_policy_store_for_reload().await.unwrap();
        assert!(ack.is_none());
    });
}
