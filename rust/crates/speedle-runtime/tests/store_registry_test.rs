use async_trait::async_trait;
use serde_json::Value;
use speedle_api::{
    pms::{
        Function, FunctionManager, Policy, PolicyAndRolePolicyCount, PolicyManager, PolicyStore,
        PolicyStoreManager, PolicyStoreWatcher, RolePolicy, RolePolicyManager, Service,
        ServiceManager, StorageChangeChannel, StoreManager,
    },
    ErrorCode, Result, SpeedleError,
};
use speedle_runtime::{
    cfg::StoreConfig,
    store_registry::{
        get_all_store_params, read_file_policy_store, StoreBuilder, StoreParam, StoreRegistry,
        STORE_PARAMS,
    },
};
use std::{collections::BTreeMap, sync::Arc};
use tempfile::tempdir;

#[derive(Default)]
struct DummyStore {
    store_type: String,
}

#[async_trait]
impl StoreManager for DummyStore {
    async fn read_policy_store(&self) -> Result<PolicyStore> {
        Ok(PolicyStore::default())
    }
    async fn write_policy_store(&self, _store: &PolicyStore) -> Result<()> {
        Ok(())
    }
    fn store_type(&self) -> &str {
        &self.store_type
    }
}

#[async_trait]
impl FunctionManager for DummyStore {
    async fn create_function(&self, f: &Function) -> Result<Function> {
        Ok(f.clone())
    }
    async fn delete_function(&self, _: &str) -> Result<()> {
        Ok(())
    }
    async fn delete_functions(&self) -> Result<()> {
        Ok(())
    }
    async fn get_function(&self, _: &str) -> Result<Function> {
        Err(SpeedleError::new(ErrorCode::EntityNotFound, "missing"))
    }
    async fn list_all_functions(&self, _: &str) -> Result<Vec<Function>> {
        Ok(vec![])
    }
    async fn get_function_count(&self) -> Result<i64> {
        Ok(0)
    }
}

#[async_trait]
impl ServiceManager for DummyStore {
    async fn create_service(&self, _: &Service) -> Result<()> {
        Ok(())
    }
    async fn delete_service(&self, _: &str) -> Result<()> {
        Ok(())
    }
    async fn delete_services(&self) -> Result<()> {
        Ok(())
    }
    async fn get_service(&self, _: &str) -> Result<Service> {
        Err(SpeedleError::new(ErrorCode::EntityNotFound, "missing"))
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
    async fn create_policy(&self, _: &str, p: &Policy) -> Result<Policy> {
        Ok(p.clone())
    }
    async fn delete_policy(&self, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
    async fn delete_policies(&self, _: &str) -> Result<()> {
        Ok(())
    }
    async fn get_policy(&self, _: &str, _: &str) -> Result<Policy> {
        Err(SpeedleError::new(ErrorCode::EntityNotFound, "missing"))
    }
    async fn list_all_policies(&self, _: &str, _: &str) -> Result<Vec<Policy>> {
        Ok(vec![])
    }
    async fn get_policy_count(&self, _: &str) -> Result<i64> {
        Ok(0)
    }
}

#[async_trait]
impl RolePolicyManager for DummyStore {
    async fn create_role_policy(&self, _: &str, p: &RolePolicy) -> Result<RolePolicy> {
        Ok(p.clone())
    }
    async fn delete_role_policy(&self, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
    async fn delete_role_policies(&self, _: &str) -> Result<()> {
        Ok(())
    }
    async fn get_role_policy(&self, _: &str, _: &str) -> Result<RolePolicy> {
        Err(SpeedleError::new(ErrorCode::EntityNotFound, "missing"))
    }
    async fn list_all_role_policies(&self, _: &str, _: &str) -> Result<Vec<RolePolicy>> {
        Ok(vec![])
    }
    async fn get_role_policy_count(&self, _: &str) -> Result<i64> {
        Ok(0)
    }
}

#[async_trait]
impl PolicyStoreWatcher for DummyStore {
    async fn watch(&self) -> Result<StorageChangeChannel> {
        let (_, ch) = speedle_api::pms::storage_change_channel(1);
        Ok(ch)
    }
    async fn stop_watch(&self) {}
}

impl PolicyStoreManager for DummyStore {}

struct FakeBuilder {
    params: &'static [StoreParam],
    fail: bool,
    name: &'static str,
}

#[async_trait]
impl StoreBuilder for FakeBuilder {
    fn get_store_params(&self) -> &[StoreParam] {
        self.params
    }
    async fn new_store(&self, _props: &BTreeMap<String, Value>) -> Result<Arc<dyn PolicyStoreManager>> {
        if self.fail {
            Err(SpeedleError::new(ErrorCode::StoreError, "fake"))
        } else {
            Ok(Arc::new(DummyStore {
                store_type: self.name.into(),
            }))
        }
    }
}

#[test]
fn builtin_store_params_include_all_backends() {
    let params = get_all_store_params();
    assert_eq!(params.len(), STORE_PARAMS.len());
    assert_eq!(params.get("filestore-loc"), Some(&"FileLocation"));
    assert_eq!(params.get("etcdstore-endpoint"), Some(&"EtcdEndpoint"));
    assert_eq!(params.get("mongostore_uri"), Some(&"MongoURI"));
    assert_eq!(params.get("mongostore_database"), Some(&"MongoDatabase"));
    assert_eq!(params.get("mysqlstore-dsn"), Some(&"MySQLDSN"));
    assert_eq!(
        params.get("etcdstore-tls-insecureSkipVerify"),
        Some(&"EtcdTLSInsecureSkipVerify")
    );
}

#[tokio::test]
async fn registry_lifecycle_and_errors() {
    const B_PARAMS: &[StoreParam] = &[StoreParam {
        flag: "b-flag",
        key: "bKey",
        default: "bDef",
        boolean: false,
    }];
    const A_PARAMS: &[StoreParam] = &[StoreParam {
        flag: "a-flag",
        key: "aKey",
        default: "false",
        boolean: true,
    }];

    let mut reg = StoreRegistry::new();
    reg.register(
        "b",
        Arc::new(FakeBuilder {
            params: B_PARAMS,
            fail: false,
            name: "b",
        }),
    )
    .unwrap();
    reg.register(
        "a",
        Arc::new(FakeBuilder {
            params: A_PARAMS,
            fail: true,
            name: "a",
        }),
    )
    .unwrap();

    // Registering twice fails with ConfigError.
    let dup = reg
        .register(
            "a",
            Arc::new(FakeBuilder {
                params: &[],
                fail: true,
                name: "a",
            }),
        )
        .unwrap_err();
    assert_eq!(dup.code(), ErrorCode::ConfigError);
    assert!(dup.to_string().contains("Register called twice"));

    assert_eq!(reg.store_builders(), vec!["a", "b"]);
    assert_eq!(
        reg.get_all_store_params(),
        BTreeMap::from([("a-flag", "aKey"), ("b-flag", "bKey")])
    );
    assert_eq!(reg.params().len(), 2);

    // Succeeding store builder
    let store = reg
        .new_store(&StoreConfig {
            store_type: "b".into(),
            store_props: BTreeMap::new(),
        })
        .await
        .unwrap();
    assert_eq!(store.store_type(), "b");

    // Failing store builder
    let err = reg
        .new_store(&StoreConfig {
            store_type: "a".into(),
            store_props: BTreeMap::new(),
        })
        .await
        .err()
        .unwrap();
    assert_eq!(err.code(), ErrorCode::StoreError);

    // Missing store builder
    let err = reg
        .new_store(&StoreConfig {
            store_type: "missing".into(),
            store_props: BTreeMap::new(),
        })
        .await
        .err()
        .unwrap();
    assert_eq!(err.code(), ErrorCode::ConfigError);
    assert!(err.to_string().contains("unknown store type"));

    // Removed policy-source store message
    let err = reg
        .new_store(&StoreConfig {
            store_type: "policy-source".into(),
            store_props: BTreeMap::new(),
        })
        .await
        .err()
        .unwrap();
    assert_eq!(err.code(), ErrorCode::ConfigError);
    let msg = err.to_string();
    assert!(msg.contains("v1.8.0") && msg.contains("policy-source"), "{msg}");

    // Explicitly registering policy-source overrides the removed message.
    reg.register(
        "policy-source",
        Arc::new(FakeBuilder {
            params: &[],
            fail: true,
            name: "policy-source",
        }),
    )
    .unwrap();
    let err = reg
        .new_store(&StoreConfig {
            store_type: "policy-source".into(),
            store_props: BTreeMap::new(),
        })
        .await
        .err()
        .unwrap();
    assert_eq!(err.code(), ErrorCode::StoreError);
    assert!(err.to_string().contains("fake"));
}

#[test]
fn read_file_policy_store_success_and_errors() {
    let dir = tempdir().unwrap();
    let valid_path = dir.path().join("ps.json");
    std::fs::write(
        &valid_path,
        r#"{"services":[{"name":"app","type":"application"}]}"#,
    )
    .unwrap();
    let ps = read_file_policy_store(&valid_path).unwrap();
    assert_eq!(ps.services.len(), 1);
    assert_eq!(ps.services[0].name, "app");

    let missing_err = read_file_policy_store(dir.path().join("missing.json")).unwrap_err();
    assert_eq!(missing_err.code(), ErrorCode::StoreError);

    let bad_path = dir.path().join("bad.json");
    std::fs::write(&bad_path, "{").unwrap();
    let bad_err = read_file_policy_store(&bad_path).unwrap_err();
    assert_eq!(bad_err.code(), ErrorCode::SerializationError);
}
