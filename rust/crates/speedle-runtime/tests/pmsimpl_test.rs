use async_trait::async_trait;
use speedle_api::{
    pms::{
        Function, FunctionManager, Policy, PolicyAndRolePolicyCount, PolicyManager, PolicyStore,
        PolicyStoreManager, PolicyStoreWatcher, RolePolicy, RolePolicyManager, Service,
        ServiceManager, StorageChangeChannel, StoreManager, GLOBAL_SERVICE, TYPE_APPLICATION,
        TYPE_K8S_CLUSTER,
    },
    ErrorCode, Result, SpeedleError,
};
use speedle_runtime::pmsimpl::{
    check_condition_names, check_function, check_identifiers, check_mysql_key, check_policy,
    check_role_policy, check_service, check_service_type, CheckFunction, CheckPolicy,
    CheckRolePolicy, CheckService, SystemLimitation,
};
use std::collections::BTreeMap;

#[derive(Default)]
struct CountingStore {
    services: i64,
    policies: i64,
    role_policies: i64,
    functions: i64,
    err_code: Option<ErrorCode>,
    fail_role_policy_count: bool,
}

impl CountingStore {
    fn maybe_err(&self) -> Result<()> {
        if let Some(code) = self.err_code {
            Err(SpeedleError::new(code, "x"))
        } else {
            Ok(())
        }
    }
}

#[async_trait]
impl StoreManager for CountingStore {
    async fn read_policy_store(&self) -> Result<PolicyStore> {
        Ok(PolicyStore::default())
    }
    async fn write_policy_store(&self, _: &PolicyStore) -> Result<()> {
        Ok(())
    }
    fn store_type(&self) -> &str {
        "counting"
    }
}

#[async_trait]
impl FunctionManager for CountingStore {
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
        self.maybe_err()?;
        Ok(self.functions)
    }
}

#[async_trait]
impl ServiceManager for CountingStore {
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
        self.maybe_err()?;
        Ok(self.services)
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
impl PolicyManager for CountingStore {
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
        self.maybe_err()?;
        Ok(self.policies)
    }
}

#[async_trait]
impl RolePolicyManager for CountingStore {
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
        if self.fail_role_policy_count {
            return Err(SpeedleError::new(ErrorCode::StoreError, "count failed"));
        }
        self.maybe_err()?;
        Ok(self.role_policies)
    }
}

#[async_trait]
impl PolicyStoreWatcher for CountingStore {
    async fn watch(&self) -> Result<StorageChangeChannel> {
        let (_, ch) = speedle_api::pms::storage_change_channel(1);
        Ok(ch)
    }
    async fn stop_watch(&self) {}
}

impl PolicyStoreManager for CountingStore {}

fn assert_want_code(name: &str, res: Result<()>, want: Option<ErrorCode>) {
    match want {
        None => assert!(res.is_ok(), "{name}: unexpected error {:?}", res.err()),
        Some(code) => {
            let err = res.expect_err(&format!("{name}: expected error {code}"));
            assert_eq!(err.code(), code, "{name}: got {err}");
        }
    }
}

#[tokio::test]
async fn check_service_limits_and_errors() {
    let lim = SystemLimitation {
        max_service_num: 2,
        max_policy_num: 3,
        max_function_num: -1,
        max_policy_size: 100,
    };
    let small = Policy {
        id: "p".into(),
        effect: "grant".into(),
        ..Default::default()
    };
    let big = Policy {
        id: "p".into(),
        effect: "grant".into(),
        condition: "a".repeat(200),
        ..Default::default()
    };

    let cases = [
        (
            "fits",
            CountingStore {
                services: 1,
                policies: 1,
                ..Default::default()
            },
            Service {
                policies: vec![small.clone()],
                ..Default::default()
            },
            None,
        ),
        (
            "too many services",
            CountingStore {
                services: 2,
                ..Default::default()
            },
            Service::default(),
            Some(ErrorCode::ExceedLimit),
        ),
        (
            "too many policies",
            CountingStore {
                policies: 2,
                role_policies: 1,
                ..Default::default()
            },
            Service {
                policies: vec![small],
                ..Default::default()
            },
            Some(ErrorCode::ExceedLimit),
        ),
        (
            "role policies count too",
            CountingStore::default(),
            Service {
                role_policies: vec![RolePolicy::default(); 4],
                ..Default::default()
            },
            Some(ErrorCode::ExceedLimit),
        ),
        (
            "policy too big",
            CountingStore::default(),
            Service {
                policies: vec![big],
                ..Default::default()
            },
            Some(ErrorCode::ExceedLimit),
        ),
        (
            "role policy too big",
            CountingStore::default(),
            Service {
                role_policies: vec![RolePolicy {
                    condition: "a".repeat(200),
                    ..Default::default()
                }],
                ..Default::default()
            },
            Some(ErrorCode::ExceedLimit),
        ),
        (
            "role policy fits",
            CountingStore::default(),
            Service {
                role_policies: vec![RolePolicy {
                    id: "rp".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            None,
        ),
        (
            "service count fails",
            CountingStore {
                err_code: Some(ErrorCode::StoreError),
                ..Default::default()
            },
            Service::default(),
            Some(ErrorCode::StoreError),
        ),
        (
            "policy count fails",
            CountingStore {
                fail_role_policy_count: true,
                ..Default::default()
            },
            Service::default(),
            Some(ErrorCode::StoreError),
        ),
    ];

    for (name, store, svc, want) in cases {
        assert_want_code(name, lim.check_service(&svc, &store).await, want);
    }
}

#[tokio::test]
async fn check_service_without_limits_and_free_wrappers() {
    let svc = Service {
        policies: vec![Policy {
            condition: "a".repeat(5000),
            ..Default::default()
        }],
        ..Default::default()
    };
    let store = CountingStore {
        services: 1000,
        policies: 1000,
        ..Default::default()
    };
    assert!(check_service(&svc, &store).await.is_ok());
    assert!(CheckService(&svc, &store).await.is_ok());

    let p = Policy {
        id: "p".into(),
        effect: "grant".into(),
        ..Default::default()
    };
    assert!(check_policy("app", &p, &store).await.is_ok());
    assert!(CheckPolicy("app", &p, &store).await.is_ok());

    let rp = RolePolicy {
        id: "rp".into(),
        effect: "grant".into(),
        ..Default::default()
    };
    assert!(check_role_policy("app", &rp, &store).await.is_ok());
    assert!(CheckRolePolicy("app", &rp, &store).await.is_ok());

    let f = Function::default();
    assert!(check_function(&f, &store).await.is_ok());
    assert!(CheckFunction(&f, &store).await.is_ok());
}

#[tokio::test]
async fn check_policy_limits_and_validations() {
    let lim = SystemLimitation {
        max_service_num: -1,
        max_policy_num: 2,
        max_function_num: -1,
        max_policy_size: 100,
    };
    let policy = Policy {
        id: "p".into(),
        effect: "grant".into(),
        ..Default::default()
    };

    let cases = [
        (
            "fits",
            "app",
            policy.clone(),
            CountingStore {
                policies: 1,
                ..Default::default()
            },
            None,
        ),
        (
            "global service",
            GLOBAL_SERVICE,
            policy.clone(),
            CountingStore::default(),
            Some(ErrorCode::InvalidRequest),
        ),
        (
            "no effect",
            "app",
            Policy {
                id: "p".into(),
                ..Default::default()
            },
            CountingStore::default(),
            Some(ErrorCode::InvalidRequest),
        ),
        (
            "too many",
            "app",
            policy.clone(),
            CountingStore {
                policies: 1,
                role_policies: 1,
                ..Default::default()
            },
            Some(ErrorCode::ExceedLimit),
        ),
        (
            "too big",
            "app",
            Policy {
                effect: "deny".into(),
                condition: "a".repeat(200),
                ..Default::default()
            },
            CountingStore::default(),
            Some(ErrorCode::ExceedLimit),
        ),
        (
            "count fails",
            "app",
            policy,
            CountingStore {
                err_code: Some(ErrorCode::StoreError),
                ..Default::default()
            },
            Some(ErrorCode::StoreError),
        ),
    ];

    for (name, svc, pol, store, want) in cases {
        assert_want_code(name, lim.check_policy(svc, &pol, &store).await, want);
    }
}

#[tokio::test]
async fn check_role_policy_limits_and_validations() {
    let lim = SystemLimitation {
        max_service_num: -1,
        max_policy_num: 2,
        max_function_num: -1,
        max_policy_size: 100,
    };
    let rp = RolePolicy {
        id: "rp".into(),
        effect: "grant".into(),
        ..Default::default()
    };

    let cases = [
        (
            "fits",
            rp.clone(),
            CountingStore {
                role_policies: 1,
                ..Default::default()
            },
            None,
        ),
        (
            "no effect",
            RolePolicy {
                id: "rp".into(),
                ..Default::default()
            },
            CountingStore::default(),
            Some(ErrorCode::InvalidRequest),
        ),
        (
            "too many",
            rp.clone(),
            CountingStore {
                policies: 2,
                ..Default::default()
            },
            Some(ErrorCode::ExceedLimit),
        ),
        (
            "too big",
            RolePolicy {
                effect: "deny".into(),
                condition: "a".repeat(200),
                ..Default::default()
            },
            CountingStore::default(),
            Some(ErrorCode::ExceedLimit),
        ),
        (
            "count fails",
            rp,
            CountingStore {
                fail_role_policy_count: true,
                ..Default::default()
            },
            Some(ErrorCode::StoreError),
        ),
    ];

    for (name, rp, store, want) in cases {
        assert_want_code(name, lim.check_role_policy("app", &rp, &store).await, want);
    }
}

#[tokio::test]
async fn check_function_limits_and_types() {
    let lim = SystemLimitation {
        max_function_num: 2,
        ..Default::default()
    };
    assert_want_code(
        "fits",
        lim.check_function(
            &Function::default(),
            &CountingStore {
                functions: 1,
                ..Default::default()
            },
        )
        .await,
        None,
    );
    assert_want_code(
        "too many",
        lim.check_function(
            &Function::default(),
            &CountingStore {
                functions: 2,
                ..Default::default()
            },
        )
        .await,
        Some(ErrorCode::ExceedLimit),
    );
    assert_want_code(
        "count fails",
        lim.check_function(
            &Function::default(),
            &CountingStore {
                err_code: Some(ErrorCode::StoreError),
                ..Default::default()
            },
        )
        .await,
        Some(ErrorCode::StoreError),
    );

    let valid_fn = Function {
        params: vec!["string".into(), "numeric[]".into()],
        result: "bool".into(),
        ..Default::default()
    };
    assert_want_code(
        "valid types",
        lim.check_function(&valid_fn, &CountingStore::default()).await,
        None,
    );

    let invalid_param_fn = Function {
        params: vec!["string[][]".into()],
        ..Default::default()
    };
    assert_want_code(
        "invalid param type",
        lim.check_function(&invalid_param_fn, &CountingStore::default())
            .await,
        Some(ErrorCode::InvalidRequest),
    );
}

#[tokio::test]
async fn invalid_condition_is_rejected_with_position() {
    let bad = "amount <=";
    let want = "invalid condition at character 10: Unexpected end of expression\namount <=\n         ^";
    let store = CountingStore::default();

    let cases = [
        (
            "policy named",
            "policy \"p1\": ",
            check_policy(
                "app",
                &Policy {
                    name: "p1".into(),
                    effect: "grant".into(),
                    condition: bad.into(),
                    ..Default::default()
                },
                &store,
            )
            .await,
        ),
        (
            "policy unnamed",
            "policy: ",
            check_policy(
                "app",
                &Policy {
                    effect: "grant".into(),
                    condition: bad.into(),
                    ..Default::default()
                },
                &store,
            )
            .await,
        ),
        (
            "role policy named",
            "role policy \"rp1\": ",
            check_role_policy(
                "app",
                &RolePolicy {
                    name: "rp1".into(),
                    effect: "grant".into(),
                    condition: bad.into(),
                    ..Default::default()
                },
                &store,
            )
            .await,
        ),
        (
            "policy in service",
            "policy 2: ",
            check_service(
                &Service {
                    policies: vec![
                        Policy {
                            effect: "grant".into(),
                            ..Default::default()
                        },
                        Policy {
                            effect: "grant".into(),
                            condition: bad.into(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                &store,
            )
            .await,
        ),
        (
            "role policy in service",
            "role policy 1: ",
            check_service(
                &Service {
                    role_policies: vec![RolePolicy {
                        effect: "grant".into(),
                        condition: bad.into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                &store,
            )
            .await,
        ),
    ];

    for (name, prefix, res) in cases {
        let err = res.expect_err(name);
        assert_eq!(err.code(), ErrorCode::InvalidRequest, "{name}");
        let msg = err.to_string();
        assert!(
            msg.ends_with(&format!("{prefix}{want}")),
            "{name}: got {msg:?}"
        );
    }

    assert!(check_policy(
        "app",
        &Policy {
            effect: "grant".into(),
            condition: "amount <= 5".into(),
            ..Default::default()
        },
        &store,
    )
    .await
    .is_ok());
}

#[tokio::test]
async fn policy_size_accounts_for_go_json_html_and_separator_escaping() {
    // Base JSON for Policy { id: "p", effect: "grant", condition: "a" } is ~48 bytes.
    // Adding "<>&\u{2028}\u{2029}" (11 UTF-8 bytes) adds 5+5+5+3+3 = 21 bytes of Go JSON escapes.
    let cond = "'<>&\u{2028}\u{2029}' == '<>&\u{2028}\u{2029}'";
    let policy = Policy {
        id: "p".into(),
        effect: "grant".into(),
        condition: cond.into(),
        ..Default::default()
    };
    let serde_len = serde_json::to_string(&policy).unwrap().len();
    let go_len = serde_len + (5 * 3 + 3 * 2) * 2;
    let store = CountingStore::default();

    // Exact Go size fits.
    let lim_fit = SystemLimitation {
        max_policy_size: go_len as i64,
        ..Default::default()
    };
    assert!(lim_fit.check_policy("app", &policy, &store).await.is_ok());

    // One byte below Go size fails even though serde_len is smaller!
    let lim_too_small = SystemLimitation {
        max_policy_size: (go_len - 1) as i64,
        ..Default::default()
    };
    let err = lim_too_small
        .check_policy("app", &policy, &store)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ExceedLimit);
    assert!(err.to_string().contains(&format!("actual size: {go_len}")));
}

#[test]
fn mysql_key_identifiers_service_type_and_condition_names() {
    // check_mysql_key
    assert_eq!(
        check_mysql_key("").unwrap_err().code(),
        ErrorCode::InvalidRequest
    );
    assert!(check_mysql_key(&"a".repeat(255)).is_ok());
    assert!(check_mysql_key(&"中".repeat(255)).is_ok());
    assert_eq!(
        check_mysql_key(&"中".repeat(256)).unwrap_err().code(),
        ErrorCode::InvalidRequest
    );

    // check_identifiers
    assert!(check_identifiers("svc", None).is_ok());
    assert!(check_identifiers("svc", Some("id1")).is_ok());
    assert_eq!(
        check_identifiers("", None).unwrap_err().code(),
        ErrorCode::InvalidRequest
    );
    assert_eq!(
        check_identifiers("svc", Some("")).unwrap_err().code(),
        ErrorCode::InvalidRequest
    );

    // check_service_type
    assert!(check_service_type("").is_ok());
    assert!(check_service_type(TYPE_APPLICATION).is_ok());
    assert!(check_service_type(TYPE_K8S_CLUSTER).is_ok());
    assert_eq!(
        check_service_type("custom").unwrap_err().code(),
        ErrorCode::InvalidRequest
    );

    // check_condition_names
    assert!(check_condition_names("amount <= 5 && roleName in ('admin', 'ops')").is_ok());
    assert!(check_condition_names("true && !false").is_ok());

    for kw in [
        "grant", "DENY", "User", "group", "entity", "role", "from", "on", "if",
    ] {
        let expr = format!("{kw} == 1");
        let err = check_condition_names(&expr).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidRequest, "kw={kw}");
        assert!(err.to_string().contains("reserved SPDL keyword"));
    }

    // Bracketed `[in]` is not an operator and is caught as a reserved keyword.
    let err = check_condition_names("[in] == 1").unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidRequest);
}
