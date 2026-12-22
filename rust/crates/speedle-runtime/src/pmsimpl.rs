//! Per-tenant PMS quotas. Counts come from the live store, including when a
//! limit is disabled, so store errors propagate in the same order as in Go.
use serde::Serialize;
use speedle_api::{
    pms::{
        Function, Policy, PolicyStoreManager, RolePolicy, Service, GLOBAL_SERVICE,
        TYPE_APPLICATION, TYPE_K8S_CLUSTER,
    },
    ErrorCode, Result, SpeedleError,
};
use speedle_condexpr::condition;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemLimitation {
    pub max_service_num: i64,
    pub max_policy_num: i64,
    pub max_function_num: i64,
    pub max_policy_size: i64,
}
impl Default for SystemLimitation {
    fn default() -> Self {
        Self {
            max_service_num: -1,
            max_policy_num: -1,
            max_function_num: -1,
            max_policy_size: -1,
        }
    }
}
fn limit(msg: String) -> SpeedleError {
    SpeedleError::new(ErrorCode::ExceedLimit, msg)
}
fn invalid(msg: impl Into<String>) -> SpeedleError {
    SpeedleError::new(ErrorCode::InvalidRequest, msg)
}

async fn policy_count(store: &dyn PolicyStoreManager) -> Result<i64> {
    let count = store.get_policy_count("").await?;
    Ok(count.saturating_add(store.get_role_policy_count("").await?))
}

/// MySQL applies this to service and function names and persisted policy IDs.
/// Other stores do not impose this length limit.
pub fn check_mysql_key(key: &str) -> Result<()> {
    if key.is_empty() || key.chars().count() > 255 {
        return Err(invalid(
            "MySQL names and IDs must contain 1 to 255 valid Unicode characters",
        ));
    }
    Ok(())
}

/// Validate route identifiers separately from creation (where IDs may be generated).
pub fn check_identifiers(service: &str, id: Option<&str>) -> Result<()> {
    if service.is_empty() || id == Some("") {
        return Err(invalid("Invalid service name or policy ID."));
    }
    Ok(())
}

/// Optional service validation for callers accepting only the two API types.
pub fn check_service_type(service_type: &str) -> Result<()> {
    if matches!(service_type, "" | TYPE_APPLICATION | TYPE_K8S_CLUSTER) {
        Ok(())
    } else {
        Err(invalid(format!("invalid service type {service_type:?}")))
    }
}

/// SPDL additionally reserves keywords in identifier positions. JSON PMS
/// requests only undergo syntax checking in the Go service.
pub fn check_condition_names(expr: &str) -> Result<()> {
    const RESERVED: &[&str] = &[
        "grant", "deny", "user", "group", "entity", "role", "from", "on", "if", "in",
    ];
    for n in condition::names(expr) {
        if !n.operator && RESERVED.iter().any(|r| r.eq_ignore_ascii_case(&n.name)) {
            return Err(invalid(format!("{:?} is a reserved SPDL keyword and cannot be used as a condition attribute or function name",n.name)));
        }
    }
    Ok(())
}

fn check_condition(expr: &str, kind: &str, name: &str, index: Option<usize>) -> Result<()> {
    condition::check(expr).map_err(|e| {
        let label = if !name.is_empty() {
            format!("{kind} {name:?}")
        } else if let Some(i) = index {
            format!("{kind} {}", i + 1)
        } else {
            kind.to_owned()
        };
        invalid(format!("{label}: {e}"))
    })
}

impl SystemLimitation {
    fn size(&self, val: &impl Serialize) -> Result<()> {
        if self.max_policy_size <= 0 {
            return Ok(());
        }
        let json = serde_json::to_string(val).map_err(|e| {
            SpeedleError::wrap(e, ErrorCode::SerializationError, "failed to marshal object")
        })?;
        // encoding/json escapes HTML delimiters and the two JS line separators.
        let size = json.len()
            + json
                .chars()
                .map(|c| match c {
                    '<' | '>' | '&' => 5,
                    '\u{2028}' | '\u{2029}' => 3,
                    _ => 0,
                })
                .sum::<usize>();
        if size as u64 > self.max_policy_size as u64 {
            return Err(limit(format!(
                "the actual size: {size} exceeded the maximum size: {}",
                self.max_policy_size
            )));
        }
        Ok(())
    }

    pub async fn check_service(
        &self,
        service: &Service,
        store: &dyn PolicyStoreManager,
    ) -> Result<()> {
        let count = store.get_service_count().await?;
        if self.max_service_num > 0 && count >= self.max_service_num {
            return Err(limit(format!(
                "reached the maximum number of service, existingCount: {count}"
            )));
        }
        let existing = policy_count(store).await?;
        let creating = service.policies.len() + service.role_policies.len();
        if self.max_policy_num > 0
            && i128::from(existing) + creating as i128 > i128::from(self.max_policy_num)
        {
            return Err(limit(format!("reached the maximum number of policy and rolePolicy, existingCount: {existing}, creatingCount: {creating}")));
        }
        // Bulk creates check all sizes before any condition. The direct-create
        // restrictions on global and missing effects do not apply here.
        for p in &service.policies {
            self.size(p)?;
        }
        for p in &service.role_policies {
            self.size(p)?;
        }
        for (i, p) in service.policies.iter().enumerate() {
            check_condition(&p.condition, "policy", &p.name, Some(i))?;
        }
        for (i, p) in service.role_policies.iter().enumerate() {
            check_condition(&p.condition, "role policy", &p.name, Some(i))?;
        }
        Ok(())
    }

    async fn check_single(
        &self,
        kind: &str,
        effect: &str,
        store: &dyn PolicyStoreManager,
    ) -> Result<()> {
        if effect.is_empty() {
            return Err(invalid(format!("no effect provided in {kind}.")));
        }
        let existing = policy_count(store).await?;
        if self.max_policy_num > 0 && existing >= self.max_policy_num {
            return Err(limit(format!(
                "reached the maximum number of policy and rolePolicy: {existing}"
            )));
        }
        Ok(())
    }
    pub async fn check_policy(
        &self,
        service_name: &str,
        policy: &Policy,
        store: &dyn PolicyStoreManager,
    ) -> Result<()> {
        if service_name == GLOBAL_SERVICE {
            return Err(invalid(
                "global policy doesn't support authorization policies",
            ));
        }
        self.check_single("policy", &policy.effect, store).await?;
        self.size(policy)?;
        check_condition(&policy.condition, "policy", &policy.name, None)
    }
    pub async fn check_role_policy(
        &self,
        _service_name: &str,
        policy: &RolePolicy,
        store: &dyn PolicyStoreManager,
    ) -> Result<()> {
        self.check_single("role policy", &policy.effect, store)
            .await?;
        self.size(policy)?;
        check_condition(&policy.condition, "role policy", &policy.name, None)
    }
    pub async fn check_function(
        &self,
        function: &Function,
        store: &dyn PolicyStoreManager,
    ) -> Result<()> {
        let count = store.get_function_count().await?;
        if self.max_function_num > 0 && count >= self.max_function_num {
            return Err(limit(format!(
                "reached the maximum number of function: {count}"
            )));
        }
        function.validate_type_declarations()
    }
}

pub async fn check_service(service: &Service, store: &dyn PolicyStoreManager) -> Result<()> {
    SystemLimitation::default()
        .check_service(service, store)
        .await
}
pub async fn check_policy(name: &str, p: &Policy, store: &dyn PolicyStoreManager) -> Result<()> {
    SystemLimitation::default()
        .check_policy(name, p, store)
        .await
}
pub async fn check_role_policy(
    name: &str,
    p: &RolePolicy,
    store: &dyn PolicyStoreManager,
) -> Result<()> {
    SystemLimitation::default()
        .check_role_policy(name, p, store)
        .await
}
pub async fn check_function(f: &Function, store: &dyn PolicyStoreManager) -> Result<()> {
    SystemLimitation::default().check_function(f, store).await
}
pub use check_function as CheckFunction;
pub use check_policy as CheckPolicy;
pub use check_role_policy as CheckRolePolicy;
pub use check_service as CheckService;
