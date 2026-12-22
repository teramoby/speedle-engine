use crate::{
    atomic_write, blocking, discover::DiscoverLog, file_locks, read_file_policy_store,
    read_spdl_store, watch::Watch, FileLocks, STORE_TYPE,
};
use async_trait::async_trait;
use speedle_api::{
    discover::DiscoverRequestManager,
    pms::{
        Function, FunctionManager, Policy, PolicyAndRolePolicyCount, PolicyManager, PolicyStore,
        PolicyStoreManager, RolePolicy, RolePolicyManager, Service, ServiceManager,
        StoreHealthChecker, StoreManager, GLOBAL_SERVICE,
    },
    suid::Suid,
    ErrorCode, Result, SpeedleError,
};
use speedle_runtime::pmsimpl::SystemLimitation;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::{Mutex, OwnedMutexGuard};

/// Clones share the writer lock, discovery log and watch subscription.
#[derive(Clone)]
pub struct FileStore {
    path: PathBuf,
    locks: Arc<FileLocks>,
    limits: Option<SystemLimitation>,
    pub(super) discover: Arc<DiscoverLog>,
    pub(super) watch: Arc<Mutex<Option<Watch>>>,
}

impl FileStore {
    /// Bind a path without creating it. A whole-store write can create a missing JSON file.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        Self {
            discover: Arc::new(DiscoverLog::new(&path)),
            locks: file_locks(&path),
            path,
            limits: None,
            watch: Arc::default(),
        }
    }

    /// Open a store, creating an absent JSON file. SPDL inputs must already exist.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let store = Self::new(path);
        if is_spdl(&store.path) {
            regular_file(&store.path)?;
        } else {
            atomic_write::initialize(&store.path)?;
        }
        Ok(store)
    }

    pub fn file_location(&self) -> &Path {
        &self.path
    }

    /// Enable PMS validation and quotas for direct create calls. By default
    /// the transport applies quotas, as in Go. Imports bypass create checks.
    pub fn with_limits(mut self, limits: SystemLimitation) -> Self {
        self.limits = Some(limits);
        self
    }

    // Serialize quota checks and the entire read-modify-publish sequence.
    // PMS count calls can still read while a writer is checking its limits.
    async fn begin_write(&self) -> Result<Writer> {
        if is_spdl(&self.path) {
            return Err(SpeedleError::new(
                ErrorCode::StoreError,
                "SPDL policy store is read-only",
            ));
        }
        Ok(Writer {
            path: self.path.clone(),
            locks: self.locks.clone(),
            _guard: self.locks.writers.clone().lock_owned().await,
        })
    }

    /// Upsert a service verbatim, moving it to the end of the store.
    pub async fn write_service(&self, service: &Service) -> Result<()> {
        let service = service.clone();
        self.begin_write()
            .await?
            .edit(move |ps| {
                if let Some(i) = ps.services.iter().position(|s| s.name == service.name) {
                    ps.services.remove(i);
                }
                ps.services.push(service);
                Ok(())
            })
            .await
    }

    async fn count(&self, name: &str, field: fn(&Service) -> usize) -> Result<i64> {
        if name.is_empty() {
            return Ok(self
                .list_all_services()
                .await?
                .iter()
                .map(|s| field(s) as i64)
                .sum());
        }
        Ok(field(&self.get_service(name).await?) as i64)
    }
}

// Move the guard into the blocking job. Cancelling the caller cannot release
// the lock while a rename is still in flight.
struct Writer {
    path: PathBuf,
    locks: Arc<FileLocks>,
    _guard: OwnedMutexGuard<()>,
}

impl Writer {
    fn publish(&self, store: &PolicyStore) -> Result<()> {
        for function in &store.functions {
            validate_types(function)?;
        }
        let _guard = self.locks.snapshot.write();
        atomic_write::replace(&self.path, store)
    }

    async fn edit<T: Send + 'static>(
        self,
        change: impl FnOnce(&mut PolicyStore) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        blocking(move || {
            let mut store = read_snapshot(&self.path)?;
            let result = change(&mut store)?;
            self.publish(&store)?;
            Ok(result)
        })
        .await
    }

    async fn edit_service<T: Send + 'static>(
        self,
        name: &str,
        change: impl FnOnce(&mut Service) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let name = name.to_owned();
        self.edit(move |store| {
            let mut service = remove_service(store, &name)?;
            let result = change(&mut service)?;
            store.services.push(service);
            Ok(result)
        })
        .await
    }
}

pub(super) fn read_snapshot(path: &Path) -> Result<PolicyStore> {
    regular_file(path)?;
    if is_spdl(path) {
        read_spdl_store(path)
    } else {
        read_file_policy_store(path)
    }
}

fn is_spdl(path: &Path) -> bool {
    path.as_os_str().as_encoded_bytes().ends_with(b".spdl")
}

fn regular_file(path: &Path) -> Result<()> {
    let info = fs::metadata(path).map_err(|e| {
        SpeedleError::wrap(
            e,
            ErrorCode::StoreError,
            format!("unable to open file {path:?}"),
        )
    })?;
    if !info.is_file() {
        return Err(SpeedleError::new(
            ErrorCode::StoreError,
            "policy file is not a readable regular file",
        ));
    }
    Ok(())
}

#[async_trait]
impl StoreManager for FileStore {
    fn store_type(&self) -> &str {
        STORE_TYPE
    }

    async fn read_policy_store(&self) -> Result<PolicyStore> {
        let path = self.path.clone();
        let locks = self.locks.clone();
        blocking(move || {
            let _guard = locks.snapshot.read();
            read_snapshot(&path)
        })
        .await
    }

    async fn write_policy_store(&self, store: &PolicyStore) -> Result<()> {
        let writer = self.begin_write().await?;
        let store = store.clone();
        blocking(move || writer.publish(&store)).await
    }
}

#[async_trait]
impl StoreHealthChecker for FileStore {
    async fn check_health(&self) -> Result<()> {
        self.read_policy_store()
            .await
            .map(|_| ())
            .map_err(|e| SpeedleError::wrap(e, ErrorCode::StoreError, "policy file unavailable"))
    }
}

impl PolicyStoreManager for FileStore {
    fn as_health_checker(&self) -> Option<&dyn StoreHealthChecker> {
        Some(self)
    }

    fn as_discover_manager(&self) -> Option<&dyn DiscoverRequestManager> {
        Some(self)
    }
}

fn missing(kind: &str, name: &str) -> SpeedleError {
    SpeedleError::new(
        ErrorCode::EntityNotFound,
        format!("{kind} {name:?} is not found"),
    )
}

fn duplicate(kind: &str, name: &str) -> SpeedleError {
    SpeedleError::new(
        ErrorCode::EntityAlreadyExists,
        format!("{kind} {name:?} already exists"),
    )
}

fn remove_service(store: &mut PolicyStore, name: &str) -> Result<Service> {
    let index = store
        .services
        .iter()
        .position(|s| s.name == name)
        .ok_or_else(|| missing("service", name))?;
    Ok(store.services.remove(index))
}

#[async_trait]
impl ServiceManager for FileStore {
    async fn create_service(&self, service: &Service) -> Result<()> {
        let writer = self.begin_write().await?;
        if let Some(limits) = self.limits {
            limits.check_service(service, self).await?;
        }
        let mut service = service.clone();
        writer
            .edit(move |store| {
                if store.services.iter().any(|s| s.name == service.name) {
                    return Err(duplicate("service", &service.name));
                }
                for policy in &mut service.policies {
                    policy.id = Suid::new().to_string();
                }
                for role in &mut service.role_policies {
                    role.id = Suid::new().to_string();
                }
                store.services.push(service);
                Ok(())
            })
            .await
    }

    async fn delete_service(&self, name: &str) -> Result<()> {
        let name = name.to_owned();
        self.begin_write()
            .await?
            .edit(move |ps| remove_service(ps, &name).map(drop))
            .await
    }

    async fn delete_services(&self) -> Result<()> {
        self.begin_write()
            .await?
            .edit(|ps| {
                ps.services.clear();
                Ok(())
            })
            .await
    }

    async fn get_service(&self, name: &str) -> Result<Service> {
        self.list_all_services()
            .await?
            .into_iter()
            .find(|s| s.name == name)
            .ok_or_else(|| missing("service", name))
    }

    async fn list_all_services(&self) -> Result<Vec<Service>> {
        Ok(self.read_policy_store().await?.services)
    }

    async fn get_service_count(&self) -> Result<i64> {
        Ok(self.list_all_services().await?.len() as i64)
    }

    async fn get_service_names(&self) -> Result<Vec<String>> {
        Ok(self
            .list_all_services()
            .await?
            .into_iter()
            .map(|s| s.name)
            .collect())
    }

    async fn get_policy_and_role_policy_counts(
        &self,
    ) -> Result<BTreeMap<String, PolicyAndRolePolicyCount>> {
        Ok(self
            .list_all_services()
            .await?
            .into_iter()
            .map(|s| {
                (
                    s.name,
                    PolicyAndRolePolicyCount {
                        policy_count: s.policies.len() as i64,
                        role_policy_count: s.role_policies.len() as i64,
                    },
                )
            })
            .collect())
    }
}

// Go splits on literal spaces, uses at most three fields, and ignores
// unsupported filters. In particular "name pr" needs no target.
fn name_filter(filter: &str) -> impl Fn(&str) -> bool + '_ {
    let mut parts = filter.split(' ');
    let field = parts.next();
    let op = parts.next();
    let target = parts.next().unwrap_or_default();
    move |name| {
        field != Some("name")
            || match op {
                Some("eq") => name == target,
                Some("co") => name.contains(target),
                Some("sw") => name.starts_with(target),
                Some("pr") => !name.is_empty(),
                Some("gt") => name > target,
                Some("ge") => name >= target,
                Some("lt") => name < target,
                Some("le") => name <= target,
                _ => true,
            }
    }
}

fn validate_types(function: &Function) -> Result<()> {
    function.validate_type_declarations().map_err(|e| {
        SpeedleError::wrap(
            e,
            ErrorCode::InvalidRequest,
            "invalid type declaration in function definition",
        )
    })
}

#[async_trait]
impl FunctionManager for FileStore {
    async fn create_function(&self, function: &Function) -> Result<Function> {
        let writer = self.begin_write().await?;
        if function.name.is_empty() || function.func_url.is_empty() {
            return Err(SpeedleError::new(
                ErrorCode::InvalidRequest,
                r#""name" and "funcURL" in function definition can not be empty"#,
            ));
        }
        validate_types(function)?;
        if let Some(limits) = self.limits {
            limits.check_function(function, self).await?;
        }
        let function = function.clone();
        writer
            .edit(move |ps| {
                if ps.functions.iter().any(|f| f.name == function.name) {
                    return Err(duplicate("function", &function.name));
                }
                ps.functions.push(function.clone());
                Ok(function)
            })
            .await
    }

    async fn delete_function(&self, name: &str) -> Result<()> {
        let name = name.to_owned();
        self.begin_write()
            .await?
            .edit(move |ps| {
                let i = ps
                    .functions
                    .iter()
                    .position(|f| f.name == name)
                    .ok_or_else(|| missing("function", &name))?;
                ps.functions.remove(i);
                Ok(())
            })
            .await
    }

    async fn delete_functions(&self) -> Result<()> {
        self.begin_write()
            .await?
            .edit(|ps| {
                ps.functions.clear();
                Ok(())
            })
            .await
    }

    async fn get_function(&self, name: &str) -> Result<Function> {
        self.read_policy_store()
            .await?
            .functions
            .into_iter()
            .find(|f| f.name == name)
            .ok_or_else(|| missing("function", name))
    }

    async fn list_all_functions(&self, filter: &str) -> Result<Vec<Function>> {
        let matches = name_filter(filter);
        let mut functions = self.read_policy_store().await?.functions;
        functions.retain(|f| matches(&f.name));
        Ok(functions)
    }

    async fn get_function_count(&self) -> Result<i64> {
        Ok(self.read_policy_store().await?.functions.len() as i64)
    }
}

fn missing_policy(kind: &str, id: &str, service: &str) -> SpeedleError {
    SpeedleError::new(
        ErrorCode::EntityNotFound,
        format!("unable to find {kind} {id:?} in service {service:?}"),
    )
}

#[async_trait]
impl PolicyManager for FileStore {
    async fn create_policy(&self, name: &str, policy: &Policy) -> Result<Policy> {
        let writer = self.begin_write().await?;
        if name == GLOBAL_SERVICE {
            return Err(SpeedleError::new(
                ErrorCode::InvalidRequest,
                "global policy doesn't support authorization policies",
            ));
        }
        if let Some(limits) = self.limits {
            limits.check_policy(name, policy, self).await?;
        }
        let mut policy = policy.clone();
        writer
            .edit_service(name, move |s| {
                policy.id = Suid::new().to_string();
                s.policies.push(policy.clone());
                Ok(policy)
            })
            .await
    }

    async fn delete_policy(&self, name: &str, id: &str) -> Result<()> {
        let id = id.to_owned();
        self.begin_write()
            .await?
            .edit_service(name, move |s| {
                let i = s
                    .policies
                    .iter()
                    .position(|p| p.id == id)
                    .ok_or_else(|| missing_policy("policy", &id, &s.name))?;
                s.policies.remove(i);
                Ok(())
            })
            .await
    }

    async fn delete_policies(&self, name: &str) -> Result<()> {
        self.begin_write()
            .await?
            .edit_service(name, |s| {
                s.policies.clear();
                Ok(())
            })
            .await
    }

    async fn get_policy(&self, name: &str, id: &str) -> Result<Policy> {
        self.get_service(name)
            .await?
            .policies
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| missing_policy("policy", id, name))
    }

    async fn list_all_policies(&self, name: &str, filter: &str) -> Result<Vec<Policy>> {
        let matches = name_filter(filter);
        let mut policies = self.get_service(name).await?.policies;
        policies.retain(|p| matches(&p.name));
        Ok(policies)
    }

    async fn get_policy_count(&self, name: &str) -> Result<i64> {
        self.count(name, |s| s.policies.len()).await
    }
}

#[async_trait]
impl RolePolicyManager for FileStore {
    async fn create_role_policy(&self, name: &str, policy: &RolePolicy) -> Result<RolePolicy> {
        let writer = self.begin_write().await?;
        if let Some(limits) = self.limits {
            limits.check_role_policy(name, policy, self).await?;
        }
        let mut policy = policy.clone();
        writer
            .edit_service(name, move |s| {
                policy.id = Suid::new().to_string();
                s.role_policies.push(policy.clone());
                Ok(policy)
            })
            .await
    }

    async fn delete_role_policy(&self, name: &str, id: &str) -> Result<()> {
        let id = id.to_owned();
        self.begin_write()
            .await?
            .edit_service(name, move |s| {
                let i = s
                    .role_policies
                    .iter()
                    .position(|p| p.id == id)
                    .ok_or_else(|| missing_policy("role policy", &id, &s.name))?;
                s.role_policies.remove(i);
                Ok(())
            })
            .await
    }

    async fn delete_role_policies(&self, name: &str) -> Result<()> {
        self.begin_write()
            .await?
            .edit_service(name, |s| {
                s.role_policies.clear();
                Ok(())
            })
            .await
    }

    async fn get_role_policy(&self, name: &str, id: &str) -> Result<RolePolicy> {
        self.get_service(name)
            .await?
            .role_policies
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| missing_policy("role policy", id, name))
    }

    async fn list_all_role_policies(&self, name: &str, filter: &str) -> Result<Vec<RolePolicy>> {
        let matches = name_filter(filter);
        let mut policies = self.get_service(name).await?.role_policies;
        policies.retain(|p| matches(&p.name));
        Ok(policies)
    }

    async fn get_role_policy_count(&self, name: &str) -> Result<i64> {
        self.count(name, |s| s.role_policies.len()).await
    }
}
