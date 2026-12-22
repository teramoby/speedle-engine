// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! Async store traits mirroring `api/pms/interface.go` and `pkg/store/store.go`.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;

use crate::discover::DiscoverRequestManager;
use crate::error::Result;
use crate::gate::GateProvider;
use crate::pms::health::StoreHealthChecker;
use crate::pms::types::{
    Function, Policy, PolicyAndRolePolicyCount, PolicyStore, RolePolicy, Service,
    StorageChangeChannel,
};

/// Acknowledgment callback invoked after the evaluator installs a reload snapshot.
pub type ReloadAck = Box<dyn FnOnce() + Send>;

#[async_trait]
pub trait StoreManager: Send + Sync {
    async fn read_policy_store(&self) -> Result<PolicyStore>;
    async fn write_policy_store(&self, store: &PolicyStore) -> Result<()>;
    fn store_type(&self) -> &str;
}

#[async_trait]
pub trait FunctionManager: Send + Sync {
    async fn create_function(&self, function: &Function) -> Result<Function>;
    async fn delete_function(&self, func_name: &str) -> Result<()>;
    async fn delete_functions(&self) -> Result<()>;
    async fn get_function(&self, func_name: &str) -> Result<Function>;
    async fn list_all_functions(&self, filter: &str) -> Result<Vec<Function>>;
    async fn get_function_count(&self) -> Result<i64>;
}

#[async_trait]
pub trait ServiceManager: Send + Sync {
    async fn create_service(&self, service: &Service) -> Result<()>;
    async fn delete_service(&self, service_name: &str) -> Result<()>;
    async fn delete_services(&self) -> Result<()>;
    async fn get_service(&self, service_name: &str) -> Result<Service>;
    async fn list_all_services(&self) -> Result<Vec<Service>>;
    async fn get_service_count(&self) -> Result<i64>;
    async fn get_service_names(&self) -> Result<Vec<String>>;
    async fn get_policy_and_role_policy_counts(
        &self,
    ) -> Result<BTreeMap<String, PolicyAndRolePolicyCount>>;
}

#[async_trait]
pub trait PolicyManager: Send + Sync {
    async fn create_policy(&self, service_name: &str, policy: &Policy) -> Result<Policy>;
    async fn delete_policy(&self, service_name: &str, id: &str) -> Result<()>;
    async fn delete_policies(&self, service_name: &str) -> Result<()>;
    async fn get_policy(&self, service_name: &str, id: &str) -> Result<Policy>;
    async fn list_all_policies(&self, service_name: &str, filter: &str) -> Result<Vec<Policy>>;
    async fn get_policy_count(&self, service_name: &str) -> Result<i64>;
}

#[async_trait]
pub trait RolePolicyManager: Send + Sync {
    async fn create_role_policy(
        &self,
        service_name: &str,
        policy: &RolePolicy,
    ) -> Result<RolePolicy>;
    async fn delete_role_policy(&self, service_name: &str, id: &str) -> Result<()>;
    async fn delete_role_policies(&self, service_name: &str) -> Result<()>;
    async fn get_role_policy(&self, service_name: &str, id: &str) -> Result<RolePolicy>;
    async fn list_all_role_policies(
        &self,
        service_name: &str,
        filter: &str,
    ) -> Result<Vec<RolePolicy>>;
    async fn get_role_policy_count(&self, service_name: &str) -> Result<i64>;
}

#[async_trait]
pub trait PolicyStoreWatcher: Send + Sync {
    async fn watch(&self) -> Result<StorageChangeChannel>;
    async fn stop_watch(&self);
}

#[async_trait]
pub trait PolicyStoreManager:
    ServiceManager
    + StoreManager
    + PolicyManager
    + RolePolicyManager
    + FunctionManager
    + PolicyStoreWatcher
    + Send
    + Sync
{
    fn as_health_checker(&self) -> Option<&dyn StoreHealthChecker> {
        None
    }

    fn as_discover_manager(&self) -> Option<&dyn DiscoverRequestManager> {
        None
    }

    fn as_gate_provider(&self) -> Option<&dyn GateProvider> {
        None
    }

    fn require_watch(&self) -> bool {
        false
    }

    async fn read_policy_store_for_reload(&self) -> Result<(PolicyStore, Option<ReloadAck>)> {
        let store = self.read_policy_store().await?;
        Ok((store, None))
    }
}

#[async_trait]
pub trait PolicyStoreManagerADS: PolicyStoreWatcher + Send + Sync {
    fn store_type(&self) -> &str;
    async fn read_policy_store(&self) -> Result<PolicyStore>;
    async fn get_service(&self, service_name: &str) -> Result<Service>;
    async fn get_policy(&self, service_name: &str, id: &str) -> Result<Policy>;
    async fn get_role_policy(&self, service_name: &str, id: &str) -> Result<RolePolicy>;
    async fn get_function(&self, func_name: &str) -> Result<Function>;

    fn as_health_checker(&self) -> Option<&dyn StoreHealthChecker> {
        None
    }

    fn as_discover_manager(&self) -> Option<&dyn DiscoverRequestManager> {
        None
    }

    fn as_gate_provider(&self) -> Option<&dyn GateProvider> {
        None
    }

    fn require_watch(&self) -> bool {
        false
    }

    async fn read_policy_store_for_reload(&self) -> Result<(PolicyStore, Option<ReloadAck>)> {
        let store = self.read_policy_store().await?;
        Ok((store, None))
    }
}

#[async_trait]
impl<T: PolicyStoreManager + ?Sized> PolicyStoreManagerADS for T {
    fn store_type(&self) -> &str {
        StoreManager::store_type(self)
    }

    async fn read_policy_store(&self) -> Result<PolicyStore> {
        StoreManager::read_policy_store(self).await
    }

    async fn get_service(&self, service_name: &str) -> Result<Service> {
        ServiceManager::get_service(self, service_name).await
    }

    async fn get_policy(&self, service_name: &str, id: &str) -> Result<Policy> {
        PolicyManager::get_policy(self, service_name, id).await
    }

    async fn get_role_policy(&self, service_name: &str, id: &str) -> Result<RolePolicy> {
        RolePolicyManager::get_role_policy(self, service_name, id).await
    }

    async fn get_function(&self, func_name: &str) -> Result<Function> {
        FunctionManager::get_function(self, func_name).await
    }

    fn as_health_checker(&self) -> Option<&dyn StoreHealthChecker> {
        PolicyStoreManager::as_health_checker(self)
    }

    fn as_discover_manager(&self) -> Option<&dyn DiscoverRequestManager> {
        PolicyStoreManager::as_discover_manager(self)
    }

    fn as_gate_provider(&self) -> Option<&dyn GateProvider> {
        PolicyStoreManager::as_gate_provider(self)
    }

    fn require_watch(&self) -> bool {
        PolicyStoreManager::require_watch(self)
    }

    async fn read_policy_store_for_reload(&self) -> Result<(PolicyStore, Option<ReloadAck>)> {
        PolicyStoreManager::read_policy_store_for_reload(self).await
    }
}

/// Adapts an `Arc<dyn PolicyStoreManager>` into `Arc<dyn PolicyStoreManagerADS>`.
pub fn into_ads_store(store: Arc<dyn PolicyStoreManager>) -> Arc<dyn PolicyStoreManagerADS> {
    Arc::new(PolicyStoreAdsAdapter(store))
}

struct PolicyStoreAdsAdapter(Arc<dyn PolicyStoreManager>);

#[async_trait]
impl PolicyStoreWatcher for PolicyStoreAdsAdapter {
    async fn watch(&self) -> Result<StorageChangeChannel> {
        self.0.watch().await
    }

    async fn stop_watch(&self) {
        self.0.stop_watch().await
    }
}

#[async_trait]
impl PolicyStoreManagerADS for PolicyStoreAdsAdapter {
    fn store_type(&self) -> &str {
        self.0.store_type()
    }

    async fn read_policy_store(&self) -> Result<PolicyStore> {
        self.0.read_policy_store().await
    }

    async fn get_service(&self, service_name: &str) -> Result<Service> {
        self.0.get_service(service_name).await
    }

    async fn get_policy(&self, service_name: &str, id: &str) -> Result<Policy> {
        self.0.get_policy(service_name, id).await
    }

    async fn get_role_policy(&self, service_name: &str, id: &str) -> Result<RolePolicy> {
        self.0.get_role_policy(service_name, id).await
    }

    async fn get_function(&self, func_name: &str) -> Result<Function> {
        self.0.get_function(func_name).await
    }

    fn as_health_checker(&self) -> Option<&dyn StoreHealthChecker> {
        self.0.as_health_checker()
    }

    fn as_discover_manager(&self) -> Option<&dyn DiscoverRequestManager> {
        self.0.as_discover_manager()
    }

    fn as_gate_provider(&self) -> Option<&dyn GateProvider> {
        self.0.as_gate_provider()
    }

    fn require_watch(&self) -> bool {
        self.0.require_watch()
    }

    async fn read_policy_store_for_reload(&self) -> Result<(PolicyStore, Option<ReloadAck>)> {
        self.0.read_policy_store_for_reload().await
    }
}
