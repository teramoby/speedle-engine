// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! Policy Management Service (PMS) domain types and traits mirroring `api/pms/`.

pub mod function;
pub mod health;
pub mod traits;
pub mod types;

pub use function::{
    is_function_type, FUNCTION_TYPE_BOOL, FUNCTION_TYPE_DATETIME, FUNCTION_TYPE_NUMERIC,
    FUNCTION_TYPE_STRING,
};
pub use health::StoreHealthChecker;
pub use traits::{
    into_ads_store, FunctionManager, PolicyManager, PolicyStoreManager, PolicyStoreManagerADS,
    PolicyStoreWatcher, ReloadAck, RolePolicyManager, ServiceManager, StoreManager,
};
pub use types::{
    storage_change_channel, EventType, Function, Permission, Policy, PolicyAndRolePolicyCount,
    PolicyStore, RolePolicy, Service, StorageChangeChannel, StorageChangeReceiver,
    StorageChangeSender, StoreChangeEvent, StoreEventContent, StoreUpdateData, SyncReloadData,
    DENY, GLOBAL_SERVICE, GRANT, TYPE_APPLICATION, TYPE_K8S_CLUSTER,
};
