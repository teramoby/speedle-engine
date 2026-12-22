#[path = "etcd_store/common.rs"]
mod common;

#[path = "etcd_store/builder_and_config.rs"]
mod builder_and_config;

#[path = "etcd_store/crud_and_conformance.rs"]
mod crud_and_conformance;

#[path = "etcd_store/paging_and_snapshot.rs"]
mod paging_and_snapshot;

#[path = "etcd_store/discover.rs"]
mod discover;

#[path = "etcd_store/watch_health_embedded.rs"]
mod watch_health_embedded;

#[path = "etcd_store/tls_and_interop.rs"]
mod tls_and_interop;
