//! MySQL 8.4 policy store. Register with [`register`] or open a [`MysqlStore`]
//! directly. Supply the builder's parameters to the runtime flag resolver to
//! include the optional pool settings.

mod builder;
mod dsn;
mod error;
mod rows;
mod schema;
mod store;
mod watch;

pub use builder::{
    register, MysqlStoreBuilder, CONN_MAX_LIFETIME_KEY, DSN_KEY, INIT_SCHEMA_KEY,
    MAX_IDLE_CONNS_KEY, MAX_OPEN_CONNS_KEY, POLL_INTERVAL_KEY, QUERY_TIMEOUT_KEY, STORE_PARAMS,
    STORE_TYPE,
};
pub use schema::SCHEMA_SQL;
pub use store::MysqlStore;
