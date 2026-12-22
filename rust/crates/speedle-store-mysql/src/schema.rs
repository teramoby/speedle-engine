use crate::error::{config, translate};
use speedle_api::Result;
use sqlx::{Connection, MySqlConnection};

/// Same DDL and idempotent metadata seed as the Go store.
pub const SCHEMA_SQL: &str = include_str!("../../../../pkg/store/mysql/schema.sql");

pub(super) const SERVICE: &str = "name,service_type,metadata";
pub(super) const POLICY: &str = "id,name,effect,permissions,principals,condition_expr,metadata";
pub(super) const ROLE: &str =
    "id,name,effect,roles,principals,resources,resource_expressions,condition_expr,metadata";
pub(super) const FUNCTION: &str =
    "name,description,func_url,local_func_url,ca,result_cachable,result_ttl,param_types,result_type,metadata";
pub(super) const REVISION: &str = "SELECT revision FROM speedle_store_meta WHERE id = 1";

pub(super) async fn initialize(db: &mut MySqlConnection, create: bool) -> Result<()> {
    db.ping().await.map_err(translate)?;
    if create {
        // DDL implicitly commits. Send each fixed statement separately, outside
        // the store's ordinary revision-locked transactions.
        let ddl = SCHEMA_SQL
            .lines()
            .filter(|s| !s.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        for stmt in ddl.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            sqlx::query(stmt)
                .persistent(false)
                .execute(&mut *db)
                .await
                .map_err(translate)?;
        }
    }
    let version: i32 =
        sqlx::query_scalar("SELECT schema_version FROM speedle_store_meta WHERE id = 1")
            .fetch_one(&mut *db)
            .await
            .map_err(translate)?;
    if version != 2 {
        return Err(config("unsupported MySQL schema version (expected 2)"));
    }
    for (table, cols) in [
        ("speedle_services", SERVICE),
        ("speedle_policies", POLICY),
        ("speedle_role_policies", ROLE),
        ("speedle_functions", FUNCTION),
        ("speedle_store_meta", "id,schema_version,revision"),
    ] {
        sqlx::query(&format!("SELECT {cols} FROM {table} LIMIT 0"))
            .persistent(false)
            .execute(&mut *db)
            .await
            .map_err(translate)?;
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name IN ('speedle_store_meta','speedle_services','speedle_policies','speedle_role_policies','speedle_functions') AND engine = 'InnoDB'",
    ).fetch_one(db).await.map_err(translate)?;
    if count != 5 {
        return Err(config("MySQL policy tables must use InnoDB"));
    }
    Ok(())
}
