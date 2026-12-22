use crate::{
    error::{missing, store_error, translate},
    rows::{self, IdMode},
    schema::{self, FUNCTION, POLICY, REVISION, ROLE, SERVICE},
    watch::Watch,
    STORE_TYPE,
};
use async_trait::async_trait;
use speedle_api::{
    pms::{
        Function, FunctionManager, Policy, PolicyAndRolePolicyCount, PolicyManager, PolicyStore,
        PolicyStoreManager, RolePolicy, RolePolicyManager, Service, ServiceManager,
        StoreHealthChecker, StoreManager,
    },
    Result,
};
use speedle_runtime::pmsimpl::check_mysql_key;
use sqlx::{
    pool::PoolConnection, Connection, Executor, MySql, MySqlConnection, MySqlPool, Row, Transaction,
};
use std::{collections::BTreeMap, future::Future, sync::Arc, time::Duration};
use tokio::sync::Mutex;

/// A single policy database and its revision watcher.
pub struct MysqlStore {
    pub(super) db: Database,
    pub(super) poll_interval: Duration,
    pub(super) watch: Mutex<Watch>,
}

#[derive(Clone)]
pub(super) struct Database {
    pub pool: Arc<MySqlPool>,
    timeout: Duration,
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Read,
    Write,
}

// A cancelled query may leave unread packets (or a pending BEGIN) on the
// socket. Don't wait for that socket to drain, or let another request use it.
struct Lease {
    conn: PoolConnection<MySql>,
    reusable: bool,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.reusable {
            self.conn.close_on_drop();
        }
    }
}

impl Mode {
    async fn begin(self, conn: &mut MySqlConnection) -> Result<Transaction<'_, MySql>> {
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .await
            .map_err(translate)?;
        let mut tx = conn
            .begin_with(match self {
                Self::Read => "START TRANSACTION READ ONLY",
                Self::Write => "START TRANSACTION READ WRITE",
            })
            .await
            .map_err(translate)?;
        if self == Self::Write {
            sqlx::query_scalar::<_, i64>(
                "SELECT revision FROM speedle_store_meta WHERE id = 1 FOR UPDATE",
            )
            .fetch_one(&mut *tx)
            .await
            .map_err(translate)?;
        }
        Ok(tx)
    }

    async fn commit(self, mut tx: Transaction<'_, MySql>) -> Result<()> {
        if self == Self::Write {
            let result = sqlx::query("UPDATE speedle_store_meta SET revision = revision + 1 WHERE id = 1 AND revision < 9223372036854775807")
                .execute(&mut *tx).await.map_err(translate)?;
            if result.rows_affected() != 1 {
                return Err(store_error("MySQL revision is exhausted or missing"));
            }
        }
        tx.commit().await.map_err(translate)
    }
}

// Let each async block borrow both the connection and the caller's inputs.
// One deadline covers acquisition, all statements, and commit or rollback.
macro_rules! transaction {
    ($db:expr, $mode:ident, $conn:ident, $operation:block) => {{
        let database = &$db;
        database
            .run(async {
                let mut lease = database.acquire().await?;
                let mut tx = Mode::$mode.begin(&mut lease.conn).await?;
                let $conn: &mut MySqlConnection = &mut tx;
                let result: Result<_> = async { $operation }.await;
                if result.is_ok() {
                    Mode::$mode.commit(tx).await?;
                    lease.reusable = true;
                } else {
                    lease.reusable = tx.rollback().await.is_ok();
                }
                result
            })
            .await
    }};
}

impl Database {
    async fn acquire(&self) -> Result<Lease> {
        Ok(Lease {
            conn: self.pool.acquire().await.map_err(translate)?,
            reusable: false,
        })
    }

    async fn run<T>(&self, op: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::time::timeout(self.timeout, op)
            .await
            .map_err(|_| store_error("MySQL: operation timed out"))?
    }

    pub(super) async fn snapshot(&self, after: Option<i64>) -> Result<Option<(i64, PolicyStore)>> {
        transaction!(self, Read, db, {
            let revision = sqlx::query_scalar(REVISION)
                .fetch_one(&mut *db)
                .await
                .map_err(translate)?;
            if after == Some(revision) {
                return Ok(None);
            }
            let store = PolicyStore {
                services: services(db, None).await?,
                functions: functions(db).await?,
            };
            Ok(Some((revision, store)))
        })
    }
}

impl MysqlStore {
    pub(super) async fn initialize(
        pool: Arc<MySqlPool>,
        timeout: Duration,
        poll_interval: Duration,
        create: bool,
    ) -> Result<Self> {
        let db = Database { pool, timeout };
        let result = db
            .run(async {
                let mut lease = db.acquire().await?;
                schema::initialize(&mut lease.conn, create).await?;
                lease.reusable = true;
                Ok(())
            })
            .await;
        if let Err(e) = result {
            db.pool.close().await;
            return Err(e);
        }
        Ok(Self {
            db,
            poll_interval,
            watch: Mutex::default(),
        })
    }

    async fn count(&self, table: &'static str, name: &str) -> Result<i64> {
        transaction!(self.db, Read, db, {
            let mut sql = format!("SELECT COUNT(*) FROM {table}");
            if !name.is_empty() {
                sql.push_str(" WHERE service_name = ?");
            }
            let mut query = sqlx::query_scalar(&sql);
            if !name.is_empty() {
                query = query.bind(name);
            }
            query.fetch_one(db).await.map_err(translate)
        })
    }

    async fn delete(
        &self,
        sql: &'static str,
        args: &[&str],
        single: bool,
        parent: &str,
    ) -> Result<()> {
        transaction!(self.db, Write, db, {
            if !parent.is_empty() {
                require_service(db, parent).await?;
            }
            let mut query = sqlx::query(sql);
            for arg in args {
                query = query.bind(*arg);
            }
            let affected = query.execute(db).await.map_err(translate)?.rows_affected();
            if single && affected == 0 {
                return Err(missing());
            }
            Ok(())
        })
    }
}

async fn require_service(db: &mut MySqlConnection, name: &str) -> Result<()> {
    sqlx::query("SELECT name FROM speedle_services WHERE name = ?")
        .bind(name)
        .fetch_one(db)
        .await
        .map_err(translate)?;
    Ok(())
}

async fn policies(db: &mut MySqlConnection, name: &str) -> Result<Vec<Policy>> {
    sqlx::query(&format!(
        "SELECT {POLICY} FROM speedle_policies WHERE service_name = ? ORDER BY id"
    ))
    .bind(name)
    .fetch_all(db)
    .await
    .map_err(translate)?
    .iter()
    .map(rows::policy)
    .collect()
}

async fn roles(db: &mut MySqlConnection, name: &str) -> Result<Vec<RolePolicy>> {
    sqlx::query(&format!(
        "SELECT {ROLE} FROM speedle_role_policies WHERE service_name = ? ORDER BY id"
    ))
    .bind(name)
    .fetch_all(db)
    .await
    .map_err(translate)?
    .iter()
    .map(rows::role)
    .collect()
}

async fn functions(db: &mut MySqlConnection) -> Result<Vec<Function>> {
    sqlx::query(&format!(
        "SELECT {FUNCTION} FROM speedle_functions ORDER BY name"
    ))
    .fetch_all(db)
    .await
    .map_err(translate)?
    .iter()
    .map(rows::function)
    .collect()
}

async fn services(db: &mut MySqlConnection, name: Option<&str>) -> Result<Vec<Service>> {
    let clause = if name.is_some() {
        "WHERE name = ?"
    } else {
        "ORDER BY name"
    };
    let sql = format!("SELECT {SERVICE} FROM speedle_services {clause}");
    let mut query = sqlx::query(&sql);
    if let Some(name) = name {
        query = query.bind(name);
    }
    let list = query.fetch_all(&mut *db).await.map_err(translate)?;
    let mut result = Vec::with_capacity(list.len());
    for row in list {
        let mut service = rows::service(&row)?;
        service.policies = policies(db, &service.name).await?;
        service.role_policies = roles(db, &service.name).await?;
        result.push(service);
    }
    Ok(result)
}

// Literal spaces (including empty fields) and ignored extra tokens match Go.
fn name_matches(name: &str, filter: &str) -> bool {
    let mut parts = filter.split(' ');
    if parts.next() != Some("name") {
        return true;
    }
    let op = parts.next();
    let target = parts.next().unwrap_or_default();
    match op {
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

#[async_trait]
impl PolicyStoreManager for MysqlStore {
    fn as_health_checker(&self) -> Option<&dyn StoreHealthChecker> {
        Some(self)
    }
    fn require_watch(&self) -> bool {
        true
    }
}

#[async_trait]
impl StoreHealthChecker for MysqlStore {
    async fn check_health(&self) -> Result<()> {
        self.db
            .run(async {
                let mut lease = self.db.acquire().await?;
                sqlx::query_scalar::<_, i64>(REVISION)
                    .fetch_one(&mut *lease.conn)
                    .await
                    .map_err(translate)?;
                lease.reusable = true;
                Ok(())
            })
            .await
    }
}

#[async_trait]
impl StoreManager for MysqlStore {
    fn store_type(&self) -> &str {
        STORE_TYPE
    }

    async fn read_policy_store(&self) -> Result<PolicyStore> {
        self.db
            .snapshot(None)
            .await?
            .map(|(_, store)| store)
            .ok_or_else(missing)
    }

    async fn write_policy_store(&self, store: &PolicyStore) -> Result<()> {
        transaction!(self.db, Write, db, {
            sqlx::query("DELETE FROM speedle_services")
                .execute(&mut *db)
                .await
                .map_err(translate)?;
            sqlx::query("DELETE FROM speedle_functions")
                .execute(&mut *db)
                .await
                .map_err(translate)?;
            for s in &store.services {
                rows::insert_service(db, s, IdMode::Import).await?;
            }
            for f in &store.functions {
                rows::insert_function(db, f).await?;
            }
            Ok(())
        })
    }
}

#[async_trait]
impl ServiceManager for MysqlStore {
    async fn create_service(&self, service: &Service) -> Result<()> {
        transaction!(self.db, Write, db, {
            rows::insert_service(db, service, IdMode::Fresh).await
        })
    }

    async fn delete_service(&self, name: &str) -> Result<()> {
        self.delete(
            "DELETE FROM speedle_services WHERE name = ?",
            &[name],
            true,
            "",
        )
        .await
    }

    async fn delete_services(&self) -> Result<()> {
        self.delete("DELETE FROM speedle_services", &[], false, "")
            .await
    }

    async fn get_service(&self, name: &str) -> Result<Service> {
        check_mysql_key(name)?;
        transaction!(self.db, Read, db, {
            services(db, Some(name)).await?.pop().ok_or_else(missing)
        })
    }

    async fn list_all_services(&self) -> Result<Vec<Service>> {
        transaction!(self.db, Read, db, { services(db, None).await })
    }

    async fn get_service_count(&self) -> Result<i64> {
        self.count("speedle_services", "").await
    }

    async fn get_service_names(&self) -> Result<Vec<String>> {
        transaction!(self.db, Read, db, {
            sqlx::query("SELECT name FROM speedle_services ORDER BY name")
                .fetch_all(db)
                .await
                .map_err(translate)?
                .iter()
                .map(|r| rows::text(r, 0))
                .collect()
        })
    }

    async fn get_policy_and_role_policy_counts(
        &self,
    ) -> Result<BTreeMap<String, PolicyAndRolePolicyCount>> {
        transaction!(self.db, Read, db, {
            let rows = sqlx::query("SELECT s.name,(SELECT COUNT(*) FROM speedle_policies p WHERE p.service_name=s.name),(SELECT COUNT(*) FROM speedle_role_policies r WHERE r.service_name=s.name) FROM speedle_services s ORDER BY s.name")
                .fetch_all(db).await.map_err(translate)?;
            let mut counts = BTreeMap::new();
            for row in rows {
                counts.insert(
                    rows::text(&row, 0)?,
                    PolicyAndRolePolicyCount {
                        policy_count: row.try_get(1).map_err(translate)?,
                        role_policy_count: row.try_get(2).map_err(translate)?,
                    },
                );
            }
            Ok(counts)
        })
    }
}

#[async_trait]
impl PolicyManager for MysqlStore {
    async fn create_policy(&self, name: &str, policy: &Policy) -> Result<Policy> {
        let id = transaction!(self.db, Write, db, {
            require_service(db, name).await?;
            rows::insert_policy(db, name, policy, IdMode::Fresh).await
        })?;
        Ok(Policy {
            id,
            ..policy.clone()
        })
    }

    async fn delete_policy(&self, name: &str, id: &str) -> Result<()> {
        self.delete(
            "DELETE FROM speedle_policies WHERE service_name = ? AND id = ?",
            &[name, id],
            true,
            "",
        )
        .await
    }

    async fn delete_policies(&self, name: &str) -> Result<()> {
        self.delete(
            "DELETE FROM speedle_policies WHERE service_name = ?",
            &[name],
            false,
            name,
        )
        .await
    }

    async fn get_policy(&self, name: &str, id: &str) -> Result<Policy> {
        transaction!(self.db, Read, db, {
            let row = sqlx::query(&format!(
                "SELECT {POLICY} FROM speedle_policies WHERE service_name = ? AND id = ?"
            ))
            .bind(name)
            .bind(id)
            .fetch_one(db)
            .await
            .map_err(translate)?;
            rows::policy(&row)
        })
    }

    async fn list_all_policies(&self, name: &str, filter: &str) -> Result<Vec<Policy>> {
        transaction!(self.db, Read, db, {
            require_service(db, name).await?;
            let mut list = policies(db, name).await?;
            list.retain(|p| name_matches(&p.name, filter));
            Ok(list)
        })
    }

    async fn get_policy_count(&self, name: &str) -> Result<i64> {
        self.count("speedle_policies", name).await
    }
}

#[async_trait]
impl RolePolicyManager for MysqlStore {
    async fn create_role_policy(&self, name: &str, policy: &RolePolicy) -> Result<RolePolicy> {
        let id = transaction!(self.db, Write, db, {
            require_service(db, name).await?;
            rows::insert_role(db, name, policy, IdMode::Fresh).await
        })?;
        Ok(RolePolicy {
            id,
            ..policy.clone()
        })
    }

    async fn delete_role_policy(&self, name: &str, id: &str) -> Result<()> {
        self.delete(
            "DELETE FROM speedle_role_policies WHERE service_name = ? AND id = ?",
            &[name, id],
            true,
            "",
        )
        .await
    }

    async fn delete_role_policies(&self, name: &str) -> Result<()> {
        self.delete(
            "DELETE FROM speedle_role_policies WHERE service_name = ?",
            &[name],
            false,
            name,
        )
        .await
    }

    async fn get_role_policy(&self, name: &str, id: &str) -> Result<RolePolicy> {
        transaction!(self.db, Read, db, {
            let row = sqlx::query(&format!(
                "SELECT {ROLE} FROM speedle_role_policies WHERE service_name = ? AND id = ?"
            ))
            .bind(name)
            .bind(id)
            .fetch_one(db)
            .await
            .map_err(translate)?;
            rows::role(&row)
        })
    }

    async fn list_all_role_policies(&self, name: &str, filter: &str) -> Result<Vec<RolePolicy>> {
        transaction!(self.db, Read, db, {
            require_service(db, name).await?;
            let mut list = roles(db, name).await?;
            list.retain(|p| name_matches(&p.name, filter));
            Ok(list)
        })
    }

    async fn get_role_policy_count(&self, name: &str) -> Result<i64> {
        self.count("speedle_role_policies", name).await
    }
}

#[async_trait]
impl FunctionManager for MysqlStore {
    async fn create_function(&self, f: &Function) -> Result<Function> {
        rows::validate_function(f)?;
        transaction!(self.db, Write, db, { rows::insert_function(db, f).await })?;
        Ok(f.clone())
    }

    async fn delete_function(&self, name: &str) -> Result<()> {
        self.delete(
            "DELETE FROM speedle_functions WHERE name = ?",
            &[name],
            true,
            "",
        )
        .await
    }

    async fn delete_functions(&self) -> Result<()> {
        self.delete("DELETE FROM speedle_functions", &[], false, "")
            .await
    }

    async fn get_function(&self, name: &str) -> Result<Function> {
        transaction!(self.db, Read, db, {
            let row = sqlx::query(&format!(
                "SELECT {FUNCTION} FROM speedle_functions WHERE name = ?"
            ))
            .bind(name)
            .fetch_one(db)
            .await
            .map_err(translate)?;
            rows::function(&row)
        })
    }

    async fn list_all_functions(&self, filter: &str) -> Result<Vec<Function>> {
        transaction!(self.db, Read, db, {
            let mut list = functions(db).await?;
            list.retain(|f| name_matches(&f.name, filter));
            Ok(list)
        })
    }

    async fn get_function_count(&self) -> Result<i64> {
        self.count("speedle_functions", "").await
    }
}
