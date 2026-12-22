use serde_json::{json, Value};
use speedle_api::{
    pms::{Function, Permission, Policy, PolicyStore, RolePolicy, Service, GRANT},
    ErrorCode, SpeedleError,
};
use speedle_store_mysql::{
    MysqlStore, MysqlStoreBuilder, DSN_KEY, INIT_SCHEMA_KEY, POLL_INTERVAL_KEY, QUERY_TIMEOUT_KEY,
};
use sqlx::{
    mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlSslMode},
    MySqlPool,
};
use std::{
    collections::BTreeMap,
    env, fs,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};
use tempfile::tempdir;
use url::Url;

static DB_SEQ: AtomicU64 = AtomicU64::new(1);
static SHARED_BASE_DSN: OnceLock<BaseDsn> = OnceLock::new();

#[derive(Clone, Debug)]
pub struct BaseDsn {
    pub user: String,
    pub password: String,
    pub host: String,
    pub port: u16,
}

impl BaseDsn {
    pub fn go_dsn_for(&self, db_name: &str, query: &str) -> String {
        let auth = if self.password.is_empty() {
            self.user.clone()
        } else {
            format!("{}:{}", self.user, self.password)
        };
        let suffix = if query.is_empty() {
            String::new()
        } else {
            format!("?{query}")
        };
        format!("{auth}@tcp({}:{host_port})/{db_name}{suffix}", self.host, host_port = self.port)
    }

    pub fn url_dsn_for(&self, db_name: &str, query: &str) -> String {
        let auth = if self.password.is_empty() {
            self.user.clone()
        } else {
            format!("{}:{}", self.user, self.password)
        };
        let suffix = if query.is_empty() {
            String::new()
        } else {
            format!("?{query}")
        };
        format!("mysql://{auth}@{}:{}/{db_name}{suffix}", self.host, self.port)
    }

    pub fn connect_options(&self, db_name: Option<&str>) -> MySqlConnectOptions {
        let mut opts = MySqlConnectOptions::new()
            .host(&self.host)
            .port(self.port)
            .username(&self.user)
            .ssl_mode(MySqlSslMode::Disabled);
        if !self.password.is_empty() {
            opts = opts.password(&self.password);
        }
        if let Some(db) = db_name {
            opts = opts.database(db);
        }
        opts
    }
}

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

pub fn find_go() -> PathBuf {
    if let Ok(path_env) = env::var("PATH") {
        for dir in env::split_paths(&path_env) {
            let candidate = dir.join("go");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    for candidate in ["/opt/homebrew/bin/go", "/usr/local/go/bin/go"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return p;
        }
    }
    panic!("go binary not found on PATH");
}

fn parse_base_dsn(dsn: &str) -> BaseDsn {
    if dsn.starts_with("mysql://") {
        let base = dsn.split_once('?').map(|(b, _)| b).unwrap_or(dsn);
        let url = Url::parse(base).expect("valid SPEEDLE_MYSQL_TEST_DSN URL");
        let db = url.path().trim_start_matches('/').to_owned();
        assert!(
            db.starts_with("speedle_test"),
            "SPEEDLE_MYSQL_TEST_DSN database must start with speedle_test, got {db:?}"
        );
        return BaseDsn {
            user: url.username().to_owned(),
            password: url.password().unwrap_or_default().to_owned(),
            host: url.host_str().unwrap_or("127.0.0.1").to_owned(),
            port: url.port().unwrap_or(3306),
        };
    }

    let (prefix, tail) = dsn
        .rsplit_once('/')
        .expect("SPEEDLE_MYSQL_TEST_DSN must include /database");
    let db = tail.split_once('?').map(|(d, _)| d).unwrap_or(tail).to_owned();
    assert!(
        db.starts_with("speedle_test"),
        "SPEEDLE_MYSQL_TEST_DSN database must start with speedle_test, got {db:?}"
    );
    let (user, password, network) = if let Some((creds, net)) = prefix.rsplit_once('@') {
        let (u, p) = creds.split_once(':').unwrap_or((creds, ""));
        (u.to_owned(), p.to_owned(), net)
    } else {
        ("root".to_owned(), String::new(), prefix)
    };
    let addr = network
        .split_once('(')
        .and_then(|(_, rest)| rest.strip_suffix(')'))
        .unwrap_or("127.0.0.1:3306");
    let (host, port_str) = addr.split_once(':').unwrap_or((addr, "3306"));
    let host = if host.is_empty() { "127.0.0.1" } else { host };
    let port: u16 = port_str.parse().expect("valid MySQL port");
    BaseDsn {
        user,
        password,
        host: host.to_owned(),
        port,
    }
}

fn start_ephemeral_mysql_container() -> BaseDsn {
    let pid = std::process::id();
    let container = format!("speedle-mysql-rust-test-{pid}");
    let password = "testpass";

    let status = Command::new("docker")
        .args([
            "run",
            "--rm",
            "-d",
            "--name",
            &container,
            "-e",
            &format!("MYSQL_ROOT_PASSWORD={password}"),
            "-e",
            "MYSQL_ROOT_HOST=%",
            "-e",
            "MYSQL_DATABASE=speedle_test",
            "-p",
            "127.0.0.1::3306",
            "mysql:8.4",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .expect("start mysql:8.4 Docker container (set SPEEDLE_MYSQL_TEST_DSN if Docker is unavailable)");
    assert!(status.success(), "docker run mysql:8.4 failed");

    // Reap the ephemeral container automatically once this test binary exits.
    let _ = Command::new("sh")
        .args([
            "-c",
            "while kill -0 \"$1\" 2>/dev/null; do sleep 0.5; done; docker rm -f \"$2\" >/dev/null 2>&1",
            "_",
            &pid.to_string(),
            &container,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    let port_out = Command::new("docker")
        .args(["port", &container, "3306/tcp"])
        .output()
        .expect("query docker port");
    assert!(port_out.status.success(), "docker port failed");
    let port_text = String::from_utf8_lossy(&port_out.stdout);
    let port: u16 = port_text
        .trim()
        .rsplit(':')
        .next()
        .expect("port in docker port output")
        .parse()
        .expect("numeric docker port");

    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let ping = Command::new("docker")
            .args([
                "exec",
                &container,
                "mysqladmin",
                "ping",
                "--host=127.0.0.1",
                "--user=root",
                &format!("--password={password}"),
                "--silent",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if ping.is_ok_and(|s| s.success()) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "ephemeral mysql:8.4 container did not become ready within 90s"
        );
        std::thread::sleep(Duration::from_millis(500));
    }

    BaseDsn {
        user: "root".to_owned(),
        password: password.to_owned(),
        host: "127.0.0.1".to_owned(),
        port,
    }
}

pub fn base_dsn() -> &'static BaseDsn {
    SHARED_BASE_DSN.get_or_init(|| {
        if let Ok(dsn) = env::var("SPEEDLE_MYSQL_TEST_DSN") {
            let trimmed = dsn.trim();
            if !trimmed.is_empty() {
                return parse_base_dsn(trimmed);
            }
        }
        start_ephemeral_mysql_container()
    })
}

pub struct IsolatedDb {
    pub base: BaseDsn,
    pub db_name: String,
    cleaned: bool,
}

impl IsolatedDb {
    pub async fn new(label: &str) -> Self {
        let base = base_dsn().clone();
        let seq = DB_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let db_name = format!("speedle_test_{label}_{pid}_{seq}");
        let admin = MySqlPoolOptions::new()
            .max_connections(2)
            .connect_with(base.connect_options(None))
            .await
            .expect("connect MySQL admin pool");
        let create_sql = format!(
            "CREATE DATABASE `{}` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin",
            db_name.replace('`', "``")
        );
        sqlx::query(&create_sql)
            .execute(&admin)
            .await
            .expect("create isolated test database");
        admin.close().await;
        Self {
            base,
            db_name,
            cleaned: false,
        }
    }

    pub fn go_dsn(&self) -> String {
        self.base.go_dsn_for(&self.db_name, "")
    }

    pub fn go_dsn_with_query(&self, query: &str) -> String {
        self.base.go_dsn_for(&self.db_name, query)
    }

    pub fn url_dsn(&self) -> String {
        self.base.url_dsn_for(&self.db_name, "")
    }

    pub fn url_dsn_with_query(&self, query: &str) -> String {
        self.base.url_dsn_for(&self.db_name, query)
    }

    pub async fn raw_pool(&self) -> MySqlPool {
        MySqlPoolOptions::new()
            .max_connections(4)
            .connect_with(self.base.connect_options(Some(&self.db_name)))
            .await
            .expect("connect raw DB pool")
    }

    pub async fn admin_pool(&self) -> MySqlPool {
        MySqlPoolOptions::new()
            .max_connections(2)
            .connect_with(self.base.connect_options(None))
            .await
            .expect("connect admin pool")
    }

    pub fn default_props(&self) -> BTreeMap<String, Value> {
        BTreeMap::from([
            (DSN_KEY.into(), json!(self.go_dsn())),
            (POLL_INTERVAL_KEY.into(), json!("50ms")),
            (QUERY_TIMEOUT_KEY.into(), json!("10s")),
        ])
    }

    pub async fn open_store(&self) -> MysqlStore {
        MysqlStoreBuilder::new()
            .build(&self.default_props())
            .await
            .expect("open MysqlStore")
    }

    pub async fn open_store_with(
        &self,
        overrides: BTreeMap<String, Value>,
    ) -> speedle_api::Result<MysqlStore> {
        let mut props = self.default_props();
        props.extend(overrides);
        MysqlStoreBuilder::new().build(&props).await
    }

    pub async fn open_no_ddl(&self) -> speedle_api::Result<MysqlStore> {
        self.open_store_with(BTreeMap::from([(INIT_SCHEMA_KEY.into(), json!(false))]))
            .await
    }

    pub async fn revision(&self) -> i64 {
        let pool = self.raw_pool().await;
        let rev: i64 = sqlx::query_scalar("SELECT revision FROM speedle_store_meta WHERE id = 1")
            .fetch_one(&pool)
            .await
            .expect("query revision");
        pool.close().await;
        rev
    }

    pub async fn cleanup(mut self) {
        self.drop_db_async().await;
        self.cleaned = true;
    }

    async fn drop_db_async(&self) {
        let Ok(admin) = MySqlPoolOptions::new()
            .max_connections(1)
            .connect_with(self.base.connect_options(None))
            .await
        else {
            return;
        };
        let drop_sql = format!("DROP DATABASE IF EXISTS `{}`", self.db_name.replace('`', "``"));
        let _ = sqlx::query(&drop_sql).execute(&admin).await;
        admin.close().await;
    }
}

impl Drop for IsolatedDb {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let base = self.base.clone();
        let db_name = self.db_name.clone();
        let _ = std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(async move {
                    if let Ok(admin) = MySqlPoolOptions::new()
                        .max_connections(1)
                        .connect_with(base.connect_options(None))
                        .await
                    {
                        let drop_sql =
                            format!("DROP DATABASE IF EXISTS `{}`", db_name.replace('`', "``"));
                        let _ = sqlx::query(&drop_sql).execute(&admin).await;
                        admin.close().await;
                    }
                });
            }
        })
        .join();
    }
}

pub fn assert_err_code<T: std::fmt::Debug>(
    res: std::result::Result<T, SpeedleError>,
    want: ErrorCode,
    ctx: &str,
) -> SpeedleError {
    match res {
        Ok(val) => panic!("{ctx}: expected error {want}, got Ok({val:?})"),
        Err(err) => {
            assert_eq!(err.code(), want, "{ctx}: got error {err}");
            err
        }
    }
}

pub fn make_policy(name: &str) -> Policy {
    Policy {
        id: String::new(),
        name: name.to_owned(),
        effect: GRANT.to_owned(),
        permissions: vec![Permission {
            resource: "r".to_owned(),
            resource_expression: String::new(),
            actions: vec!["get".into()],
        }],
        principals: vec![vec!["user:alice".into()]],
        condition: String::new(),
        metadata: BTreeMap::new(),
    }
}

pub fn make_role_policy(name: &str, role: &str) -> RolePolicy {
    RolePolicy {
        id: String::new(),
        name: name.to_owned(),
        effect: GRANT.to_owned(),
        roles: vec![role.to_owned()],
        principals: vec!["user:alice".to_owned()],
        resources: Vec::new(),
        resource_expressions: Vec::new(),
        condition: String::new(),
        metadata: BTreeMap::new(),
    }
}

pub fn make_function(name: &str, url: &str) -> Function {
    Function {
        name: name.to_owned(),
        description: String::new(),
        func_url: url.to_owned(),
        local_func_url: String::new(),
        ca: String::new(),
        result_cachable: false,
        result_ttl: 0,
        params: Vec::new(),
        result: String::new(),
        metadata: BTreeMap::new(),
    }
}

pub fn make_service(name: &str) -> Service {
    Service {
        name: name.to_owned(),
        service_type: "application".to_owned(),
        policies: Vec::new(),
        role_policies: Vec::new(),
        metadata: BTreeMap::new(),
    }
}

pub fn sample_rich_store() -> PolicyStore {
    PolicyStore {
        services: vec![Service {
            name: "应用 ' App".into(),
            service_type: speedle_api::pms::TYPE_APPLICATION.into(),
            metadata: BTreeMap::from([("团队".into(), "玩具".into())]),
            policies: vec![Policy {
                id: "imported-id".into(),
                name: "one".into(),
                effect: GRANT.into(),
                principals: vec![
                    vec!["user:alice".into(), "group:staff".into()],
                    vec!["role:admin".into()],
                ],
                permissions: vec![Permission {
                    resource: String::new(),
                    resource_expression: "/书/.*".into(),
                    actions: vec!["read".into(), "write".into()],
                }],
                condition: "age > 18".into(),
                metadata: BTreeMap::from([("m".into(), "v".into())]),
            }],
            role_policies: vec![RolePolicy {
                id: "role-id".into(),
                name: "role".into(),
                effect: speedle_api::pms::DENY.into(),
                roles: vec!["admin".into()],
                principals: vec!["user:bob".into()],
                resources: vec!["r".into()],
                resource_expressions: vec!["r.*".into()],
                condition: "x == 1".into(),
                metadata: BTreeMap::from([("m".into(), "v".into())]),
            }],
        }],
        functions: vec![Function {
            name: "函数".into(),
            description: "desc".into(),
            func_url: "https://example.com/f".into(),
            local_func_url: "local".into(),
            ca: "certificate".into(),
            result_cachable: true,
            result_ttl: i64::MAX,
            params: vec!["numeric".into(), "string[]".into()],
            result: "bool".into(),
            metadata: BTreeMap::from([("k".into(), "v".into())]),
        }],
    }
}

pub fn run_go_interop(mode: &str, go_dsn: &str, init_schema: bool, payload: &Value) -> Value {
    let dir = tempdir().expect("create go interop tempdir");
    let script_path = dir.path().join("interop.go");
    let go_src = r#"package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/teramoby/speedle-plus/api/pms"
	mysqlstore "github.com/teramoby/speedle-plus/pkg/store/mysql"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintf(os.Stderr, "usage: interop <write|read|mutate> <dsn> <init_schema>\n")
		os.Exit(2)
	}
	mode, dsn, initSchema := os.Args[1], os.Args[2], os.Args[3] == "true"
	mgr, err := (mysqlstore.MySQLStoreBuilder{}).NewStore(map[string]interface{}{
		mysqlstore.DSNKey:          dsn,
		mysqlstore.InitSchemaKey:   initSchema,
		mysqlstore.PollIntervalKey: "50ms",
		mysqlstore.QueryTimeoutKey: "10s",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewStore: %v\n", err)
		os.Exit(1)
	}
	defer mgr.(*mysqlstore.Store).Close()

	switch mode {
	case "write":
		var ps pms.PolicyStore
		if err := json.NewDecoder(os.Stdin).Decode(&ps); err != nil {
			fmt.Fprintf(os.Stderr, "decode stdin: %v\n", err)
			os.Exit(1)
		}
		if err := mgr.WritePolicyStore(&ps); err != nil {
			fmt.Fprintf(os.Stderr, "WritePolicyStore: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("{}")
	case "read":
		ps, err := mgr.ReadPolicyStore()
		if err != nil {
			fmt.Fprintf(os.Stderr, "ReadPolicyStore: %v\n", err)
			os.Exit(1)
		}
		if err := json.NewEncoder(os.Stdout).Encode(ps); err != nil {
			fmt.Fprintf(os.Stderr, "encode stdout: %v\n", err)
			os.Exit(1)
		}
	case "mutate":
		svc := &pms.Service{Name: "go-svc", Type: pms.TypeApplication}
		if err := mgr.CreateService(svc); err != nil {
			fmt.Fprintf(os.Stderr, "CreateService: %v\n", err)
			os.Exit(1)
		}
		created, err := mgr.CreatePolicy("go-svc", &pms.Policy{
			ID:         "caller-supplied-ignored",
			Name:       "go-policy",
			Effect:     pms.Grant,
			Principals: [][]string{{"user:go-user"}},
			Permissions: []*pms.Permission{{
				Resource: "doc",
				Actions:  []string{"read"},
			}},
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "CreatePolicy: %v\n", err)
			os.Exit(1)
		}
		if err := json.NewEncoder(os.Stdout).Encode(created); err != nil {
			fmt.Fprintf(os.Stderr, "encode created: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q\n", mode)
		os.Exit(2)
	}
}
"#;
    fs::write(&script_path, go_src).expect("write interop.go");

    let mut child = Command::new(find_go())
        .arg("run")
        .arg(&script_path)
        .arg(mode)
        .arg(go_dsn)
        .arg(if init_schema { "true" } else { "false" })
        .current_dir(repo_root())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn go run interop");

    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().expect("stdin");
        let bytes = serde_json::to_vec(payload).expect("serialize payload");
        stdin.write_all(&bytes).expect("write stdin");
    }

    let output = child.wait_with_output().expect("wait go run interop");
    assert!(
        output.status.success(),
        "go interop ({mode}) failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse go interop stdout json")
}
