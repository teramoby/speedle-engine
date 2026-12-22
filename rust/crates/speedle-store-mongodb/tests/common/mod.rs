use bson::{doc, Document};
use mongodb::{
    options::{ClientOptions, ReadPreference, SelectionCriteria},
    Client,
};
use serde_json::Value;
use speedle_api::{
    pms::{Function, Permission, Policy, PolicyStore, RolePolicy, Service},
    ErrorCode, SpeedleError,
};
use speedle_store_mongodb::MongoStore;
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Weak,
    },
    time::Duration,
};
use tempfile::{tempdir, TempDir};
use tokio::{sync::Mutex, time::sleep};

static DB_SEQ: AtomicU64 = AtomicU64::new(1);
static SHARED_REPLICA_SET: Mutex<Option<Weak<MongodProcess>>> = Mutex::const_new(None);

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

pub fn find_mongod() -> PathBuf {
    if let Ok(path) = env::var("SPEEDLE_MONGOD_BIN") {
        let p = PathBuf::from(path);
        if p.is_file() {
            return p;
        }
    }
    if let Ok(path_env) = env::var("PATH") {
        for dir in env::split_paths(&path_env) {
            let candidate = dir.join("mongod");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    let mut candidates = vec![
        PathBuf::from("/Users/wcai/.gemini/antigravity/scratch/teamwork_tmp/mongodb-bin/bin/mongod"),
        PathBuf::from("/tmp/mongodb-bin/bin/mongod"),
    ];
    if let Ok(tmpdir) = env::var("TMPDIR") {
        candidates.push(PathBuf::from(tmpdir).join("mongodb-bin/bin/mongod"));
    }
    for candidate in candidates {
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!(
        "mongod binary not found; set SPEEDLE_MONGOD_BIN or install mongod 7.0.16 under \
         /Users/wcai/.gemini/antigravity/scratch/teamwork_tmp/mongodb-bin/bin/mongod"
    );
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

pub fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

pub struct MongodProcess {
    pub uri: String,
    pub port: u16,
    child: Option<Child>,
    dir: Option<TempDir>,
}

impl MongodProcess {
    pub fn kill_keep_dir(&mut self) -> Option<TempDir> {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.dir.take()
    }
}

impl Drop for MongodProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        drop(self.dir.take());
    }
}

fn spawn_mongod_process(
    port: u16,
    dir: &Path,
    repl_set: Option<&str>,
) -> Child {
    let bin = find_mongod();
    let data_dir = dir.join("data");
    fs::create_dir_all(&data_dir).expect("create mongod data dir");
    let log_path = dir.join("mongod.log");
    let mut cmd = Command::new(&bin);
    cmd.arg("--dbpath")
        .arg(&data_dir)
        .arg("--bind_ip")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .arg("--nounixsocket")
        .arg("--wiredTigerCacheSizeGB")
        .arg("0.25")
        .arg("--logpath")
        .arg(&log_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(rs) = repl_set {
        cmd.arg("--replSet").arg(rs);
    }
    cmd.spawn().expect("spawn mongod")
}

async fn wait_for_ping(port: u16) -> Client {
    let mut opts = ClientOptions::parse(format!("mongodb://127.0.0.1:{port}/"))
        .await
        .expect("parse bootstrap URI");
    opts.direct_connection = Some(true);
    opts.selection_criteria = Some(SelectionCriteria::ReadPreference(ReadPreference::Nearest {
        options: Default::default(),
    }));
    opts.server_selection_timeout = Some(Duration::from_secs(1));
    let client = Client::with_options(opts).expect("bootstrap client");
    let admin = client.database("admin");
    for _ in 0..150 {
        if admin.run_command(doc! { "ping": 1 }).await.is_ok() {
            return client;
        }
        sleep(Duration::from_millis(200)).await;
    }
    panic!("mongod on port {port} did not respond to ping in 30s");
}

pub async fn start_standalone() -> MongodProcess {
    let port = free_port();
    let dir = tempdir().expect("create standalone tempdir");
    let child = spawn_mongod_process(port, dir.path(), None);
    let client = wait_for_ping(port).await;
    client.shutdown().await;
    MongodProcess {
        uri: format!("mongodb://127.0.0.1:{port}/"),
        port,
        child: Some(child),
        dir: Some(dir),
    }
}

pub async fn start_replica_set(
    existing_dir: Option<TempDir>,
    fixed_port: Option<u16>,
    initiate: bool,
) -> MongodProcess {
    let port = fixed_port.unwrap_or_else(free_port);
    let dir = existing_dir.unwrap_or_else(|| tempdir().expect("create replset tempdir"));
    let rs_name = "speedle-validation";
    let child = spawn_mongod_process(port, dir.path(), Some(rs_name));
    let client = wait_for_ping(port).await;
    let admin = client.database("admin");

    if initiate {
        admin
            .run_command(doc! {
                "replSetInitiate": {
                    "_id": rs_name,
                    "members": [{ "_id": 0, "host": format!("127.0.0.1:{port}") }]
                }
            })
            .await
            .expect("replSetInitiate");
    }

    let mut primary = false;
    for _ in 0..150 {
        if let Ok(hello) = admin.run_command(doc! { "hello": 1 }).await {
            if hello.get_bool("isWritablePrimary") == Ok(true) {
                primary = true;
                break;
            }
        }
        sleep(Duration::from_millis(200)).await;
    }
    client.shutdown().await;
    assert!(primary, "replica set on port {port} did not become primary");
    MongodProcess {
        uri: format!("mongodb://127.0.0.1:{port}/?replicaSet={rs_name}"),
        port,
        child: Some(child),
        dir: Some(dir),
    }
}

pub enum ReplicaSetLease {
    External(String),
    Managed(Arc<MongodProcess>),
}

impl ReplicaSetLease {
    pub fn uri(&self) -> &str {
        match self {
            Self::External(uri) => uri,
            Self::Managed(proc) => &proc.uri,
        }
    }
}

pub async fn replica_set() -> ReplicaSetLease {
    if let Ok(uri) = env::var("SPEEDLE_MONGO_URI") {
        if !uri.trim().is_empty() {
            return ReplicaSetLease::External(uri);
        }
    }
    let mut guard = SHARED_REPLICA_SET.lock().await;
    if let Some(weak) = guard.as_ref() {
        if let Some(existing) = weak.upgrade() {
            return ReplicaSetLease::Managed(existing);
        }
    }
    let proc = Arc::new(start_replica_set(None, None, true).await);
    *guard = Some(Arc::downgrade(&proc));
    ReplicaSetLease::Managed(proc)
}

pub struct IsolatedStore {
    pub lease: Option<ReplicaSetLease>,
    pub uri: String,
    pub db_name: String,
    pub store: Option<MongoStore>,
}

impl IsolatedStore {
    pub async fn new_replica_set() -> Self {
        let lease = replica_set().await;
        let uri = lease.uri().to_owned();
        let db_name = unique_db_name("rs");
        let store = MongoStore::connect(&uri, &db_name)
            .await
            .expect("connect isolated replica-set store");
        Self {
            lease: Some(lease),
            uri,
            db_name,
            store: Some(store),
        }
    }

    pub async fn from_uri(uri: &str, prefix: &str) -> Self {
        let db_name = unique_db_name(prefix);
        let store = MongoStore::connect(uri, &db_name)
            .await
            .expect("connect isolated store");
        Self {
            lease: None,
            uri: uri.to_owned(),
            db_name,
            store: Some(store),
        }
    }

    pub fn store(&self) -> &MongoStore {
        self.store.as_ref().expect("store present")
    }

    pub async fn raw_client(&self) -> Client {
        let opts = ClientOptions::parse(&self.uri)
            .await
            .expect("parse raw URI");
        Client::with_options(opts).expect("raw client")
    }

    pub async fn cleanup(mut self) {
        if let Some(store) = self.store.take() {
            let _ = store.close().await;
        }
        let client = self.raw_client().await;
        let _ = client.database(&self.db_name).drop().await;
        client.shutdown().await;
        drop(self.lease.take());
    }
}

pub fn unique_db_name(prefix: &str) -> String {
    let seq = DB_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("speedle_test_{prefix}_{pid}_{seq}")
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

pub fn legacy_snapshot() -> PolicyStore {
    let path = repo_root().join("pkg/store/mongodb/testdata/legacy-snapshot.json");
    let file = File::open(&path).expect("open legacy-snapshot.json");
    serde_json::from_reader(file).expect("parse legacy-snapshot.json")
}

pub fn legacy_bson() -> BTreeMap<String, String> {
    let path = repo_root().join("pkg/store/mongodb/testdata/legacy-bson.json");
    let file = File::open(&path).expect("open legacy-bson.json");
    serde_json::from_reader(file).expect("parse legacy-bson.json")
}

pub fn make_policy(name: &str) -> Policy {
    Policy {
        id: String::new(),
        name: name.to_owned(),
        effect: "grant".to_owned(),
        permissions: vec![Permission {
            resource: "/node1".to_owned(),
            resource_expression: String::new(),
            actions: vec!["get".into(), "create".into(), "delete".into()],
        }],
        principals: vec![vec!["user:Alice".into()]],
        condition: String::new(),
        metadata: BTreeMap::new(),
    }
}

pub fn make_role_policy(name: &str, role: &str) -> RolePolicy {
    RolePolicy {
        id: String::new(),
        name: name.to_owned(),
        effect: "grant".to_owned(),
        roles: vec![role.to_owned()],
        principals: vec!["user:Alice".to_owned()],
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

pub fn run_go_interop(mode: &str, uri: &str, db_name: &str, payload: &Value) -> Value {
    let dir = tempdir().expect("create go interop tempdir");
    let script_path = dir.path().join("interop.go");
    let go_src = r#"package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/teramoby/speedle-plus/api/pms"
	"github.com/teramoby/speedle-plus/pkg/store/mongodb"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintf(os.Stderr, "usage: interop <write|read> <uri> <db>\n")
		os.Exit(2)
	}
	mode, uri, dbName := os.Args[1], os.Args[2], os.Args[3]
	mgr, err := (mongodb.MongoStoreBuilder{}).NewStore(map[string]interface{}{
		mongodb.MongoURIKey:          uri,
		mongodb.MongoDatabaseNameKey: dbName,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewStore: %v\n", err)
		os.Exit(1)
	}
	defer mgr.(*mongodb.Store).Close()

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
        .arg(uri)
        .arg(db_name)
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

#[allow(dead_code)]
pub fn doc_with_null_arrays(name: &str) -> Document {
    doc! {
        "_id": name,
        "type": "application",
        "policies": bson::Bson::Null,
        "rolepolicies": bson::Bson::Null,
    }
}
