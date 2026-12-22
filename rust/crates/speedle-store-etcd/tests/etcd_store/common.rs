use serde_json::Value;
use speedle_api::{
    ads::{Principal, RequestContext, Subject},
    pms::{Function, Permission, Policy, PolicyStore, RolePolicy, Service, GRANT, TYPE_APPLICATION},
    ErrorCode, SpeedleError,
};
use speedle_store_etcd::{EtcdConfig, EtcdStore};
use std::{
    collections::BTreeMap,
    env, fs,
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
use tokio::{
    sync::Mutex,
    time::{sleep, Instant},
};

static PREFIX_SEQ: AtomicU64 = AtomicU64::new(1);
static SHARED_BIN: Mutex<Option<Weak<EtcdServerBinary>>> = Mutex::const_new(None);
static SHARED_ETCD: Mutex<Option<Weak<EtcdDaemon>>> = Mutex::const_new(None);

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

pub fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

pub struct EtcdServerBinary {
    _dir: TempDir,
    pub path: PathBuf,
}

pub async fn etcd_binary() -> Arc<EtcdServerBinary> {
    let mut guard = SHARED_BIN.lock().await;
    if let Some(weak) = guard.as_ref() {
        if let Some(existing) = weak.upgrade() {
            return existing;
        }
    }
    let dir = tempdir().expect("create etcdserver build tempdir");
    let bin_path = dir.path().join("etcdserver");
    let root = repo_root();
    let go = find_go();
    let out_path = bin_path.clone();
    let status = tokio::task::spawn_blocking(move || {
        Command::new(go)
            .args(["build", "-o"])
            .arg(&out_path)
            .arg("./testutil/storetest/etcdserver")
            .current_dir(root)
            .output()
    })
    .await
    .expect("join go build")
    .expect("spawn go build etcdserver");
    assert!(
        status.status.success(),
        "failed to build ./testutil/storetest/etcdserver:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
    let bin = Arc::new(EtcdServerBinary {
        _dir: dir,
        path: bin_path,
    });
    *guard = Some(Arc::downgrade(&bin));
    bin
}

pub struct EtcdDaemon {
    pub endpoint: String,
    child: Option<Child>,
    _data_dir: TempDir,
    _bin: Arc<EtcdServerBinary>,
}

impl EtcdDaemon {
    pub async fn start_dedicated() -> Self {
        let bin = etcd_binary().await;
        let data_dir = tempdir().expect("create etcd data tempdir");
        let etcd_data = data_dir.path().join("data");
        let endpoint_file = data_dir.path().join("endpoint");

        let mut child = Command::new(&bin.path)
            .arg(&etcd_data)
            .arg(&endpoint_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn etcdserver");

        let deadline = Instant::now() + Duration::from_secs(30);
        let endpoint = loop {
            if let Some(status) = child.try_wait().expect("poll etcdserver") {
                let mut err = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    use std::io::Read;
                    let _ = stderr.read_to_string(&mut err);
                }
                panic!("etcdserver exited prematurely with {status}: {err}");
            }
            if let Ok(contents) = fs::read_to_string(&endpoint_file) {
                let trimmed = contents.trim().to_string();
                if !trimmed.is_empty() {
                    break trimmed;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for etcdserver endpoint file"
            );
            sleep(Duration::from_millis(30)).await;
        };

        // Wait until etcd accepts gRPC requests.
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Ok(mut client) = etcd_client::Client::connect([&endpoint], None).await {
                if client.status().await.is_ok() {
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for etcd gRPC readiness on {endpoint}"
            );
            sleep(Duration::from_millis(40)).await;
        }

        Self {
            endpoint,
            child: Some(child),
            _data_dir: data_dir,
            _bin: bin,
        }
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for EtcdDaemon {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone)]
pub enum EtcdLease {
    External(String),
    Managed(Arc<EtcdDaemon>),
}

impl EtcdLease {
    pub fn endpoint(&self) -> &str {
        match self {
            Self::External(ep) => ep,
            Self::Managed(daemon) => &daemon.endpoint,
        }
    }
}

pub async fn shared_etcd() -> EtcdLease {
    if let Ok(ep) = env::var("SPEEDLE_ETCD_ENDPOINT") {
        if !ep.trim().is_empty() {
            return EtcdLease::External(ep.trim().to_string());
        }
    }
    let mut guard = SHARED_ETCD.lock().await;
    if let Some(weak) = guard.as_ref() {
        if let Some(existing) = weak.upgrade() {
            return EtcdLease::Managed(existing);
        }
    }
    let daemon = Arc::new(EtcdDaemon::start_dedicated().await);
    *guard = Some(Arc::downgrade(&daemon));
    EtcdLease::Managed(daemon)
}

pub fn unique_prefix(label: &str) -> String {
    let seq = PREFIX_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("/test_{label}_{pid}_{seq}/")
}

pub struct IsolatedEtcd {
    pub lease: EtcdLease,
    pub prefix: String,
    pub store: Option<EtcdStore>,
}

impl IsolatedEtcd {
    pub async fn new(label: &str) -> Self {
        let lease = shared_etcd().await;
        let prefix = unique_prefix(label);
        let cfg = EtcdConfig {
            endpoint: lease.endpoint().to_string(),
            key_prefix: prefix.clone(),
            ..Default::default()
        };
        let store = EtcdStore::connect(cfg)
            .await
            .expect("connect isolated EtcdStore");
        Self {
            lease,
            prefix,
            store: Some(store),
        }
    }

    pub async fn new_dedicated_default_prefix() -> Self {
        let daemon = Arc::new(EtcdDaemon::start_dedicated().await);
        let lease = EtcdLease::Managed(daemon);
        let cfg = EtcdConfig {
            endpoint: lease.endpoint().to_string(),
            ..Default::default()
        };
        let prefix = cfg.key_prefix.clone();
        let store = EtcdStore::connect(cfg)
            .await
            .expect("connect dedicated default-prefix EtcdStore");
        Self {
            lease,
            prefix,
            store: Some(store),
        }
    }

    pub fn store(&self) -> &EtcdStore {
        self.store.as_ref().expect("store present")
    }

    pub fn endpoint(&self) -> &str {
        self.lease.endpoint()
    }

    pub async fn raw_client(&self) -> etcd_client::Client {
        etcd_client::Client::connect([self.endpoint()], None)
            .await
            .expect("connect raw etcd client")
    }

    pub async fn open_another(&self, key_prefix: &str) -> EtcdStore {
        EtcdStore::connect(EtcdConfig {
            endpoint: self.endpoint().to_string(),
            key_prefix: key_prefix.to_string(),
            ..Default::default()
        })
        .await
        .expect("connect secondary EtcdStore")
    }

    pub async fn cleanup(mut self) {
        if let Some(store) = self.store.take() {
            let _ = store.close().await;
        }
        if let Ok(mut client) = etcd_client::Client::connect([self.endpoint()], None).await {
            let _ = client
                .delete(
                    self.prefix.as_str(),
                    Some(etcd_client::DeleteOptions::new().with_prefix()),
                )
                .await;
        }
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

pub fn make_service(name: &str) -> Service {
    Service {
        name: name.to_string(),
        service_type: TYPE_APPLICATION.to_string(),
        ..Default::default()
    }
}

pub fn make_policy(name: &str) -> Policy {
    Policy {
        id: String::new(),
        name: name.to_string(),
        effect: GRANT.to_string(),
        permissions: vec![Permission {
            resource: "/node1".to_string(),
            actions: vec!["get".into(), "create".into(), "delete".into()],
            ..Default::default()
        }],
        principals: vec![vec!["user:Alice".into()]],
        ..Default::default()
    }
}

pub fn make_role_policy(name: &str, role: &str) -> RolePolicy {
    RolePolicy {
        id: String::new(),
        name: name.to_string(),
        effect: GRANT.to_string(),
        roles: vec![role.to_string()],
        principals: vec!["user:Alice".to_string()],
        ..Default::default()
    }
}

pub fn make_function(name: &str, func_url: &str) -> Function {
    Function {
        name: name.to_string(),
        func_url: func_url.to_string(),
        result_cachable: true,
        result_ttl: 5,
        params: vec!["numeric".into(), "string[]".into()],
        result: "bool".into(),
        ..Default::default()
    }
}

pub fn make_discover_request(service: &str, resource: &str, action: &str, user: &str) -> RequestContext {
    RequestContext {
        subject: Some(Subject {
            principals: vec![Principal {
                principal_type: "user".to_string(),
                name: user.to_string(),
                idd: String::new(),
            }],
            ..Default::default()
        }),
        service_name: service.to_string(),
        resource: resource.to_string(),
        action: action.to_string(),
        attributes: BTreeMap::new(),
    }
}

pub fn sample_rich_store() -> PolicyStore {
    PolicyStore {
        services: vec![Service {
            name: "app-interop".into(),
            service_type: TYPE_APPLICATION.into(),
            metadata: BTreeMap::new(),
            policies: vec![Policy {
                id: "pol-fixed-1".into(),
                name: "allow-read".into(),
                effect: speedle_api::pms::DENY.into(),
                principals: vec![vec!["user:alice".into(), "group:eng".into()]],
                permissions: vec![Permission {
                    resource: "doc/*".into(),
                    resource_expression: "doc/.*".into(),
                    actions: vec!["get".into(), "list".into()],
                }],
                condition: "request_hour >= 9".into(),
                metadata: BTreeMap::from([("env".into(), "prod".into())]),
            }],
            role_policies: vec![RolePolicy {
                id: "rp-fixed-1".into(),
                name: "grant-admin".into(),
                effect: GRANT.into(),
                roles: vec!["admin".into()],
                principals: vec!["user:bob".into()],
                resources: vec!["r".into()],
                resource_expressions: vec!["r.*".into()],
                condition: "x == 1".into(),
                metadata: BTreeMap::from([("tier".into(), "1".into())]),
            }],
        }],
        functions: vec![Function {
            name: "fn_interop".into(),
            description: "custom check".into(),
            func_url: "https://example.com/fn".into(),
            local_func_url: "http://127.0.0.1:9000/fn".into(),
            ca: "pem-ca".into(),
            result_cachable: true,
            result_ttl: 42,
            params: vec!["numeric".into(), "string[]".into()],
            result: "bool".into(),
            metadata: BTreeMap::from([("k".into(), "v".into())]),
        }],
    }
}

pub fn run_go_etcd_interop(
    mode: &str,
    endpoint: &str,
    key_prefix: &str,
    payload: &Value,
) -> Value {
    let dir = tempdir().expect("create go interop tempdir");
    let script_path = dir.path().join("interop.go");
    let go_src = r#"package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/teramoby/speedle-plus/api/ads"
	"github.com/teramoby/speedle-plus/api/pms"
	"github.com/teramoby/speedle-plus/pkg/store"
	etcdstore "github.com/teramoby/speedle-plus/pkg/store/etcd"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintf(os.Stderr, "usage: interop <mode> <endpoint> <key_prefix>\n")
		os.Exit(2)
	}
	mode, endpoint, prefix := os.Args[1], os.Args[2], os.Args[3]
	mgr, err := (etcdstore.Etcd3StoreBuilder{}).NewStore(map[string]interface{}{
		etcdstore.EtcdEndpointKey:  endpoint,
		etcdstore.EtcdKeyPrefixKey: prefix,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewStore: %v\n", err)
		os.Exit(1)
	}
	es := mgr.(*etcdstore.Store)
	defer es.Close()

	switch mode {
	case "write":
		var ps pms.PolicyStore
		if err := json.NewDecoder(os.Stdin).Decode(&ps); err != nil {
			fmt.Fprintf(os.Stderr, "decode stdin: %v\n", err)
			os.Exit(1)
		}
		if err := es.WritePolicyStore(&ps); err != nil {
			fmt.Fprintf(os.Stderr, "WritePolicyStore: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("{}")
	case "read":
		ps, err := es.ReadPolicyStore()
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
		if err := es.CreateService(svc); err != nil {
			fmt.Fprintf(os.Stderr, "CreateService: %v\n", err)
			os.Exit(1)
		}
		created, err := es.CreatePolicy("go-svc", &pms.Policy{
			ID:         "go-custom-id-1",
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
	case "save_discover":
		var req ads.RequestContext
		if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
			fmt.Fprintf(os.Stderr, "decode discover req: %v\n", err)
			os.Exit(1)
		}
		dm := mgr.(store.DiscoverRequestManager)
		if err := dm.SaveDiscoverRequest(&req); err != nil {
			fmt.Fprintf(os.Stderr, "SaveDiscoverRequest: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("{}")
	case "get_discover":
		dm := mgr.(store.DiscoverRequestManager)
		reqs, rev, err := dm.GetDiscoverRequests("")
		if err != nil {
			fmt.Fprintf(os.Stderr, "GetDiscoverRequests: %v\n", err)
			os.Exit(1)
		}
		out := map[string]interface{}{"requests": reqs, "revision": rev}
		if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
			fmt.Fprintf(os.Stderr, "encode discover: %v\n", err)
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
        .arg(endpoint)
        .arg(key_prefix)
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

pub fn ensure_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }
}
