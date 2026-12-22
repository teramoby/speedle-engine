use serde::{Deserialize, Serialize};
use serde_json::json;
use speedle_api::{
    ads::{Principal, RequestContext, Subject, PRINCIPAL_TYPE_GROUP, PRINCIPAL_TYPE_USER},
    discover::{DiscoverPolicyGenerator, DiscoverRequestManager},
    pms::{
        Function, FunctionManager, Permission, Policy, PolicyManager, PolicyStore, RolePolicy,
        RolePolicyManager, Service, StoreManager, DENY, GRANT, TYPE_APPLICATION, TYPE_K8S_CLUSTER,
    },
};
use speedle_store_file::{check_json, FileStore};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

#[derive(Serialize)]
struct OracleReq<'a> {
    op: &'a str,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    store: Option<&'a PolicyStore>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requests: Option<&'a [RequestContext]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    filter: Option<&'a str>,
}

#[derive(Deserialize, Debug)]
struct OracleResp {
    #[serde(default)]
    store: Option<PolicyStore>,
    #[serde(default)]
    requests: Vec<RequestContext>,
    #[serde(default)]
    last: Option<RequestContext>,
    #[serde(default)]
    revision: i64,
    #[serde(default)]
    generated: BTreeMap<String, Service>,
    #[serde(default)]
    filtered_count: usize,
    #[serde(default)]
    check_errors: Vec<String>,
}

const ORACLE_GO: &str = r#"package main

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"

	"github.com/teramoby/speedle-plus/api/ads"
	"github.com/teramoby/speedle-plus/api/pms"
	"github.com/teramoby/speedle-plus/pkg/store/file"
)

type Req struct {
	Op       string                `json:"op"`
	Path     string                `json:"path"`
	Store    *pms.PolicyStore      `json:"store,omitempty"`
	Requests []*ads.RequestContext `json:"requests,omitempty"`
	Service  string                `json:"service,omitempty"`
	Filter   string                `json:"filter,omitempty"`
}

type Resp struct {
	Store         *pms.PolicyStore        `json:"store,omitempty"`
	Requests      []*ads.RequestContext   `json:"requests,omitempty"`
	Last          *ads.RequestContext     `json:"last,omitempty"`
	Revision      int64                   `json:"revision,omitempty"`
	Generated     map[string]*pms.Service `json:"generated,omitempty"`
	FilteredCount int                     `json:"filtered_count,omitempty"`
	CheckErrors   []string                `json:"check_errors,omitempty"`
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)

	for scanner.Scan() {
		var req Req
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			panic(err)
		}
		st := &file.Store{FileLocation: req.Path}
		var resp Resp
		switch req.Op {
		case "write_policy_store":
			if err := st.WritePolicyStore(req.Store); err != nil {
				panic(err)
			}
			ps, err := st.ReadPolicyStore()
			if err != nil {
				panic(err)
			}
			resp.Store = ps
		case "read_and_check_policy_store":
			ps, err := st.ReadPolicyStore()
			if err != nil {
				panic(err)
			}
			resp.Store = ps
			if req.Service != "" {
				filtered, err := st.ListAllPolicies(req.Service, req.Filter)
				if err != nil {
					panic(err)
				}
				resp.FilteredCount = len(filtered)
			}
			if !strings.HasSuffix(req.Path, ".spdl") {
				raw, err := os.ReadFile(req.Path)
				if err != nil {
					panic(err)
				}
				_, errs := file.CheckJSON(strings.NewReader(string(raw)), req.Path)
				for _, e := range errs {
					resp.CheckErrors = append(resp.CheckErrors, e.Error())
				}
			}
		case "save_discover":
			for _, r := range req.Requests {
				if err := st.SaveDiscoverRequest(r); err != nil {
					panic(err)
				}
			}
			reqs, rev, err := st.GetDiscoverRequests(req.Service)
			if err != nil {
				panic(err)
			}
			resp.Requests = reqs
			resp.Revision = rev
		case "read_discover_and_generate":
			reqs, rev, err := st.GetDiscoverRequests(req.Service)
			if err != nil {
				panic(err)
			}
			last, _, err := st.GetLastDiscoverRequest(req.Service)
			if err != nil {
				panic(err)
			}
			gen, _, err := st.GeneratePolicies(req.Service, "", "", "")
			if err != nil {
				panic(err)
			}
			resp.Requests = reqs
			resp.Last = last
			resp.Revision = rev
			resp.Generated = gen
		case "reset_discover":
			if err := st.ResetDiscoverRequests(req.Service); err != nil {
				panic(err)
			}
		default:
			panic("unknown op: " + req.Op)
		}
		if err := enc.Encode(resp); err != nil {
			panic(err)
		}
	}
	if err := scanner.Err(); err != nil {
		panic(err)
	}
}
"#;

fn run_go_oracle(reqs: &[OracleReq<'_>]) -> Vec<OracleResp> {
    let tmp = TempDir::new().unwrap();
    let repo = repo_root().canonicalize().unwrap();
    let go_mod = format!(
        "module oracle\ngo 1.26.0\nrequire github.com/teramoby/speedle-plus v0.0.0\nreplace github.com/teramoby/speedle-plus => {}\n",
        repo.display()
    );
    fs::write(tmp.path().join("go.mod"), go_mod).unwrap();
    fs::write(tmp.path().join("main.go"), ORACLE_GO).unwrap();

    let bin = tmp.path().join("oracle");
    let build = Command::new("go")
        .args(["build", "-mod=mod", "-o"])
        .arg(&bin)
        .arg(".")
        .current_dir(tmp.path())
        .env("GOPROXY", "off")
        .output()
        .expect("go build oracle failed to launch");
    assert!(
        build.status.success(),
        "go build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let mut child = Command::new(&bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn oracle binary");

    {
        let mut stdin = child.stdin.take().unwrap();
        for req in reqs {
            serde_json::to_writer(&mut stdin, req).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "oracle exited with error: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<OracleResp>(line).unwrap())
        .collect()
}

fn rich_policy_store() -> PolicyStore {
    let mut meta = BTreeMap::new();
    meta.insert("env".to_string(), "prod".to_string());
    meta.insert("owner".to_string(), "authz".to_string());

    PolicyStore {
        functions: vec![Function {
            name: "riskScore".to_string(),
            description: "risk scoring".to_string(),
            func_url: "https://funcs.example.com/risk".to_string(),
            local_func_url: "http://127.0.0.1:8080/risk".to_string(),
            ca: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".to_string(),
            result_cachable: true,
            result_ttl: 120,
            params: vec!["string".into(), "numeric".into()],
            result: "numeric".into(),
            metadata: meta.clone(),
        }],
        services: vec![
            Service {
                name: "orders".to_string(),
                service_type: TYPE_APPLICATION.to_string(),
                metadata: meta.clone(),
                policies: vec![
                    Policy {
                        id: "p-allow".to_string(),
                        name: "allow-read".to_string(),
                        effect: GRANT.to_string(),
                        permissions: vec![Permission {
                            resource: "/orders/*".to_string(),
                            resource_expression: "".to_string(),
                            actions: vec!["get".into(), "list".into()],
                        }],
                        principals: vec![vec!["role:buyer".into(), "user:alice".into()]],
                        condition: "amount <= 500 && riskScore(user, amount) < 10".to_string(),
                        metadata: meta.clone(),
                    },
                    Policy {
                        id: "p-deny".to_string(),
                        name: "deny-expr".to_string(),
                        effect: DENY.to_string(),
                        permissions: vec![Permission {
                            resource: String::new(),
                            resource_expression: "^/admin/.*$".to_string(),
                            actions: vec!["delete".into()],
                        }],
                        principals: vec![vec!["group:contractors".into()]],
                        condition: String::new(),
                        metadata: BTreeMap::new(),
                    },
                ],
                role_policies: vec![RolePolicy {
                    id: "rp-buyer".to_string(),
                    name: "buyer-role".to_string(),
                    effect: GRANT.to_string(),
                    roles: vec!["buyer".into()],
                    principals: vec!["idd=corp:user:alice".into()],
                    resources: vec!["/orders/1".into()],
                    resource_expressions: vec!["^/orders/[0-9]+$".into()],
                    condition: "department == 'sales'".to_string(),
                    metadata: meta.clone(),
                }],
            },
            Service {
                name: "cluster".to_string(),
                service_type: TYPE_K8S_CLUSTER.to_string(),
                ..Default::default()
            },
        ],
    }
}

fn rich_discover_requests() -> Vec<RequestContext> {
    let mut attrs = BTreeMap::new();
    attrs.insert("amount".to_string(), json!(42));
    attrs.insert("vip".to_string(), json!(true));
    attrs.insert("tags".to_string(), json!(["a", "b"]));

    vec![
        RequestContext {
            subject: Some(Subject {
                principals: vec![
                    Principal {
                        principal_type: PRINCIPAL_TYPE_USER.to_string(),
                        name: "alice".to_string(),
                        idd: "corp".to_string(),
                    },
                    Principal {
                        principal_type: PRINCIPAL_TYPE_GROUP.to_string(),
                        name: "eng".to_string(),
                        idd: String::new(),
                    },
                ],
                token_type: "jwt".to_string(),
                token: "tok-1".to_string(),
                asserted: true,
            }),
            service_name: "orders".to_string(),
            resource: "/orders/1".to_string(),
            action: "get".to_string(),
            attributes: attrs,
        },
        RequestContext {
            subject: None,
            service_name: "orders".to_string(),
            resource: "/health".to_string(),
            action: "get".to_string(),
            attributes: BTreeMap::new(),
        },
    ]
}

#[tokio::test]
async fn go_and_rust_policy_store_persistence_and_spdl_roundtrip() {
    let dir = TempDir::new().unwrap();
    let go_written_path = dir.path().join("go_written.json");
    let rust_written_path = dir.path().join("rust_written.json");
    let spdl_path = repo_root().join("pkg/store/file/spdl_test.spdl");

    let expected_store = rich_policy_store();

    // Rust writes PolicyStore -> Go reads & checks JSON.
    let rust_store = FileStore::open(&rust_written_path).unwrap();
    rust_store.write_policy_store(&expected_store).await.unwrap();

    // Run Go oracle for: (1) Go writes policy store, (2) Go reads Rust-written store, (3) Go reads spdl_test.spdl.
    let go_path_str = go_written_path.to_string_lossy().into_owned();
    let rust_path_str = rust_written_path.to_string_lossy().into_owned();
    let spdl_path_str = spdl_path.to_string_lossy().into_owned();
    let resps = run_go_oracle(&[
        OracleReq {
            op: "write_policy_store",
            path: &go_path_str,
            store: Some(&expected_store),
            requests: None,
            service: None,
            filter: None,
        },
        OracleReq {
            op: "read_and_check_policy_store",
            path: &rust_path_str,
            store: None,
            requests: None,
            service: Some("orders"),
            filter: Some("name eq allow-read"),
        },
        OracleReq {
            op: "read_and_check_policy_store",
            path: &spdl_path_str,
            store: None,
            requests: None,
            service: None,
            filter: None,
        },
    ]);

    // Verify Go read Rust-written store cleanly.
    assert_eq!(resps[1].store.as_ref().unwrap(), &expected_store);
    assert_eq!(resps[1].filtered_count, 1);
    assert!(
        resps[1].check_errors.is_empty(),
        "Go CheckJSON rejected Rust JSON: {:?}",
        resps[1].check_errors
    );

    // Verify Rust reads Go-written store identically and CheckJSON passes.
    let rust_reads_go = FileStore::open(&go_written_path).unwrap();
    let got_from_go = rust_reads_go.read_policy_store().await.unwrap();
    assert_eq!(got_from_go, expected_store);
    assert_eq!(
        rust_reads_go.get_policy("orders", "p-allow").await.unwrap(),
        expected_store.services[0].policies[0]
    );
    assert_eq!(
        rust_reads_go
            .get_role_policy("orders", "rp-buyer")
            .await
            .unwrap(),
        expected_store.services[0].role_policies[0]
    );
    assert_eq!(
        rust_reads_go.get_function("riskScore").await.unwrap(),
        expected_store.functions[0]
    );
    let go_bytes = fs::read(&go_written_path).unwrap();
    let (_, rust_check_errs) = check_json(&go_bytes[..], "go_written.json");
    assert!(rust_check_errs.is_empty(), "{rust_check_errs:?}");

    // Verify Go and Rust read spdl_test.spdl identically (modulo fresh SUIDs).
    let mut go_spdl = resps[2].store.clone().unwrap();
    let mut rust_spdl = FileStore::open(&spdl_path)
        .unwrap()
        .read_policy_store()
        .await
        .unwrap();
    for ps in [&mut go_spdl, &mut rust_spdl] {
        for svc in &mut ps.services {
            for p in &mut svc.policies {
                assert_eq!(p.id.len(), 20);
                p.id.clear();
            }
            for rp in &mut svc.role_policies {
                assert_eq!(rp.id.len(), 20);
                rp.id.clear();
            }
        }
    }
    assert_eq!(go_spdl, rust_spdl);
}

#[tokio::test]
async fn go_and_rust_discover_requests_roundtrip() {
    let dir_go = TempDir::new().unwrap();
    let dir_rust = TempDir::new().unwrap();
    let go_policy_path = dir_go.path().join("policies.json");
    let rust_policy_path = dir_rust.path().join("policies.json");
    fs::write(&go_policy_path, "{}").unwrap();
    fs::write(&rust_policy_path, "{}").unwrap();

    let samples = rich_discover_requests();

    // 1. Go saves discover requests -> Rust reads, verifies parity, generates policies, and appends one.
    let go_path_str = go_policy_path.to_string_lossy().into_owned();
    let rust_path_str = rust_policy_path.to_string_lossy().into_owned();

    let go_resps = run_go_oracle(&[OracleReq {
        op: "save_discover",
        path: &go_path_str,
        store: None,
        requests: Some(&samples),
        service: Some(""),
        filter: None,
    }]);
    assert_eq!(go_resps[0].requests, samples);
    assert_eq!(go_resps[0].revision, 1);

    let rust_over_go = FileStore::open(&go_policy_path).unwrap();
    let (rust_reqs, rust_rev) = rust_over_go.get_discover_requests("").await.unwrap();
    assert_eq!(rust_reqs, samples);
    assert_eq!(rust_rev, 1);
    let (last, last_rev) = rust_over_go
        .get_last_discover_request("orders")
        .await
        .unwrap();
    assert_eq!(last.as_ref(), Some(&samples[1]));
    assert_eq!(last_rev, 1);

    let (rust_gen, _) = rust_over_go
        .generate_policies("orders", "", "", "")
        .await
        .unwrap();

    // Append one request in Rust, then let Go read & generate policies from it.
    let extra = RequestContext {
        subject: None,
        service_name: "orders".to_string(),
        resource: "/extra".to_string(),
        action: "post".to_string(),
        attributes: BTreeMap::new(),
    };
    rust_over_go.save_discover_request(&extra).await.unwrap();

    // 2. Rust writes its own discover log -> Go reads & generates policies, then resets it.
    let rust_only = FileStore::open(&rust_policy_path).unwrap();
    for r in &samples {
        rust_only.save_discover_request(r).await.unwrap();
    }

    let resps2 = run_go_oracle(&[
        OracleReq {
            op: "read_discover_and_generate",
            path: &go_path_str,
            store: None,
            requests: None,
            service: Some("orders"),
            filter: None,
        },
        OracleReq {
            op: "read_discover_and_generate",
            path: &rust_path_str,
            store: None,
            requests: None,
            service: Some("orders"),
            filter: None,
        },
        OracleReq {
            op: "reset_discover",
            path: &rust_path_str,
            store: None,
            requests: None,
            service: Some(""),
            filter: None,
        },
    ]);

    // Go observed Rust's appended request on the Go-created log.
    assert_eq!(resps2[0].requests.len(), 3);
    assert_eq!(resps2[0].last.as_ref(), Some(&extra));
    assert_eq!(resps2[0].revision, 2);

    // Go observed identical requests, revision, and generated policies on the Rust-created log.
    assert_eq!(resps2[1].requests, samples);
    assert_eq!(resps2[1].last.as_ref(), Some(&samples[1]));
    assert_eq!(resps2[1].revision, 1);
    assert_eq!(resps2[1].generated, rust_gen);

    // After Go reset, Rust sees 0 requests.
    assert_eq!(rust_only.get_discover_request_count("").await.unwrap(), 0);
}
