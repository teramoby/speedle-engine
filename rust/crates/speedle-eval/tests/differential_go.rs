mod common;

use common::*;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use speedle_api::{
    ads::{PolicyEvaluator, RequestContext},
    pms::{Permission, PolicyStore},
};
use speedle_eval::new_from_policy_store;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{Command, Stdio},
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

#[derive(Serialize)]
struct GoOracleQuery<'a> {
    op: &'a str,
    ctx: &'a RequestContext,
}

#[derive(Serialize)]
struct GoOracleBatch<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    store_json: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spdl_text: Option<&'a str>,
    queries: Vec<GoOracleQuery<'a>>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct DiagPolicySummary {
    id: String,
    status: String,
    cond_result: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct DiagRoleSummary {
    id: String,
    status: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct NormalizedPerm {
    resource: String,
    actions: Vec<String>,
}

fn null_to_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug, Deserialize)]
struct GoOracleReply {
    #[serde(default)]
    allowed: bool,
    #[serde(default)]
    reason: i32,
    #[serde(default)]
    has_error: bool,
    #[serde(default)]
    error_code: String,
    #[serde(default, deserialize_with = "null_to_default")]
    roles: Vec<String>,
    #[serde(default, deserialize_with = "null_to_default")]
    permissions: Vec<NormalizedPerm>,
    #[serde(default, deserialize_with = "null_to_default")]
    diag_policies: Vec<DiagPolicySummary>,
    #[serde(default, deserialize_with = "null_to_default")]
    diag_role_policies: Vec<DiagRoleSummary>,
}

const ORACLE_GO: &str = r#"package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/teramoby/speedle-plus/api/ads"
	"github.com/teramoby/speedle-plus/api/ext"
	"github.com/teramoby/speedle-plus/pkg/cfg"
	spdlerrors "github.com/teramoby/speedle-plus/pkg/errors"
	"github.com/teramoby/speedle-plus/pkg/eval"
	"github.com/teramoby/speedle-plus/pkg/store/file"
)

type Query struct {
	Op  string             `json:"op"`
	Ctx ads.RequestContext `json:"ctx"`
}

type Batch struct {
	StoreJSON string  `json:"store_json,omitempty"`
	SPDLText  string  `json:"spdl_text,omitempty"`
	Queries   []Query `json:"queries"`
}

type DiagPolicySummary struct {
	ID         string `json:"id"`
	Status     string `json:"status"`
	CondResult string `json:"cond_result"`
}

type DiagRoleSummary struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

type NormalizedPerm struct {
	Resource string   `json:"resource"`
	Actions  []string `json:"actions"`
}

type Reply struct {
	Allowed          bool                `json:"allowed"`
	Reason           int32               `json:"reason"`
	HasError         bool                `json:"has_error"`
	ErrorCode        string              `json:"error_code"`
	Roles            []string            `json:"roles"`
	Permissions      []NormalizedPerm    `json:"permissions"`
	DiagPolicies     []DiagPolicySummary `json:"diag_policies"`
	DiagRolePolicies []DiagRoleSummary   `json:"diag_role_policies"`
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"result":true}`)
	})
	mux.HandleFunc("/sum", func(w http.ResponseWriter, r *http.Request) {
		var req ext.CustomerFunctionRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		sum := 0.0
		for _, v := range req.Params {
			if f, ok := v.(float64); ok {
				sum += f
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": sum})
	})
	mux.HandleFunc("/fail", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"error":"boom"}`)
	})
	mux.HandleFunc("/badstatus", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprint(w, `{}`)
	})
	mux.HandleFunc("/str", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"result":"not-a-number"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	fmt.Printf("READY %s\n", srv.URL)

	tmpDir, err := os.MkdirTemp("", "eval_oracle_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmpDir)

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	enc := json.NewEncoder(os.Stdout)
	seq := 0

	for scanner.Scan() {
		var batch Batch
		if err := json.Unmarshal(scanner.Bytes(), &batch); err != nil {
			panic(err)
		}
		seq++
		var path string
		if batch.SPDLText != "" {
			path = filepath.Join(tmpDir, fmt.Sprintf("p_%d.spdl", seq))
			if err := os.WriteFile(path, []byte(batch.SPDLText), 0600); err != nil {
				panic(err)
			}
		} else {
			path = filepath.Join(tmpDir, fmt.Sprintf("p_%d.json", seq))
			body := strings.ReplaceAll(batch.StoreJSON, "__FUNC_URL__", srv.URL)
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				panic(err)
			}
		}
		st := &file.Store{FileLocation: path}
		ev, err := eval.NewWithStore(&cfg.Config{}, st)
		if err != nil {
			panic(err)
		}
		impl := ev.(*eval.PolicyEvalImpl)

		replies := make([]Reply, 0, len(batch.Queries))
		for _, q := range batch.Queries {
			var rep Reply
			switch q.Op {
			case "is_allowed":
				ok, reason, err := impl.IsAllowed(q.Ctx)
				rep.Allowed = ok
				rep.Reason = int32(reason)
				if err != nil {
					rep.HasError = true
					rep.ErrorCode = string(spdlerrors.Code(err))
				}
			case "roles":
				roles, err := impl.GetAllGrantedRoles(q.Ctx)
				if err != nil {
					rep.HasError = true
					rep.ErrorCode = string(spdlerrors.Code(err))
				} else {
					sort.Strings(roles)
					rep.Roles = roles
				}
			case "permissions":
				perms, err := impl.GetAllGrantedPermissions(q.Ctx)
				if err != nil {
					rep.HasError = true
					rep.ErrorCode = string(spdlerrors.Code(err))
				} else {
					for _, p := range perms {
						acts := append([]string(nil), p.Actions...)
						sort.Strings(acts)
						rep.Permissions = append(rep.Permissions, NormalizedPerm{Resource: p.Resource, Actions: acts})
					}
					sort.Slice(rep.Permissions, func(i, j int) bool {
						if rep.Permissions[i].Resource != rep.Permissions[j].Resource {
							return rep.Permissions[i].Resource < rep.Permissions[j].Resource
						}
						return strings.Join(rep.Permissions[i].Actions, ",") < strings.Join(rep.Permissions[j].Actions, ",")
					})
				}
			case "diagnose":
				diag, err := impl.Diagnose(q.Ctx)
				if diag != nil {
					rep.Allowed = diag.Allowed
					rep.Reason = int32(diag.Reason)
					roles := append([]string(nil), diag.GrantedRoles...)
					sort.Strings(roles)
					rep.Roles = roles
					for _, p := range diag.Policies {
						condRes := ""
						if p.Condition != nil {
							condRes = p.Condition.EvaluationResult
						}
						rep.DiagPolicies = append(rep.DiagPolicies, DiagPolicySummary{
							ID: p.ID, Status: string(p.Status), CondResult: condRes,
						})
					}
					sort.Slice(rep.DiagPolicies, func(i, j int) bool {
						return rep.DiagPolicies[i].ID < rep.DiagPolicies[j].ID
					})
					for _, rp := range diag.RolePolicies {
						rep.DiagRolePolicies = append(rep.DiagRolePolicies, DiagRoleSummary{
							ID: rp.ID, Status: string(rp.Status),
						})
					}
					sort.Slice(rep.DiagRolePolicies, func(i, j int) bool {
						return rep.DiagRolePolicies[i].ID < rep.DiagRolePolicies[j].ID
					})
				}
				if err != nil {
					rep.HasError = true
					rep.ErrorCode = string(spdlerrors.Code(err))
				}
			}
			replies = append(replies, rep)
		}
		_ = impl.Close()
		_ = enc.Encode(replies)
	}
}
"#;

fn normalize_perms(perms: Vec<Permission>) -> Vec<NormalizedPerm> {
    let mut out: Vec<NormalizedPerm> = perms
        .into_iter()
        .map(|p| {
            let mut actions = p.actions;
            actions.sort();
            NormalizedPerm {
                resource: p.resource,
                actions,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        a.resource
            .cmp(&b.resource)
            .then_with(|| a.actions.cmp(&b.actions))
    });
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn differential_go_oracle_parity() {
    let root = repo_root();
    let tmp = TempDirGuard::new("speedle_eval_go_oracle");
    let go_mod = "module eval_oracle\n\ngo 1.26.0\n";
    let go_work = format!(
        "go 1.26.0\n\nuse (\n\t{}\n\t.\n)\n",
        root.display()
    );
    std::fs::write(tmp.0.join("go.mod"), go_mod).unwrap();
    std::fs::write(tmp.0.join("go.work"), go_work).unwrap();
    std::fs::write(tmp.0.join("main.go"), ORACLE_GO).unwrap();

    let mut child = Command::new("go")
        .arg("run")
        .arg(".")
        .current_dir(&tmp.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn go oracle");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut ready_line = String::new();
    stdout.read_line(&mut ready_line).unwrap();
    let func_url = ready_line
        .trim()
        .strip_prefix("READY ")
        .unwrap_or_else(|| panic!("unexpected oracle banner: {ready_line:?}"))
        .to_string();

    let expenses_spdl =
        std::fs::read_to_string(root.join("samples/embedded/expenses/expenses.spdl")).unwrap();

    let complex_json = r#"{
        "functions": [
            {"name":"fn_ok","funcURL":"__FUNC_URL__/ok","result":"bool"},
            {"name":"fn_sum","funcURL":"__FUNC_URL__/sum","params":["numeric","numeric"],"result":"numeric"},
            {"name":"fn_fail","funcURL":"__FUNC_URL__/fail"},
            {"name":"fn_badstatus","funcURL":"__FUNC_URL__/badstatus"},
            {"name":"fn_str","funcURL":"__FUNC_URL__/str","result":"numeric"}
        ],
        "services": [
            {
                "name": "global",
                "rolePolicies": [
                    {"id":"grp1","effect":"grant","roles":["g_reader","g_temp"],"principals":["user:alice"]},
                    {"id":"grp2","effect":"deny","roles":["g_temp"],"principals":["user:alice"]},
                    {"id":"grp3","effect":"grant","roles":["g_admin"],"principals":["group:admins"]}
                ]
            },
            {
                "name": "app",
                "rolePolicies": [
                    {"id":"rp_alice","effect":"grant","roles":["employee"],"principals":["user:alice"]},
                    {"id":"rp_trans","effect":"grant","roles":["lead"],"principals":["role:g_reader"]},
                    {"id":"rp_deny_cond","effect":"deny","roles":["lead"],"principals":["user:alice"],"condition":"revoke_lead == true"},
                    {"id":"rp_fail","effect":"grant","roles":["broken_role"],"principals":["user:dave"],"condition":"fn_fail() == true"}
                ],
                "policies": [
                    {"id":"p1","effect":"grant","principals":[["role:lead"]],"permissions":[{"resource":"/reports","actions":["get","post","delete"]}],"condition":"amount <= 100 && request_user == 'alice'"},
                    {"id":"p2","effect":"deny","principals":[["user:alice"]],"permissions":[{"resource":"/reports","actions":["delete"]}]},
                    {"id":"p3","effect":"grant","principals":[["idd=corp:user:bob","group:eng"]],"permissions":[{"resourceExpression":"^/code/.*","actions":["read","write"]}]},
                    {"id":"p4","effect":"grant","principals":[["role:anonymous_role"]],"permissions":[{"resource":"/public","actions":["get"]}]},
                    {"id":"p5","effect":"grant","principals":[["role:authenticated_role"]],"permissions":[{"resource":"/whoami","actions":["get"]}]},
                    {"id":"p6","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"/fn_ok","actions":["get"]}],"condition":"fn_ok() && fn_sum(2, 3) == 5"},
                    {"id":"p7","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"/fn_fail","actions":["get"]}],"condition":"fn_fail() == true"},
                    {"id":"p8","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"/fn_badstatus","actions":["get"]}],"condition":"fn_badstatus() == true"},
                    {"id":"p9","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"/fn_mismatch","actions":["get"]}],"condition":"fn_str() == 1"},
                    {"id":"p10","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"/fn_param_mismatch","actions":["get"]}],"condition":"fn_sum('x', 1) == 1"},
                    {"id":"p11","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"/missing_attr","actions":["get"]}],"condition":"missing == 'yes'"},
                    {"id":"p12","effect":"deny","principals":[["user:alice"]],"permissions":[{"resource":"/whoami","actions":["get"]}],"condition":"missing == 'deny'"}
                ]
            },
            {
                "name": "cycle_svc",
                "rolePolicies": [
                    {"id":"c1","effect":"grant","roles":["victim"],"principals":["user:alice"]},
                    {"id":"c2","effect":"grant","roles":["A"],"principals":["role:B"]},
                    {"id":"c3","effect":"grant","roles":["B"],"principals":["role:A"]},
                    {"id":"c4","effect":"deny","roles":["victim"],"principals":["role:B"]}
                ],
                "policies": [
                    {"id":"pg","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"/x","actions":["get"]}]}
                ]
            }
        ]
    }"#;

    let deny_cycle_roles_json = r#"{
        "services": [{
            "name": "erp",
            "rolePolicies": [
                {"id":"rp1","effect":"grant","roles":["A","G"],"principals":["user:bill","role:role1"]},
                {"id":"rp2","effect":"grant","roles":["B","D","I"],"principals":["role:role1","role:A"]},
                {"id":"rp3","effect":"grant","roles":["H"],"principals":["role:role3","role:G"]},
                {"id":"rp4","effect":"grant","roles":["C"],"principals":["role:B"]},
                {"id":"rp5","effect":"grant","roles":["E"],"principals":["role:role2","role:C"]},
                {"id":"rp6","effect":"grant","roles":["F"],"principals":["role:role4","role:D"]},
                {"id":"rp7","effect":"grant","roles":["I"],"principals":["role:role4","role:H"]},
                {"id":"rp8","effect":"deny","roles":["H"],"principals":["role:role4","role:A"]},
                {"id":"rp9","effect":"deny","roles":["G"],"principals":["role:role5","role:F"]},
                {"id":"rp10","effect":"deny","roles":["D"],"principals":["role:role5","role:E"]}
            ]
        }]
    }"#;

    let alice_reports_ok = RequestContext {
        subject: Some(alice_subject()),
        service_name: "app".into(),
        resource: "/reports".into(),
        action: "get".into(),
        attributes: BTreeMap::from([("amount".into(), json!(50.0))]),
    };
    let alice_reports_del = RequestContext {
        action: "delete".into(),
        ..alice_reports_ok.clone()
    };
    let alice_revoked_lead = RequestContext {
        attributes: BTreeMap::from([
            ("amount".into(), json!(50.0)),
            ("revoke_lead".into(), json!(true)),
        ]),
        ..alice_reports_ok.clone()
    };
    let bob_corp = RequestContext {
        subject: Some(make_subject(&[
            ("user", "bob", "corp"),
            ("group", "eng", ""),
        ])),
        service_name: "app".into(),
        resource: "/code/main.rs".into(),
        action: "write".into(),
        attributes: BTreeMap::new(),
    };
    let anon_public = req_ctx("app", None, "/public", "get");
    let alice_whoami = alice_ctx("app", "/whoami", "get");
    let alice_fn_ok = alice_ctx("app", "/fn_ok", "get");
    let alice_fn_fail = alice_ctx("app", "/fn_fail", "get");
    let alice_fn_badstatus = alice_ctx("app", "/fn_badstatus", "get");
    let alice_fn_mismatch = alice_ctx("app", "/fn_mismatch", "get");
    let alice_fn_param = alice_ctx("app", "/fn_param_mismatch", "get");
    let alice_missing = alice_ctx("app", "/missing_attr", "get");
    let dave_role_fail = req_ctx(
        "app",
        Some(make_subject(&[("user", "dave", "")])),
        "/public",
        "get",
    );
    let cycle_ctx = alice_ctx("cycle_svc", "/x", "get");
    let missing_svc = alice_ctx("nonexistent", "/x", "get");

    let run_batch = |stdin: &mut std::process::ChildStdin,
                     stdout: &mut BufReader<std::process::ChildStdout>,
                     batch: &GoOracleBatch<'_>|
     -> Vec<GoOracleReply> {
        let line = serde_json::to_string(batch).unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut resp_line = String::new();
        stdout.read_line(&mut resp_line).unwrap();
        serde_json::from_str(&resp_line).unwrap()
    };

    // Batch 1: expenses.spdl
    let exp_queries = vec![
        (
            "is_allowed",
            alice_ctx("expenses", "/reports", "get"),
        ),
        (
            "is_allowed",
            alice_ctx("expenses", "/reports", "modify"),
        ),
        (
            "is_allowed",
            req_ctx(
                "expenses",
                Some(make_subject(&[("user", "bob", "")])),
                "/reports",
                "get",
            ),
        ),
        ("roles", alice_ctx("expenses", "", "")),
        ("permissions", alice_ctx("expenses", "", "")),
        ("diagnose", alice_ctx("expenses", "/reports", "post")),
    ];
    let go_exp = run_batch(
        &mut stdin,
        &mut stdout,
        &GoOracleBatch {
            store_json: None,
            spdl_text: Some(&expenses_spdl),
            queries: exp_queries
                .iter()
                .map(|(op, ctx)| GoOracleQuery { op, ctx })
                .collect(),
        },
    );
    let rust_exp_ps = speedle_pdl::parse_spdl_str(&expenses_spdl, "expenses.spdl").unwrap();
    let rust_exp = new_from_policy_store(rust_exp_ps).unwrap();

    // Batch 2: complex RBAC+ABAC+global+custom functions+cycles
    let complex_queries = vec![
        ("is_allowed", alice_reports_ok.clone()),
        ("diagnose", alice_reports_ok.clone()),
        ("is_allowed", alice_reports_del.clone()),
        ("diagnose", alice_reports_del.clone()),
        ("is_allowed", alice_revoked_lead.clone()),
        ("is_allowed", bob_corp.clone()),
        ("is_allowed", anon_public.clone()),
        ("is_allowed", alice_whoami.clone()),
        ("is_allowed", alice_fn_ok.clone()),
        ("is_allowed", alice_fn_fail.clone()),
        ("diagnose", alice_fn_fail.clone()),
        ("is_allowed", alice_fn_badstatus.clone()),
        ("is_allowed", alice_fn_mismatch.clone()),
        ("is_allowed", alice_fn_param.clone()),
        ("is_allowed", alice_missing.clone()),
        ("is_allowed", dave_role_fail.clone()),
        ("roles", dave_role_fail.clone()),
        ("permissions", dave_role_fail.clone()),
        ("roles", alice_reports_ok.clone()),
        ("permissions", alice_reports_ok.clone()),
        ("is_allowed", cycle_ctx.clone()),
        ("roles", cycle_ctx.clone()),
        ("is_allowed", missing_svc.clone()),
    ];
    let go_complex = run_batch(
        &mut stdin,
        &mut stdout,
        &GoOracleBatch {
            store_json: Some(complex_json),
            spdl_text: None,
            queries: complex_queries
                .iter()
                .map(|(op, ctx)| GoOracleQuery { op, ctx })
                .collect(),
        },
    );
    let rust_complex_ps: PolicyStore =
        serde_json::from_str(&complex_json.replace("__FUNC_URL__", &func_url)).unwrap();
    let rust_complex = new_from_policy_store(rust_complex_ps).unwrap();

    // Batch 3: deny-role graph 120_14
    let bill_erp = req_ctx("erp", Some(bill_subject()), "", "");
    let go_deny_roles = run_batch(
        &mut stdin,
        &mut stdout,
        &GoOracleBatch {
            store_json: Some(deny_cycle_roles_json),
            spdl_text: None,
            queries: vec![GoOracleQuery {
                op: "roles",
                ctx: &bill_erp,
            }],
        },
    );
    let rust_deny_roles = eval_from_json(deny_cycle_roles_json);

    async fn compare(
        eval: &speedle_eval::PolicyEvalImpl,
        queries: &[(&str, RequestContext)],
        go_replies: &[GoOracleReply],
        label: &str,
        check_ids: bool,
    ) {
        for (idx, ((op, ctx), go)) in queries.iter().zip(go_replies.iter()).enumerate() {
            match *op {
                "is_allowed" => {
                    let d = eval.is_allowed(ctx).await;
                    assert_eq!(d.allowed, go.allowed, "{label}[{idx}] allowed");
                    assert_eq!(d.reason.code(), go.reason, "{label}[{idx}] reason");
                    assert_eq!(d.error.is_some(), go.has_error, "{label}[{idx}] has_error");
                    if let Some(ref e) = d.error {
                        assert_eq!(
                            e.code().as_str(),
                            go.error_code,
                            "{label}[{idx}] error_code"
                        );
                    }
                }
                "roles" => {
                    let res = eval.get_all_granted_roles(ctx).await;
                    assert_eq!(res.is_err(), go.has_error, "{label}[{idx}] roles err");
                    match res {
                        Ok(mut r) => {
                            r.sort();
                            assert_eq!(r, go.roles, "{label}[{idx}] roles");
                        }
                        Err(e) => {
                            assert_eq!(e.code().as_str(), go.error_code, "{label}[{idx}] err code")
                        }
                    }
                }
                "permissions" => {
                    let res = eval.get_all_granted_permissions(ctx).await;
                    assert_eq!(res.is_err(), go.has_error, "{label}[{idx}] perms err");
                    match res {
                        Ok(p) => {
                            assert_eq!(
                                normalize_perms(p),
                                go.permissions,
                                "{label}[{idx}] perms"
                            );
                        }
                        Err(e) => {
                            assert_eq!(e.code().as_str(), go.error_code, "{label}[{idx}] err code")
                        }
                    }
                }
                "diagnose" => {
                    let mut er = Default::default();
                    let d = eval.internal_is_allowed(ctx, Some(&mut er)).await;
                    assert_eq!(d.allowed, go.allowed, "{label}[{idx}] diag allowed");
                    assert_eq!(d.reason.code(), go.reason, "{label}[{idx}] diag reason");
                    assert_eq!(d.error.is_some(), go.has_error, "{label}[{idx}] diag err");
                    if let Some(ref e) = d.error {
                        assert_eq!(e.code().as_str(), go.error_code, "{label}[{idx}] diag code");
                    } else {
                        let mut r = er.granted_roles;
                        r.sort();
                        assert_eq!(r, go.roles, "{label}[{idx}] diag roles");
                        let mut pols: Vec<_> = er
                            .policies
                            .into_iter()
                            .map(|p| DiagPolicySummary {
                                id: if check_ids { p.id } else { String::new() },
                                status: p.status.as_str().into(),
                                cond_result: p
                                    .condition
                                    .map(|c| c.evaluation_result)
                                    .unwrap_or_default(),
                            })
                            .collect();
                        pols.sort_by(|a, b| a.id.cmp(&b.id).then(a.status.cmp(&b.status)));
                        let mut go_pols: Vec<_> = go
                            .diag_policies
                            .iter()
                            .map(|p| DiagPolicySummary {
                                id: if check_ids {
                                    p.id.clone()
                                } else {
                                    String::new()
                                },
                                status: p.status.clone(),
                                cond_result: p.cond_result.clone(),
                            })
                            .collect();
                        go_pols.sort_by(|a, b| a.id.cmp(&b.id).then(a.status.cmp(&b.status)));
                        assert_eq!(pols, go_pols, "{label}[{idx}] diag policies");
                        let mut rps: Vec<_> = er
                            .role_policies
                            .into_iter()
                            .map(|rp| DiagRoleSummary {
                                id: if check_ids { rp.id } else { String::new() },
                                status: rp.status.as_str().into(),
                            })
                            .collect();
                        rps.sort_by(|a, b| a.id.cmp(&b.id).then(a.status.cmp(&b.status)));
                        let mut go_rps: Vec<_> = go
                            .diag_role_policies
                            .iter()
                            .map(|rp| DiagRoleSummary {
                                id: if check_ids {
                                    rp.id.clone()
                                } else {
                                    String::new()
                                },
                                status: rp.status.clone(),
                            })
                            .collect();
                        go_rps.sort_by(|a, b| a.id.cmp(&b.id).then(a.status.cmp(&b.status)));
                        assert_eq!(rps, go_rps, "{label}[{idx}] diag rps");
                    }
                }
                other => panic!("unknown op {other}"),
            }
        }
    }

    compare(&rust_exp, &exp_queries, &go_exp, "expenses", false).await;
    compare(&rust_complex, &complex_queries, &go_complex, "complex", true).await;
    compare(
        &rust_deny_roles,
        &[("roles", bill_erp)],
        &go_deny_roles,
        "deny_roles",
        true,
    )
    .await;

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "go oracle exited with {status}");
}
