use serde::{Deserialize, Serialize};
use speedle_api::pms::{Policy, PolicyStore, RolePolicy};
use speedle_pdl::{
    check_json_str, check_spdl_str, is_reserved, parse_policy, parse_role_policy, parse_spdl_str,
};
use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

#[derive(Serialize)]
struct OracleReq<'a> {
    op: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
}

#[derive(Deserialize, Debug)]
struct OracleResp {
    #[serde(default)]
    reserved: bool,
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    has_store: bool,
    #[serde(default)]
    policy: Option<serde_json::Value>,
    #[serde(default)]
    role_policy: Option<serde_json::Value>,
    #[serde(default)]
    store: Option<serde_json::Value>,
    #[serde(default)]
    err: Option<String>,
    #[serde(default)]
    errors: Vec<String>,
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "speedle_pdl_go_oracle_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const ORACLE_GO: &str = r#"package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/teramoby/speedle-plus/api/pms"
	"github.com/teramoby/speedle-plus/pkg/pdl"
	"github.com/teramoby/speedle-plus/pkg/store/file"
)

type Req struct {
	Op   string `json:"op"`
	Text string `json:"text"`
	Name string `json:"name"`
}

type Resp struct {
	Reserved   bool            `json:"reserved,omitempty"`
	Ok         bool            `json:"ok,omitempty"`
	HasStore   bool            `json:"has_store,omitempty"`
	Policy     *pms.Policy     `json:"policy,omitempty"`
	RolePolicy *pms.RolePolicy `json:"role_policy,omitempty"`
	Store      *pms.PolicyStore `json:"store,omitempty"`
	Err        *string         `json:"err,omitempty"`
	Errors     []string        `json:"errors,omitempty"`
}

func errTexts(errs []error) []string {
	out := make([]string, len(errs))
	for i, e := range errs {
		out[i] = e.Error()
	}
	return out
}

func main() {
	tmpDir, err := os.MkdirTemp("", "spdl_oracle_files_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmpDir)

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)

	fileSeq := 0
	for scanner.Scan() {
		var req Req
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			panic(err)
		}
		var resp Resp
		switch req.Op {
		case "is_reserved":
			resp.Reserved = pdl.IsReserved(req.Text)
		case "parse_policy":
			p, _, err := pdl.ParsePolicy(req.Text, "")
			if err != nil {
				s := err.Error()
				resp.Err = &s
			} else {
				resp.Ok = true
				resp.Policy = p
			}
		case "parse_role_policy":
			rp, _, err := pdl.ParseRolePolicy(req.Text, "")
			if err != nil {
				s := err.Error()
				resp.Err = &s
			} else {
				resp.Ok = true
				resp.RolePolicy = rp
			}
		case "check_spdl":
			ps, errs := file.CheckSPDL(strings.NewReader(req.Text), req.Name)
			resp.Store = ps
			resp.Errors = errTexts(errs)
		case "parse_spdl":
			fileSeq++
			p := filepath.Join(tmpDir, fmt.Sprintf("case_%d.spdl", fileSeq))
			if err := os.WriteFile(p, []byte(req.Text), 0600); err != nil {
				panic(err)
			}
			st := file.Store{FileLocation: p}
			ps, err := st.ReadPolicyStore()
			if err != nil {
				s := strings.ReplaceAll(err.Error(), p, req.Name)
				resp.Err = &s
			} else {
				resp.Ok = true
				resp.Store = ps
			}
		case "check_json":
			ps, errs := file.CheckJSON(strings.NewReader(req.Text), req.Name)
			resp.HasStore = ps != nil
			resp.Store = ps
			resp.Errors = errTexts(errs)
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
    let tmp = TempDirGuard::new();
    let repo = repo_root().canonicalize().unwrap();
    let go_mod = format!(
        "module oracle\ngo 1.26.0\nrequire github.com/teramoby/speedle-plus v0.0.0\nreplace github.com/teramoby/speedle-plus => {}\n",
        repo.display()
    );
    std::fs::write(tmp.0.join("go.mod"), go_mod).unwrap();
    std::fs::write(tmp.0.join("main.go"), ORACLE_GO).unwrap();

    let bin = tmp.0.join("oracle");
    let build = Command::new("go")
        .args(["build", "-mod=mod", "-o"])
        .arg(&bin)
        .arg(".")
        .current_dir(&tmp.0)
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

    let stdout = String::from_utf8(output.stdout).unwrap();
    stdout
        .lines()
        .map(|line| serde_json::from_str::<OracleResp>(line).unwrap())
        .collect()
}

fn normalize_store_ids(mut store: PolicyStore, check_suids: bool) -> PolicyStore {
    let mut seen = HashSet::new();
    for svc in &mut store.services {
        for p in &mut svc.policies {
            if check_suids {
                assert_eq!(p.id.len(), 20, "unexpected policy id {:?}", p.id);
                assert!(seen.insert(p.id.clone()), "duplicate SUID {}", p.id);
            }
            p.id.clear();
        }
        for rp in &mut svc.role_policies {
            if check_suids {
                assert_eq!(rp.id.len(), 20, "unexpected role policy id {:?}", rp.id);
                assert!(seen.insert(rp.id.clone()), "duplicate SUID {}", rp.id);
            }
            rp.id.clear();
        }
    }
    store
}

fn decode_go_store(val: serde_json::Value) -> PolicyStore {
    // Go CheckJSON preserves nil entries inside services/policies/rolePolicies slices;
    // Rust replaces null entries with Default::default() while preserving indices.
    let mut val = val;
    if let Some(services) = val.get_mut("services").and_then(|v| v.as_array_mut()) {
        for svc in services {
            if svc.is_null() {
                *svc = serde_json::json!({});
                continue;
            }
            for key in ["policies", "rolePolicies"] {
                if let Some(items) = svc.get_mut(key).and_then(|v| v.as_array_mut()) {
                    for item in items {
                        if item.is_null() {
                            *item = serde_json::json!({});
                        }
                    }
                }
            }
        }
    }
    serde_json::from_value(val).unwrap()
}

#[test]
fn live_go_vs_rust_differential_suite() {
    let mut reqs: Vec<OracleReq<'_>> = Vec::new();
    enum CheckKind {
        Reserved(String),
        Policy(String),
        RolePolicy(String),
        CheckSpdl(String, String),
        ParseSpdl(String, String),
        CheckJson(String, String),
    }
    let mut kinds: Vec<CheckKind> = Vec::new();

    // 1. Reserved keywords (exact words, mixed case, Unicode long-s, non-reserved neighbors)
    let reserved_words = [
        "grant", "GRANT", "Grant", "deny", "DENY", "Deny", "user", "USER", "User", "group",
        "GROUP", "entity", "ENTITY", "role", "ROLE", "from", "FROM", "on", "ON", "if", "IF",
        "in", "IN", "uſer", "UſER", "users", "roles", "", "inn", "grant ", "expr:role",
        "user1", "role_a",
    ];
    for w in reserved_words {
        kinds.push(CheckKind::Reserved(w.to_owned()));
    }

    // 2. Policy statements (valid & invalid tables, reserved positions, comments/backslashes, expr:)
    let policy_cases = [
        "grant user alice read book",
        "DENY (user alice from corp, group devs), entity bot read,write 'book one' if x > 0",
        "\tgrant\tuser\u{2003}alice\tread\u{3000}book\tif\tx > 0\r\n",
        "grant user alice read 'book#1' if department == 'R#D'",
        r#"grant user "ali'ce" read 'book"one'"#,
        "grant user alice from corp get,put res1, list expr:/docs/.* if a > 1  ",
        "grant user alice read EXPR:/not-expr",
        "grant user alice read expr:^/v1/.* if x in ('user', 'grant')",
        "grant user 'a\\' read 'book#1'",
        r#"grant user "a\b" read "c\d" if s == "x\\y""#,
        "grant user 李 get r if 名字 <=",
        "grant user alice approve /data1 if amount <=",
        "grant user alice read /x if x =~ '['",
        "grant user alice read /x if x === 1",
        "grant user role read /x",
        "grant group USER read /x",
        "grant entity 'grant' read /x",
        r#"grant (user a, role "Deny") read /x"#,
        "grant user a from on read /x",
        "grant user william role manager",
        "grant user a read,From /x",
        "grant user a read entity",
        "grant user a read /x, if /y",
        "grant user a read /x, write 'in'",
        "grant user a read /x if role == 'admin'",
        "grant user a read /x if [user] == 'bob'",
        "grant user a read /x if amount > 1 && Grant(x)",
        r"grant user a read /x if ro\le == 'admin'",
        r"grant user a read /x if user\-name == 'bob'",
        "",
        "  grantuser a get r",
        "grant (user a user b) get r",
        "grant (user a,",
        "grant (user a, ",
        "grant () read r",
        "grant user a,",
        "grant user a from",
        "grant user 'alice read book",
        "grant user '' read book",
        "grant user a get,",
        "grant user a get 'r",
        "grant user a get r,",
        "grant user a get r iff a",
        "grant user a get r)",
        "grant user a get r if",
        "grant user a get r if ",
        "grant user alice read expr:",
        "grant user alice from 'my corp' read /x",
        "grant user alice from role read /x",
        r#"grant user "" read r"#,
        r#"grant user a from "" read r"#,
        "grant user a '' r",
        "grant user a read ''",
        "grant user 李 from 部门 read 文档 if 变量 == 1 && 名字 <=",
        "grant user 李 read 文档 if [role] == 1",
        "grant user a read 'x if y'",
        "grant user a read 'book#1' if s == 'a\\'#b'",
        "grant user a read 'book#1' if s == \"a\\\"#b\"",
        "grant user a read expr:/docs/.* if x in ('user', 'grant')",
        "grant user a read /x if x > 1 && y < 2\r\n",
        "grant user a read /x if (a > 1",
        "grant user a read /x if a b",
        "grant user a read",
        "grant (user a) read /x",
        "grant (user a, ) read /x",
        "grant ()",
    ];
    for c in policy_cases {
        kinds.push(CheckKind::Policy(c.to_owned()));
    }

    // 3. RolePolicy statements
    let role_policy_cases = [
        "grant user alice, group devs role admin, reader on book, expr:^docs/.* if x > 0",
        "grant\tuser\talice admin\ton\tbook\tif\tx > 0",
        "grant user alice admin on 'book#1'",
        "grant entity bot, user a from org ROLE admin, reader, role ops on doc,expr:^a,EXPR:b,expr:c if inGroup(x)",
        "grant user a r1 on res1, expr:",
        "grant user a role 'admin'",
        r#"grant user a role "role""#,
        "grant user a 'role'",
        "grant user a '' on r",
        "grant user a r on ''",
        "grant user a role 'x if y' on 'r#1'",
        "deny role manager employee",
        "grant user william role manager",
        "deny role user manager",
        "grant user a role group",
        "grant user a manager, 'if'",
        "grant user a role role",
        "grant user a manager on user",
        "grant user a manager if [from] > 1",
        "grant user alice manager on /x if (a > 1",
        "grant user a role",
        "grant (user a, group d) admin",
        "grant user a reader on",
        "grant user a reader on 'book",
        "grant user a reader garbage",
        "grant user a reader if",
        "grant user a reader,",
        "grant user a reader iff x > 0",
        "",
    ];
    for c in role_policy_cases {
        kinds.push(CheckKind::RolePolicy(c.to_owned()));
    }

    // 4. Sample / fixture / benchmark / docs SPDL files
    let mut spdl_docs: Vec<(String, String)> = Vec::new();
    for rel in [
        "samples/embedded/expenses/expenses.spdl",
        "pkg/store/file/spdl_test.spdl",
    ] {
        let p = repo_root().join(rel);
        let content = std::fs::read_to_string(&p).unwrap();
        spdl_docs.push((rel.to_owned(), content));
    }
    let scenarios_dir = repo_root().join("benchmarks/private/benchmark-by-llm/scenarios");
    if scenarios_dir.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(&scenarios_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for dir in entries {
            let p = dir.join("speedle.spdl");
            if p.is_file() {
                let name = format!(
                    "scenario_{}.spdl",
                    dir.file_name().unwrap().to_string_lossy()
                );
                spdl_docs.push((name, std::fs::read_to_string(&p).unwrap()));
            }
        }
    }
    spdl_docs.push((
        "readme.spdl".into(),
        "[service.library]\n[policy]\ngrant role librarian read,update book\n[rolepolicy]\ngrant user alice librarian\n".into(),
    ));
    spdl_docs.push((
        "comments_and_merging.spdl".into(),
        r##"[service.app] # svc comment
[policy] # sec comment
grant user 'a\' read 'book#1' # trailing
grant user "a'b" read "book#2" IF x == 'a\' # b' # trailing
[service.]
[rolepolicy]
grant user a reader on 'x#1' if z == "a\"#b" # trailing
[service.app]
deny role admin reader
[policy]
grant user a read doc#comment"##
            .into(),
    ));
    spdl_docs.push((
        "multi_errors.spdl".into(),
        "[service.orders]\n[policy]\nGRANT USER alice read /orders\nGRANT USER alice approve /orders if amount <=\nGRAN USER bob read /orders\n[rolepolicy]\nGRANT USER carol manager on /orders if a b\n[service.hr]\n[policy]\nGRANT ROLE manager read /hr\n".into(),
    ));
    spdl_docs.push((
        "sections.spdl".into(),
        "[policy]\n[rolepolicy]\n[service.a\n[nosuch]\n[]\n]x\n[service.hr]\n  grant user a read hr\n".into(),
    ));
    spdl_docs.push((
        "reopen_service_phase.spdl".into(),
        "[service.a]\n[policy]\ngrant user u1 read r1\n[service.b]\n[rolepolicy]\ngrant user u2 r2\n[service.a]\ngrant user u3 r3\n[service.c]\ngrant user u4 read r4\n".into(),
    ));
    spdl_docs.push((
        "crlf_and_unclosed.spdl".into(),
        "[service.app]\r\n[policy]\r\ngrant user a read 'x if y' # comment\r\ngrant user a read 'book#1' if s == 'a\\' # b' # c\r\ngrant user a read 'unclosed # comment\r\n".into(),
    ));
    // Corpus cases wrapped in SPDL sections
    for (idx, c) in policy_cases.iter().take(15).enumerate() {
        spdl_docs.push((
            format!("corpus_p_{idx}.spdl"),
            format!("[service.app]\n[policy]\n{c}\n"),
        ));
    }
    for (idx, c) in role_policy_cases.iter().take(10).enumerate() {
        spdl_docs.push((
            format!("corpus_rp_{idx}.spdl"),
            format!("[service.app]\n[rolepolicy]\n{c}\n"),
        ));
    }

    for (name, text) in &spdl_docs {
        kinds.push(CheckKind::CheckSpdl(text.clone(), name.clone()));
        kinds.push(CheckKind::ParseSpdl(text.clone(), name.clone()));
    }

    // 5. JSON inputs (valid, semantic errors, syntax errors, unknown fields, type errors, nulls)
    let json_cases = [
        ("valid.json", r#"{"functions":[{"name":"f","funcURL":"url","resultTTL":17,"resultCachable":true}],"Services":[{"name":"orders","metadata":{"x":"y"},"policies":[{"name":"p1","effect":"grant","permissions":[{"resource":"/o","actions":["read"]}],"principals":[["user:alice"]],"condition":"amount <= 5"}],"rolePolicies":[{"effect":"deny","roles":["r"],"principals":["user:bob"]}]}]}"#),
        ("trailing_ws.json", "{\"services\":[]}\n\n"),
        ("null_root.json", "null"),
        ("semantic.json", r#"{"services":[{"name":"orders","policies":[{"name":"p1","effect":"Deny","permissions":[{"resource":"/o","actions":["read"]}]},{"effect":"grant","condition":"amount >"}],"rolePolicies":[{"name":"rp1","effect":"grant"},{"effect":"deny","roles":["r"],"condition":"(a"}]},{"policies":[{"effect":"grant","permissions":[{"resource":"/x"}]}]},null,{"name":"a","policies":[null],"rolePolicies":[null]}]}"#),
        ("empty.json", ""),
        ("eof_brace.json", "{"),
        ("trailing_comma.json", r#"{"services":[{"name":"x",}]}"#),
        ("unknown_field.json", "{\"services\":[{\"name\":\"x\",\n \"policies\":[{\"effect\":\"grant\",\"conditon\":\"a\"}]}]}"),
        ("unknown_field_after_value.json", r#"{"services":[{"name":"conditon","conditon":"a"}]}"#),
        ("case_insensitive_keys.json", r#"{"FUNCTIONS":[{"NAME":"f","FUNCURL":"u","PARAMS":["x"]}],"Services":[{"Name":"s","Policies":[{"Effect":"grant","Permissions":[{"Resource":"/r","Actions":["get"]}]}]}]}"#),
        ("unknown_ctrl.json", "{\"services\":[{\"name\":\"s\",\"\u{0007}\u{0008}\u{000b}\u{000c}\u{0085}\u{e0001}\":1}]}"),
        ("unknown_ctrl_escaped.json", r#"{"services":[{"name":"s","\u0007\u0008\u000b\u000c\u0085\udb40\udc01":1}]}"#),
        ("second_value.json", r#"{"services":[]} {"services":[]}"#),
        ("trailing_garbage.json", "{\"services\":[]}\n garbage"),
        ("bad_key.json", "{x}"),
        ("single_quote_key.json", "{'a':1}"),
        ("missing_comma.json", r#"{"a":1 "b":2}"#),
        ("bad_true.json", r#"{"a":trux}"#),
        ("bad_decimal.json", r#"{"a":1.}"#),
        ("bad_exp.json", r#"{"a":1e}"#),
        ("bad_exp_plus.json", r#"{"a":1E+}"#),
        ("bad_exp_minus.json", r#"{"a":1e-}"#),
        ("bad_leading_zero.json", r#"{"a":01}"#),
        ("bad_escape.json", r#"{"a":"\q"}"#),
        ("bad_unicode_escape.json", r#"{"a":"\u0x00"}"#),
        ("ctrl_in_string.json", "{\"a\":\"x\n\"}"),
        ("trailing_array_comma.json", r#"{"services":[{},]}"#),
        ("type_num_str.json", r#"{"services":[{"name":7}]}"#),
        ("type_str_bool.json", r#"{"functions":[{"resultCachable":"yes"}]}"#),
        ("type_str_int.json", r#"{"functions":[{"resultTTL":"10"}]}"#),
        ("type_float_int.json", r#"{"functions":[{"resultTTL":1.5}]}"#),
        ("type_overflow_int.json", r#"{"functions":[{"resultTTL":99999999999999999999}]}"#),
        ("type_num_map.json", r#"{"services":[{"metadata":123}]}"#),
        ("type_num_slice.json", r#"{"services":[{"policies":123}]}"#),
        ("type_num_strslice.json", r#"{"services":[{"rolePolicies":[{"roles":123}]}]}"#),
        ("type_num_struct.json", r#"{"services":[123]}"#),
        ("type_arr_str.json", r#"{"services":[{"name":[]}]}"#),
        ("type_obj_str.json", r#"{"services":[{"name":{}}]}"#),
        ("type_bool_str.json", r#"{"services":[{"name":true}]}"#),
        ("type_arr_root.json", "[]"),
    ];
    for (name, text) in json_cases {
        kinds.push(CheckKind::CheckJson((*text).to_owned(), (*name).to_owned()));
    }

    for k in &kinds {
        match k {
            CheckKind::Reserved(w) => reqs.push(OracleReq {
                op: "is_reserved",
                text: Some(w),
                name: None,
            }),
            CheckKind::Policy(cmd) => reqs.push(OracleReq {
                op: "parse_policy",
                text: Some(cmd),
                name: None,
            }),
            CheckKind::RolePolicy(cmd) => reqs.push(OracleReq {
                op: "parse_role_policy",
                text: Some(cmd),
                name: None,
            }),
            CheckKind::CheckSpdl(text, name) => reqs.push(OracleReq {
                op: "check_spdl",
                text: Some(text),
                name: Some(name),
            }),
            CheckKind::ParseSpdl(text, name) => reqs.push(OracleReq {
                op: "parse_spdl",
                text: Some(text),
                name: Some(name),
            }),
            CheckKind::CheckJson(text, name) => reqs.push(OracleReq {
                op: "check_json",
                text: Some(text),
                name: Some(name),
            }),
        }
    }

    let resps = run_go_oracle(&reqs);
    assert_eq!(resps.len(), kinds.len());

    let mut mismatches = Vec::new();
    for (kind, resp) in kinds.iter().zip(resps) {
        match kind {
            CheckKind::Reserved(w) => {
                let rust = is_reserved(w);
                if rust != resp.reserved {
                    mismatches.push(format!(
                        "is_reserved({w:?}): rust={rust} go={}",
                        resp.reserved
                    ));
                }
            }
            CheckKind::Policy(cmd) => match parse_policy(cmd) {
                Ok(rust_p) => {
                    if !resp.ok {
                        mismatches.push(format!(
                            "parse_policy({cmd:?}): rust=Ok({rust_p:?}) go=Err({:?})",
                            resp.err
                        ));
                    } else {
                        let go_p: Policy = serde_json::from_value(resp.policy.unwrap()).unwrap();
                        if rust_p != go_p {
                            mismatches.push(format!(
                                "parse_policy({cmd:?}) AST mismatch:\n  rust={rust_p:?}\n  go  ={go_p:?}"
                            ));
                        }
                    }
                }
                Err(rust_e) => {
                    if resp.ok {
                        mismatches.push(format!(
                            "parse_policy({cmd:?}): rust=Err({}) go=Ok({:?})",
                            rust_e.message(),
                            resp.policy
                        ));
                    } else if Some(rust_e.message()) != resp.err.as_deref() {
                        mismatches.push(format!(
                            "parse_policy({cmd:?}) err mismatch:\n  rust={:?}\n  go  ={:?}",
                            rust_e.message(),
                            resp.err
                        ));
                    }
                }
            },
            CheckKind::RolePolicy(cmd) => match parse_role_policy(cmd) {
                Ok(rust_rp) => {
                    if !resp.ok {
                        mismatches.push(format!(
                            "parse_role_policy({cmd:?}): rust=Ok({rust_rp:?}) go=Err({:?})",
                            resp.err
                        ));
                    } else {
                        let go_rp: RolePolicy =
                            serde_json::from_value(resp.role_policy.unwrap()).unwrap();
                        if rust_rp != go_rp {
                            mismatches.push(format!(
                                "parse_role_policy({cmd:?}) AST mismatch:\n  rust={rust_rp:?}\n  go  ={go_rp:?}"
                            ));
                        }
                    }
                }
                Err(rust_e) => {
                    if resp.ok {
                        mismatches.push(format!(
                            "parse_role_policy({cmd:?}): rust=Err({}) go=Ok({:?})",
                            rust_e.message(),
                            resp.role_policy
                        ));
                    } else if Some(rust_e.message()) != resp.err.as_deref() {
                        mismatches.push(format!(
                            "parse_role_policy({cmd:?}) err mismatch:\n  rust={:?}\n  go  ={:?}",
                            rust_e.message(),
                            resp.err
                        ));
                    }
                }
            },
            CheckKind::CheckSpdl(text, name) => {
                let (rust_store, rust_errs) = check_spdl_str(text, name);
                let rust_err_msgs: Vec<String> =
                    rust_errs.into_iter().map(|d| d.message).collect();
                if rust_err_msgs != resp.errors {
                    mismatches.push(format!(
                        "check_spdl({name}): errors mismatch:\n  rust={rust_err_msgs:?}\n  go  ={:?}",
                        resp.errors
                    ));
                }
                let rust_norm = normalize_store_ids(rust_store, true);
                let go_norm = normalize_store_ids(decode_go_store(resp.store.unwrap()), true);
                if rust_norm != go_norm {
                    mismatches.push(format!(
                        "check_spdl({name}): store mismatch:\n  rust={rust_norm:?}\n  go  ={go_norm:?}"
                    ));
                }
            }
            CheckKind::ParseSpdl(text, name) => match parse_spdl_str(text, name) {
                Ok(rust_store) => {
                    if !resp.ok {
                        mismatches.push(format!(
                            "parse_spdl({name}): rust=Ok go=Err({:?})",
                            resp.err
                        ));
                    } else {
                        let rust_norm = normalize_store_ids(rust_store, true);
                        let go_norm =
                            normalize_store_ids(decode_go_store(resp.store.unwrap()), true);
                        if rust_norm != go_norm {
                            mismatches.push(format!(
                                "parse_spdl({name}): store mismatch:\n  rust={rust_norm:?}\n  go  ={go_norm:?}"
                            ));
                        }
                    }
                }
                Err(rust_e) => {
                    if resp.ok {
                        mismatches.push(format!(
                            "parse_spdl({name}): rust=Err({}) go=Ok",
                            rust_e.message()
                        ));
                    } else if Some(rust_e.message()) != resp.err.as_deref() {
                        mismatches.push(format!(
                            "parse_spdl({name}) err mismatch:\n  rust={:?}\n  go  ={:?}",
                            rust_e.message(),
                            resp.err
                        ));
                    }
                }
            },
            CheckKind::CheckJson(text, name) => {
                let (rust_store, rust_errs) = check_json_str(text, name);
                let rust_err_msgs: Vec<String> =
                    rust_errs.into_iter().map(|d| d.message).collect();
                // Go 1.26/1.27 updated encoding/json SyntaxError & UnmarshalTypeError wording
                // (e.g., "PolicyStore.services.0.name", "invalid escape sequence ... in string",
                // "in numeric literal") relative to the Go <=1.25 wording pinned in src/unit.rs.
                let is_go_stdlib_json_wording_diff = matches!(
                    name.as_str(),
                    "unknown_ctrl.json"
                        | "bad_decimal.json"
                        | "bad_exp.json"
                        | "bad_exp_plus.json"
                        | "bad_exp_minus.json"
                        | "bad_leading_zero.json"
                        | "bad_escape.json"
                        | "bad_unicode_escape.json"
                        | "ctrl_in_string.json"
                ) || name.starts_with("type_") && name != "type_arr_root.json";
                if is_go_stdlib_json_wording_diff {
                    assert_eq!(
                        rust_err_msgs.len(),
                        resp.errors.len(),
                        "check_json({name}) err count mismatch"
                    );
                    let rust_prefix = rust_err_msgs[0].split(':').take(2).collect::<Vec<_>>().join(":");
                    let go_prefix = resp.errors[0].split(':').take(2).collect::<Vec<_>>().join(":");
                    assert_eq!(rust_prefix, go_prefix, "check_json({name}) file:line mismatch");
                } else if rust_err_msgs != resp.errors {
                    mismatches.push(format!(
                        "check_json({name}): errors mismatch:\n  rust={rust_err_msgs:?}\n  go  ={:?}",
                        resp.errors
                    ));
                }
                assert_eq!(
                    rust_store.is_some(),
                    resp.has_store,
                    "check_json({name}) has_store mismatch"
                );
                if let Some(rust_s) = rust_store {
                    let go_s = decode_go_store(resp.store.unwrap());
                    if rust_s != go_s {
                        mismatches.push(format!(
                            "check_json({name}): store mismatch:\n  rust={rust_s:?}\n  go  ={go_s:?}"
                        ));
                    }
                }
            }
        }
    }

    assert!(
        mismatches.is_empty(),
        "Go-vs-Rust differential mismatches ({}):\n{}",
        mismatches.len(),
        mismatches.join("\n---\n")
    );
}
