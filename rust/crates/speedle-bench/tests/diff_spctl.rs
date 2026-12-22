//! Differential test: `spctl` CLI behavior.
//!
//! One command script runs for four client/server pairings, each against a
//! fresh file-store `speedle-pms`:
//!
//! | pairing          | client     | server         |
//! |------------------|------------|----------------|
//! | reference        | Go spctl   | Go speedle-pms |
//! | rust             | Rust spctl | Rust speedle-pms |
//! | rust-cli/go-pms  | Rust spctl | Go speedle-pms |
//! | go-cli/rust-pms  | Go spctl   | Rust speedle-pms |
//!
//! Exit status and stdout (generated IDs and `createtime` replaced) must match
//! the reference byte for byte. The one documented exception (KD-4) is Go's
//! HTML escaping of `<`, `>`, `&` in JSON written by the Go PMS.
//! Offline `spctl check` commands are compared too. `HOME` points at a temp
//! dir so no user config is read or written.

mod common;

use speedle_bench::diff::{finish_all, json_docs, scrub_text, unescape_html, IdMap, Tally};
use speedle_bench::harness::{cargo_build_bins, run, Server, GO_PMS, GO_SPCTL};
use std::path::{Path, PathBuf};
use std::process::Command;

struct Files {
    policy_json: PathBuf,
    rolepolicy_json: PathBuf,
    service_json: PathBuf,
    service_spdl: PathBuf,
    fixture_spdl: PathBuf,
    bad_spdl: PathBuf,
}

fn files(dir: &Path) -> Files {
    let w = |name: &str, body: &str| {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p
    };
    Files {
        policy_json: w(
            "policy.json",
            r#"{"name":"fromjson","effect":"deny","permissions":[{"resource":"/secret","actions":["read"]}],"principals":[["user:eve"]]}"#,
        ),
        rolepolicy_json: w("rolepolicy.json", r#"{"name":"rpjson","effect":"grant","roles":["auditor"],"principals":["group:audit"]}"#),
        service_json: w(
            "service.json",
            r#"{"name":"svcjson","type":"application","policies":[{"name":"x","effect":"grant","permissions":[{"resource":"/r","actions":["get"]}],"principals":[["user:u"]]}]}"#,
        ),
        service_spdl: w("svc.spdl", "[policy]\ngrant user ann read /docs\n[rolepolicy]\ngrant user ann reader\n"),
        fixture_spdl: Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/eval_store.spdl"),
        bad_spdl: w("bad.spdl", "[service.s]\n[policy]\ngrant user\n"),
    }
}

/// The command script. `{idN}` is the N-th ID seen in that run's stdout.
fn script(f: &Files) -> Vec<Vec<String>> {
    let p = |s: &Path| s.to_str().unwrap().to_owned();
    let cmds: Vec<Vec<String>> = vec![
        vec!["get", "service", "--all"].into_iter().map(String::from).collect(),
        "create service svc1".split(' ').map(String::from).collect(),
        "create service svc1".split(' ').map(String::from).collect(),
        "create service k8s --service-type k8s-cluster".split(' ').map(String::from).collect(),
        vec!["create".into(), "service".into(), "--json-file".into(), p(&f.service_json)],
        vec!["create".into(), "service".into(), "svcpdl".into(), "--pdl-file".into(), p(&f.service_spdl)],
        "get service svc1".split(' ').map(String::from).collect(),
        "get service svcpdl".split(' ').map(String::from).collect(),
        "get service missing".split(' ').map(String::from).collect(),
        "get service --all".split(' ').map(String::from).collect(),
        vec!["create", "policy", "p1", "--service-name", "svc1", "--pdl-command", "grant user alice read,write /books"]
            .into_iter()
            .map(String::from)
            .collect(),
        vec!["create", "policy", "p2", "--service-name", "svc1", "--pdl-command", "grant group devs read /code if level > 2"]
            .into_iter()
            .map(String::from)
            .collect(),
        vec!["create", "policy", "bad", "--service-name", "svc1", "--pdl-command", "grant x"].into_iter().map(String::from).collect(),
        vec!["create".into(), "policy".into(), "--service-name".into(), "svc1".into(), "--json-file".into(), p(&f.policy_json)],
        vec!["create", "rolepolicy", "rp1", "--service-name", "svc1", "--pdl-command", "grant user alice reader on /books"]
            .into_iter()
            .map(String::from)
            .collect(),
        vec!["create".into(), "rolepolicy".into(), "--service-name".into(), "svc1".into(), "--json-file".into(), p(&f.rolepolicy_json)],
        "get policy --service-name svc1 --all".split(' ').map(String::from).collect(),
        "get policy {id1} --service-name svc1".split(' ').map(String::from).collect(),
        "get policy nope --service-name svc1".split(' ').map(String::from).collect(),
        "get rolepolicy --service-name svc1 --all".split(' ').map(String::from).collect(),
        "create function f1 --func-url http://127.0.0.1:1/f --cachable --cache-ttl 30".split(' ').map(String::from).collect(),
        "get function --all".split(' ').map(String::from).collect(),
        "get function f1".split(' ').map(String::from).collect(),
        "delete function f1".split(' ').map(String::from).collect(),
        "delete policy {id1} --service-name svc1".split(' ').map(String::from).collect(),
        "delete policy {id1} --service-name svc1".split(' ').map(String::from).collect(),
        "delete rolepolicy --service-name svc1 --all".split(' ').map(String::from).collect(),
        "get rolepolicy --service-name svc1 --all".split(' ').map(String::from).collect(),
        "delete service svc1".split(' ').map(String::from).collect(),
        "delete service svc1".split(' ').map(String::from).collect(),
        "delete service --all".split(' ').map(String::from).collect(),
        "get service --all".split(' ').map(String::from).collect(),
    ];
    cmds
}

/// Offline commands that need no server.
fn offline(f: &Files) -> Vec<Vec<String>> {
    let p = |s: &Path| s.to_str().unwrap().to_owned();
    vec![
        vec!["check".into(), "policy".into(), "grant user a read /x if b > 1".into()],
        vec!["check".into(), "policy".into(), "grant x".into()],
        vec!["check".into(), "rolepolicy".into(), "grant user a manager on /x".into()],
        vec!["check".into(), "rolepolicy".into(), "grant user a role".into()],
        vec!["check".into(), "-f".into(), p(&f.fixture_spdl)],
        vec!["check".into(), "-f".into(), p(&f.bad_spdl)],
    ]
}

/// (exit code, normalized stdout)
type Obs = (Option<i32>, String);

fn spctl(bin: &Path, home: &Path, endpoint: Option<&str>, args: &[String]) -> std::process::Output {
    let mut cmd = Command::new(bin);
    cmd.env("HOME", home).env_remove("SPCTL_TOKEN").env_remove("SPCTL_PMS_ENDPOINT");
    if let Some(ep) = endpoint {
        cmd.arg("--pms-endpoint").arg(ep);
    }
    run(cmd.args(args)).expect("spctl")
}

fn run_script(bin: &Path, home: &Path, endpoint: &str, cmds: &[Vec<String>]) -> Vec<Obs> {
    let mut ids = IdMap::default();
    cmds.iter()
        .map(|args| {
            let args: Vec<String> = args
                .iter()
                .map(|a| match a.strip_prefix("{id").and_then(|r| r.strip_suffix('}')) {
                    Some(n) => ids.nth(n.parse().unwrap()).unwrap_or("unknown-id").to_owned(),
                    None => a.clone(),
                })
                .collect();
            let out = spctl(bin, home, Some(endpoint), &args);
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            // spctl prints one or more JSON documents; learn IDs from each.
            for doc in json_docs(&stdout) {
                ids.learn(&doc);
            }
            (out.status.code(), scrub_text(&ids.apply(&stdout)))
        })
        .collect()
}

#[test]
fn spctl_cli_matches_go() {
    let go = common::GoBins::build(&[GO_PMS, GO_SPCTL]);
    let rust_bins = cargo_build_bins().expect("build rust bins");
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let f = files(dir.path());
    let cmds = script(&f);
    let (go_cli, rust_cli) = (go.bin("spctl"), rust_bins.join("spctl"));
    let (go_pms, rust_pms) = (go.bin("speedle-pms"), rust_bins.join("speedle-pms"));

    let pairing = |name: &str, cli: &Path, pms: &Path| -> Vec<Obs> {
        let store = dir.path().join(format!("{name}.json"));
        std::fs::write(&store, "{}").unwrap();
        let args = ["--insecure=true", "--store-type", "file", "--filestore-loc", store.to_str().unwrap()];
        let srv = Server::start(name, pms, &args, &dir.path().join(format!("{name}.log"))).expect("pms");
        run_script(cli, &home, &srv.url("/policy-mgmt/v1/"), &cmds)
    };
    let reference = pairing("go-go", &go_cli, &go_pms);
    let label = |i: usize| cmds[i].join(" ");
    let mut tallies = Vec::new();

    for (area, cli, pms) in [
        ("spctl-rust-cli-rust-pms", &rust_cli, &rust_pms),
        ("spctl-rust-cli-go-pms", &rust_cli, &go_pms),
        ("spctl-go-cli-rust-pms", &go_cli, &rust_pms),
    ] {
        let obs = pairing(area, cli, pms);
        let mut tally = Tally::new(area);
        for (i, (g, r)) in reference.iter().zip(&obs).enumerate() {
            tally.check_or_known(&format!("spctl {}", label(i)), g, r, || {
                (g.0 == r.0 && unescape_html(&g.1) == unescape_html(&r.1)).then(|| {
                    "KD-4 Rust PMS writes `>` where Go encoding/json writes `\\u003e` (same JSON value)".to_owned()
                })
            });
        }
        tallies.push(tally);
    }

    let mut tally = Tally::new("spctl-offline");
    for args in offline(&f) {
        let o = |bin: &Path| -> Obs {
            let out = spctl(bin, &home, None, &args);
            let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            (out.status.code(), text.replace(dir.path().to_str().unwrap(), "<tmp>"))
        };
        tally.check(&format!("spctl {}", args.join(" ")), &o(&go_cli), &o(&rust_cli));
    }
    tallies.push(tally);
    finish_all(tallies);
}
