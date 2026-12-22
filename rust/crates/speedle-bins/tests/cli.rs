//! Black-box tests of the four executables: flags, help/version, exit codes,
//! signal shutdown and an end-to-end spctl session against a real PMS.
mod common;

use serde_json::Value;
use std::{
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const SPCTL: &str = env!("CARGO_BIN_EXE_spctl");
const PMS: &str = env!("CARGO_BIN_EXE_speedle-pms");
const ADS: &str = env!("CARGO_BIN_EXE_speedle-ads");
const DISPATCH: &str = env!("CARGO_BIN_EXE_speedle-dispatch");

/// A command with a private HOME and no inherited Speedle settings.
fn cmd(bin: &str, home: &Path) -> Command {
    let mut c = Command::new(bin);
    c.env("HOME", home)
        .env_remove("http_proxy")
        .env_remove("HTTP_PROXY");
    for (k, _) in std::env::vars() {
        if k.starts_with("SPCTL_") || k.starts_with("SPDL_") {
            c.env_remove(k);
        }
    }
    c
}

fn run(bin: &str, home: &Path, args: &[&str]) -> Output {
    cmd(bin, home).args(args).output().unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Server(Child);

impl Server {
    fn start(bin: &str, home: &Path, port: u16, store: &Path) -> Self {
        let child = cmd(bin, home)
            .args([
                "--insecure=true",
                "--store-type",
                "file",
                &format!("--filestore-loc={}", store.display()),
                &format!("--endpoint=127.0.0.1:{port}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(Instant::now() < deadline, "{bin} did not start");
            thread::sleep(Duration::from_millis(50));
        }
        Self(child)
    }

    /// Ask for a graceful shutdown and return the exit status.
    fn terminate(mut self) -> std::process::ExitStatus {
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "server ignored SIGTERM");
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn spctl_help_version_and_usage_errors() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();

    let out = run(SPCTL, h, &["version"]);
    assert!(out.status.success());
    let stdout = text(&out.stdout);
    assert!(stdout.starts_with("spxctl:\n Version:"), "{stdout}");
    assert!(stdout.contains(" Git commit:"));

    for args in [&["--help"][..], &[], &["create", "--help"]] {
        let out = run(SPCTL, h, args);
        assert!(out.status.success(), "{args:?}");
        let all = text(&out.stdout) + &text(&out.stderr);
        assert!(all.contains("Usage: spctl"), "{args:?}: {all}");
    }
    let out = run(SPCTL, h, &["--help"]);
    assert!(text(&out.stdout).contains("A command line interface for speedle"));

    let out = run(SPCTL, h, &["bogus"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).starts_with("unknown command for \"spctl\"\n"));

    // Other parse errors fail without the unknown-command banner
    let out = run(SPCTL, h, &["--timeout=soon", "config", "--list"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("invalid duration"), "{stderr}");
    assert!(!stderr.contains("unknown command"));

    // `version` with arguments goes through the subcommand
    let out = run(SPCTL, h, &["version", "x"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(text(&out.stdout), "Usage: spctl version\n");

    // Usage help from a subcommand is a failure
    let out = run(SPCTL, h, &["get"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stdout).contains("Usage:"));
}

#[test]
fn spctl_config_uses_home_files_and_environment() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let out = run(SPCTL, h, &["config", "pms-endpoint", "http://file/"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let out = cmd(SPCTL, h)
        .args(["config", "token", "--stdin"])
        .stdin(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.take().unwrap().write_all(b"from-stdin\n")?;
            c.wait_with_output()
        })
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));

    let out = cmd(SPCTL, h)
        .args(["config", "--list"])
        .env("SPCTL_TIMEOUT", "1m")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        text(&out.stdout),
        "cacert = \ncert = \nkey = \npms-endpoint = http://file/\nskipverify = false\ntimeout = 1m0s\ntoken = ********\n"
    );

    let out = run(SPCTL, h, &["config", "bad=key", "v"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stdout),
        "Failed to set config, invalid configuration entry\n"
    );
}

#[test]
fn spctl_reports_request_errors_on_stderr() {
    let home = tempfile::tempdir().unwrap();
    let port = free_port();
    let out = cmd(SPCTL, home.path())
        .args(["get", "service", "--all", "--timeout=2s"])
        .env("SPCTL_PMS_ENDPOINT", format!("http://127.0.0.1:{port}/"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(!text(&out.stderr).trim().is_empty());

    // A token is never sent in clear text to a remote host
    let out = cmd(SPCTL, home.path())
        .args([
            "--token=t",
            "--pms-endpoint=http://192.0.2.1/",
            "get",
            "service",
            "-a",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("refusing to send an API token"));
}

#[test]
fn spctl_honours_http_proxy_without_a_token() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mock = rt.block_on(common::serve(|_| common::reply(200, "[]")));
    let proxy = mock.url.trim_end_matches("/policy-mgmt/v1/").to_string();
    let home = tempfile::tempdir().unwrap();
    let out = cmd(SPCTL, home.path())
        .args(["get", "service", "--all"])
        .env("SPCTL_PMS_ENDPOINT", "http://pms.invalid/policy-mgmt/v1/")
        .env("http_proxy", &proxy)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "[]\n");
    let reqs = mock.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].target, "http://pms.invalid/policy-mgmt/v1/service");
    drop(rt);
}

#[test]
fn server_help_version_and_flag_errors() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    for (bin, name) in [(PMS, "speedle-pms"), (ADS, "speedle-ads")] {
        for args in [&["--help"][..], &["-h"], &["--help=true"]] {
            let out = run(bin, h, args);
            assert!(out.status.success(), "{name} {args:?}");
            assert!(text(&out.stderr).starts_with(&format!("Usage: {name} [flags]")));
        }
        for args in [&["version"][..], &["--version"]] {
            let out = run(bin, h, args);
            assert!(out.status.success(), "{name} {args:?}");
            assert!(text(&out.stdout).starts_with(&format!("{name}:\n Version:")));
        }
        // Parse errors exit 2
        for args in [
            &["--bogus"][..],
            &["--insecure"],
            &["--help=nope"],
            &["extra"],
        ] {
            let out = run(bin, h, args);
            assert_eq!(out.status.code(), Some(2), "{name} {args:?}");
        }
        // Validation errors exit 1 and print help
        let out = run(bin, h, &[]);
        assert_eq!(out.status.code(), Some(1), "{name}");
        let stderr = text(&out.stderr);
        assert!(stderr.contains("key, cert"), "{stderr}");
        assert!(stderr.contains(&format!("Usage: {name} [flags]")));
        let out = cmd(bin, h)
            .env("SPDL_ENABLE_AUTHZ", "perhaps")
            .args(["--insecure=true"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{name}: {}", text(&out.stderr));
        // Startup errors are returned from main
        let out = run(bin, h, &["--insecure=true", "--store-type=nosuch"]);
        assert_eq!(out.status.code(), Some(1), "{name}");
        assert!(
            text(&out.stderr).starts_with("Error: "),
            "{}",
            text(&out.stderr)
        );
    }
}

#[test]
fn dispatcher_binary() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let out = run(DISPATCH, h, &[]);
    assert!(out.status.success());
    assert_eq!(text(&out.stdout), "speedle-pms\nspeedle-ads\nspctl\n");
    let out = run(DISPATCH, h, &["bash", "-c", "true"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).starts_with("unknown command: bash\n"));
    // Outside the container image the absolute target does not exist
    if !Path::new("/spctl").exists() {
        let out = run(DISPATCH, h, &["spctl", "version"]);
        assert_eq!(out.status.code(), Some(127));
        assert!(text(&out.stderr).starts_with("exec /spctl: "));
    }
}

fn spctl_ok(home: &Path, endpoint: &str, args: &[&str]) -> String {
    let out = cmd(SPCTL, home)
        .env("SPCTL_PMS_ENDPOINT", endpoint)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}{}",
        text(&out.stdout),
        text(&out.stderr)
    );
    text(&out.stdout)
}

fn created(out: &str) -> Value {
    let (_, body) = out.split_once('\n').unwrap();
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {out}"))
}

#[test]
fn spctl_end_to_end_against_speedle_pms_and_ads_shutdown() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let store = h.join("store.json");
    let port = free_port();
    let pms = Server::start(PMS, h, port, &store);
    let ep = format!("http://127.0.0.1:{port}/policy-mgmt/v1/");

    // Services
    let out = spctl_ok(h, &ep, &["create", "service", "books"]);
    assert!(out.starts_with("service created\n"), "{out}");
    let json = h.join("films.json");
    std::fs::write(&json, r#"{"name":"films","type":"application"}"#).unwrap();
    spctl_ok(
        h,
        &ep,
        &["create", "service", "--json-file", json.to_str().unwrap()],
    );
    let list: Value =
        serde_json::from_str(&spctl_ok(h, &ep, &["get", "service", "--all"])).unwrap();
    let mut names: Vec<_> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    assert_eq!(names, ["books", "films"]);
    let one: Value = serde_json::from_str(&spctl_ok(h, &ep, &["get", "service", "books"])).unwrap();
    assert_eq!(one["name"], "books");

    // Policies and role policies
    let policy = created(&spctl_ok(
        h,
        &ep,
        &[
            "create",
            "policy",
            "p1",
            "--service-name=books",
            "-c",
            "grant user alice read,write /book/*",
        ],
    ));
    let pid = policy["id"].as_str().unwrap().to_string();
    let role = created(&spctl_ok(
        h,
        &ep,
        &[
            "create",
            "rolepolicy",
            "r1",
            "-s",
            "books",
            "-c",
            "grant user bob reader on /book",
        ],
    ));
    let rid = role["id"].as_str().unwrap().to_string();
    let got: Value = serde_json::from_str(&spctl_ok(
        h,
        &ep,
        &["get", "policy", &pid, "--service-name=books"],
    ))
    .unwrap();
    assert_eq!(got["name"], "p1");
    assert_eq!(got["permissions"][0]["resource"], "/book/*");
    let all: Value = serde_json::from_str(&spctl_ok(
        h,
        &ep,
        &["get", "rolepolicy", "--all", "--service-name=books"],
    ))
    .unwrap();
    assert_eq!(all[0]["id"], rid.as_str());

    // Errors from the server exit 1
    let out = cmd(SPCTL, h)
        .env("SPCTL_PMS_ENDPOINT", &ep)
        .args(["get", "service", "missing"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(!text(&out.stderr).is_empty());
    let out = cmd(SPCTL, h)
        .env("SPCTL_PMS_ENDPOINT", &ep)
        .args(["create", "service", "books"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));

    // Deletes
    assert_eq!(
        spctl_ok(h, &ep, &["delete", "policy", &pid, "--service-name=books"]),
        format!("policy {pid} deleted.\n")
    );
    spctl_ok(
        h,
        &ep,
        &["delete", "rolepolicy", "--all", "--service-name=books"],
    );
    spctl_ok(h, &ep, &["delete", "service", "films"]);
    let rest: Value = serde_json::from_str(&spctl_ok(h, &ep, &["get", "service", "-a"])).unwrap();
    assert_eq!(rest.as_array().unwrap().len(), 1);
    assert!(rest[0].get("policies").is_none());
    spctl_ok(h, &ep, &["delete", "service", "--all"]);
    assert_eq!(spctl_ok(h, &ep, &["get", "service", "-a"]).trim(), "[]");

    assert!(pms.terminate().success());

    // ADS starts on the same store and also stops on SIGTERM
    let ads = Server::start(ADS, h, free_port(), &store);
    assert!(ads.terminate().success());
}
