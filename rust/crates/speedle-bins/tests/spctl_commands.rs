//! spctl subcommands executed in-process against a scripted PMS: create, get,
//! delete, discover, check, config and version, including output formats and
//! error handling.
mod common;

use common::{reply, serve, spctl, spctl_stdin, Mock};
use serde_json::{json, Value};
use speedle_bins::spctl::commands::{pretty, run_check};
use std::{
    fs,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

fn home() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

/// A PMS that answers like the real one for a fixed data set.
async fn pms() -> Mock {
    serve(|r| {
        let path = r
            .target
            .strip_prefix("/policy-mgmt/v1/")
            .unwrap_or(&r.target)
            .split('?')
            .next()
            .unwrap()
            .to_string();
        match (r.method.as_str(), path.as_str()) {
            ("POST", p) if p.starts_with('/') => reply(404, ""),
            ("POST", p) => reply(201, &format!("{{\"created\":\"{p}\"}}")),
            ("DELETE", "service/broken") => reply(500, ""),
            ("DELETE", _) => reply(204, ""),
            ("GET", "service") => reply(
                200,
                r#"[{"name":"books","type":"application","policies":[{"id":"p1","name":"p","effect":"grant"}]},{"name":"films"}]"#,
            ),
            ("GET", "service/books") => reply(200, r#"{"name":"books","type":"application"}"#),
            ("GET", "service/films") => reply(200, r#"{"name":"films","type":"k8s"}"#),
            ("GET", "service/garbled") => reply(200, "not json"),
            ("GET", "function") => reply(200, "null"),
            ("GET", "function/f") => reply(200, r#"{"name":"f","funcURL":"https://f"}"#),
            ("GET", "service/books/policy") => reply(200, r#"[{"z":1,"a":"<b>"}]"#),
            ("GET", "service/books/policy/p1") => reply(200, r#"{"id":"p1","effect":"grant"}"#),
            ("GET", "service/books/role-policy/r1") => reply(200, r#"{"id":"r1","roles":["x"]}"#),
            _ => reply(404, r#"{"error":""}"#),
        }
    })
    .await
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("{e}: {text}"))
}

#[tokio::test]
async fn create_service_policy_rolepolicy_function() {
    let mock = pms().await;
    let h = home();
    let (r, out) = spctl(&mock.url, h.path(), &["create", "service", "books"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "service created\n{\"created\":\"service\"}\n");

    let (r, out) = spctl(
        &mock.url,
        h.path(),
        &["create", "service", "k", "--service-type=k8s"],
    )
    .await;
    assert_eq!(r.unwrap(), 0, "{out}");

    let (r, out) = spctl(
        &mock.url,
        h.path(),
        &[
            "create",
            "policy",
            "p1",
            "--service-name=books",
            "-c",
            "grant user alice read /book",
        ],
    )
    .await;
    assert_eq!(r.unwrap(), 0);
    assert!(out.starts_with("policy created\n"), "{out}");

    // Uppercase kinds are accepted and echoed as typed
    let (r, out) = spctl(
        &mock.url,
        h.path(),
        &[
            "create",
            "RolePolicy",
            "-s",
            "books",
            "-c",
            "deny user bob writer",
        ],
    )
    .await;
    assert_eq!(r.unwrap(), 0);
    assert!(out.starts_with("RolePolicy created\n"), "{out}");

    let (r, _) = spctl(
        &mock.url,
        h.path(),
        &[
            "create",
            "function",
            "f",
            "--func-url=https://f",
            "--cachable",
            "--cache-ttl=-1",
        ],
    )
    .await;
    assert_eq!(r.unwrap(), 0);

    let reqs = mock.requests();
    let targets: Vec<_> = reqs.iter().map(|r| r.target.as_str()).collect();
    assert_eq!(
        targets,
        [
            "/policy-mgmt/v1/service",
            "/policy-mgmt/v1/service",
            "/policy-mgmt/v1/service/books/policy",
            "/policy-mgmt/v1/service/books/role-policy",
            "/policy-mgmt/v1/function",
        ]
    );
    assert_eq!(
        json_of(std::str::from_utf8(&reqs[1].body).unwrap()),
        json!({"name":"k","type":"k8s"})
    );
    let policy = json_of(std::str::from_utf8(&reqs[2].body).unwrap());
    assert_eq!(policy["name"], "p1");
    assert_eq!(policy["effect"], "grant");
    assert_eq!(policy["principals"], json!([["user:alice"]]));
    let role = json_of(std::str::from_utf8(&reqs[3].body).unwrap());
    assert_eq!(role["name"], "");
    assert_eq!(role["effect"], "deny");
    assert_eq!(
        json_of(std::str::from_utf8(&reqs[4].body).unwrap()),
        json!({"name":"f","funcURL":"https://f","resultCachable":true,"resultTTL":-1})
    );
}

#[tokio::test]
async fn create_from_json_and_spdl_files() {
    let mock = pms().await;
    let h = home();
    let json_file = h.path().join("svc.json");
    fs::write(&json_file, r#"{"name":"from-file"}"#).unwrap();
    let jf = json_file.to_str().unwrap();
    for args in [
        vec!["create", "service", "--json-file", jf],
        vec!["create", "function", "-f", jf],
        vec!["create", "policy", "-s", "books", "-f", jf],
        vec!["create", "rolepolicy", "-s", "books", "-f", jf],
    ] {
        let (r, out) = spctl(&mock.url, h.path(), &args).await;
        assert_eq!(r.unwrap(), 0, "{args:?}: {out}");
    }
    assert!(mock
        .requests()
        .iter()
        .all(|r| r.body == br#"{"name":"from-file"}"#));

    // Missing JSON file
    let missing = h.path().join("missing.json");
    let (r, _) = spctl(
        &mock.url,
        h.path(),
        &["create", "service", "-f", missing.to_str().unwrap()],
    )
    .await;
    let e = r.unwrap_err().to_string();
    assert!(
        e.ends_with("missing.json: no such file or directory"),
        "{e}"
    );

    // SPDL: a named service and the whole store, with JSON escaping
    let spdl = h.path().join("s.spdl");
    fs::write(
        &spdl,
        "[service.books]\n[policy]\ngrant user alice read /a&b<c>\n",
    )
    .unwrap();
    let sf = spdl.to_str().unwrap();
    let before = mock.requests().len();
    let (r, _) = spctl(
        &mock.url,
        h.path(),
        &["create", "service", "books", "-l", sf],
    )
    .await;
    assert_eq!(r.unwrap(), 0);
    let (r, _) = spctl(
        &mock.url,
        h.path(),
        &["create", "service", "--pdl-file", sf],
    )
    .await;
    assert_eq!(r.unwrap(), 0);
    let reqs = mock.requests();
    let one = std::str::from_utf8(&reqs[before].body).unwrap();
    assert!(one.contains(r"/a\u0026b\u003cc\u003e"), "{one}");
    assert_eq!(json_of(one)["name"], "books");
    let all = json_of(std::str::from_utf8(&reqs[before + 1].body).unwrap());
    assert_eq!(all[0]["name"], "books");

    // A service that is not in the SPDL file
    let (r, _) = spctl(
        &mock.url,
        h.path(),
        &["create", "service", "nope", "-l", sf],
    )
    .await;
    assert!(r.is_err());
}

#[tokio::test]
async fn create_usage_and_errors() {
    let mock = pms().await;
    let h = home();
    for args in [
        vec!["create"],
        vec!["create", "widget", "x"],
        vec!["create", "policy", "p"],            // no --service-name
        vec!["create", "service"],                // no name, no file
        vec!["create", "service", ""],            // empty name
        vec!["create", "service", "a", "-t", ""], // empty type
        vec!["create", "service", "a", "b"],      // too many names
        vec!["create", "function"],               // no name
        vec!["create", "rolepolicy", "-s", "x"],  // no command or file
    ] {
        let (r, out) = spctl(&mock.url, h.path(), &args).await;
        assert_eq!(r.unwrap(), 1, "{args:?}");
        assert!(out.contains("Usage"), "{args:?}: {out}");
    }
    // Invalid PDL is reported before any request
    let (r, _) = spctl(
        &mock.url,
        h.path(),
        &["create", "policy", "-s", "x", "-c", "grant nobody"],
    )
    .await;
    assert!(r.is_err());
    let (r, _) = spctl(
        &mock.url,
        h.path(),
        &["create", "rolepolicy", "-s", "x", "-c", "grant"],
    )
    .await;
    assert!(r.is_err());
    // The client refuses a token over plain HTTP to a remote host
    let (r, _) = spctl(
        "http://192.0.2.1/policy-mgmt/v1/",
        h.path(),
        &["--token=t", "create", "service", "a"],
    )
    .await;
    assert!(r.unwrap_err().to_string().contains("non-loopback"));
    // Server rejection propagates
    let (r, _) = spctl(
        &mock.url.replace("/policy-mgmt/v1/", "/missing/"),
        h.path(),
        &["create", "service", "a"],
    )
    .await;
    assert_eq!(r.unwrap_err().to_string(), "404 Not Found");
    assert!(mock.requests().len() == 1);
}

#[tokio::test]
async fn get_and_list_output_formats() {
    let mock = pms().await;
    let h = home();
    let (r, out) = spctl(&mock.url, h.path(), &["get", "service", "--all"]).await;
    assert_eq!(r.unwrap(), 0);
    assert!(
        out.starts_with("[\n    {\n        \"name\": \"books\",\n"),
        "{out}"
    );
    assert_eq!(json_of(&out)[1]["name"], "films");

    let (r, out) = spctl(&mock.url, h.path(), &["get", "service", "books", "films"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(
        out,
        "{\n    \"name\": \"books\",\n    \"type\": \"application\"\n}\n{\n    \"name\": \"films\",\n    \"type\": \"k8s\"\n}\n\n"
    );

    // Undecodable bodies are skipped silently
    let (r, out) = spctl(&mock.url, h.path(), &["get", "service", "garbled"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "\n");

    let (r, out) = spctl(&mock.url, h.path(), &["get", "function", "-a"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "null\n");
    let (r, out) = spctl(&mock.url, h.path(), &["get", "Function", "f"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(json_of(&out)["funcURL"], "https://f");

    // Policies are decoded generically, so keys sort and HTML is escaped
    let (r, out) = spctl(
        &mock.url,
        h.path(),
        &["get", "policy", "--all", "--service-name=books"],
    )
    .await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(
        out,
        "[\n    {\n        \"a\": \"\\u003cb\\u003e\",\n        \"z\": 1\n    }\n]\n"
    );
    let (r, out) = spctl(
        &mock.url,
        h.path(),
        &["get", "policy", "p1", "--service-name=books"],
    )
    .await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(json_of(&out)["id"], "p1");
    let (r, out) = spctl(
        &mock.url,
        h.path(),
        &["get", "rolepolicy", "r1", "--service-name=books"],
    )
    .await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(json_of(&out)["roles"][0], "x");

    // Not found
    let (r, _) = spctl(&mock.url, h.path(), &["get", "service", "missing"]).await;
    assert_eq!(r.unwrap_err().to_string(), "service missing not found");
}

#[tokio::test]
async fn get_and_delete_usage() {
    let mock = pms().await;
    let h = home();
    for cmd in ["get", "delete"] {
        for args in [
            vec![cmd],
            vec![cmd, "unknown", "x"],
            vec![cmd, "service"],
            vec![cmd, "policy", "--all"],
            vec![cmd, "rolepolicy", "r"],
        ] {
            let (r, out) = spctl(&mock.url, h.path(), &args).await;
            assert_eq!(r.unwrap(), 1, "{args:?}");
            assert!(out.contains("Usage"), "{args:?}: {out}");
        }
    }
    assert!(mock.requests().is_empty());
    let (r, _) = spctl("http://h", h.path(), &["--token=t", "get", "service", "-a"]).await;
    assert!(r.is_err());
}

#[tokio::test]
async fn delete_by_name_and_all() {
    let mock = pms().await;
    let h = home();
    let (r, out) = spctl(&mock.url, h.path(), &["delete", "service", "a", "b"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "service a b deleted.\n");
    let (r, out) = spctl(&mock.url, h.path(), &["delete", "function", "--all"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "function deleted.\n");
    let (r, _) = spctl(
        &mock.url,
        h.path(),
        &["delete", "policy", "--all=true", "--service-name", "books"],
    )
    .await;
    assert_eq!(r.unwrap(), 0);
    let (r, _) = spctl(
        &mock.url,
        h.path(),
        &["delete", "rolepolicy", "r1", "--service-name", "books"],
    )
    .await;
    assert_eq!(r.unwrap(), 0);
    let (r, _) = spctl(&mock.url, h.path(), &["delete", "service", "broken"]).await;
    assert_eq!(r.unwrap_err().to_string(), "500 Internal Server Error");
    let targets: Vec<_> = mock
        .requests()
        .into_iter()
        .map(|r| format!("{} {}", r.method, r.target))
        .collect();
    assert_eq!(
        targets,
        [
            "DELETE /policy-mgmt/v1/service/a",
            "DELETE /policy-mgmt/v1/service/b",
            "DELETE /policy-mgmt/v1/function",
            "DELETE /policy-mgmt/v1/service/books/policy",
            "DELETE /policy-mgmt/v1/service/books/role-policy/r1",
            "DELETE /policy-mgmt/v1/service/broken",
        ]
    );
}

#[tokio::test]
async fn discover_reset_policy_and_requests() {
    let mock = serve(|r| {
        let t = r.target.as_str();
        match (r.method.as_str(), t) {
            ("DELETE", _) => reply(204, ""),
            (_, t) if t.contains("discover-policy/empty") => reply(200, r#"{"services":null}"#),
            (_, t) if t.contains("discover-policy/bad") => reply(200, "{"),
            (_, t) if t.contains("discover-policy/fail") => reply(500, ""),
            (_, t) if t.contains("discover-policy/") => reply(
                200,
                r#"{"services":[{"name":"books","policies":[{"name":"p"}]}]}"#,
            ),
            (_, t) if t.contains("discover-request/bad") => reply(200, "nope"),
            (_, t) if t.contains("discover-request") => reply(
                200,
                r#"{"requests":[{"serviceName":"books","resource":"/r","action":"read"}],"revision":3}"#,
            ),
            _ => reply(404, ""),
        }
    })
    .await;
    let h = home();
    let run = |args: Vec<&'static str>| {
        let url = mock.url.clone();
        let path = h.path().to_path_buf();
        async move { spctl(&url, &path, &args).await }
    };

    let (r, out) = run(vec!["discover", "reset"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "All requests are deleted.\n");
    let (r, out) = run(vec!["discover", "RESET", "-s", "books"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "Requests for service(books) are deleted.\n");

    let (r, out) = run(vec!["discover", "policy"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "pls specify service name by --service-name=NAME\n");
    let (r, out) = run(vec![
        "discover",
        "policy",
        "--service-name=books",
        "--principal-type=user",
        "--principal-name=alice",
        "--principal-IDD=idp",
    ])
    .await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(json_of(&out)["name"], "books");
    let (r, out) = run(vec!["discover", "policy", "-s", "empty"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "no policy discovered for the service\n");
    let (r, out) = run(vec!["discover", "policy", "-s", "bad"]).await;
    assert!(r.is_err());
    assert!(out.starts_with("fail to unmarshal response, "), "{out}");
    let (r, out) = run(vec!["discover", "policy", "-s", "fail"]).await;
    assert!(r.is_err());
    assert_eq!(out, "fail to discover policy, 500 Internal Server Error\n");

    let (r, out) = run(vec!["discover", "request"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(json_of(&out)[0]["resource"], "/r");
    let (r, _) = run(vec!["discover", "request", "-s", "bad"]).await;
    assert!(r.is_err());
    let (r, out) = run(vec!["discover", "request", "--last", "-s", "books"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(json_of(&out)["action"], "read");
    let (r, out) = run(vec!["discover", "request", "-l", "-s", "bad"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "");

    for args in [
        vec!["discover"],
        vec!["discover", "a", "b"],
        vec!["discover", "other"],
    ] {
        let (r, out) = run(args).await;
        assert_eq!(r.unwrap(), 1);
        assert!(out.contains("Usage"));
    }

    let queries: Vec<_> = mock.requests().into_iter().map(|r| r.target).collect();
    assert!(queries.contains(&"/policy-mgmt/v1/discover-request".to_string()));
    assert!(queries.contains(&"/policy-mgmt/v1/discover-request/books".to_string()));
    assert!(queries.contains(
        &"/policy-mgmt/v1/discover-policy/books?principalIDD=idp&principalName=alice&principalType=user"
            .to_string()
    ));
    assert!(queries.contains(&"/policy-mgmt/v1/discover-request/books?last=true".to_string()));

    let (r, _) = spctl("http://h", h.path(), &["--token=t", "discover", "reset"]).await;
    assert!(r.is_err());
}

#[tokio::test]
async fn discover_follow_polls_by_revision_until_error() {
    let count = Arc::new(AtomicUsize::new(0));
    let c = count.clone();
    let mock = serve(move |_| match c.fetch_add(1, Ordering::SeqCst) {
        0 => reply(200, r#"{"requests":[{"resource":"/one"}],"revision":7}"#),
        1 => reply(200, r#"{"requests":null,"revision":8}"#),
        _ => reply(503, ""),
    })
    .await;
    let h = home();
    let (r, out) = spctl(
        &mock.url,
        h.path(),
        &["discover", "request", "--last", "--force"],
    )
    .await;
    assert_eq!(r.unwrap_err().to_string(), "503 Service Unavailable");
    assert_eq!(json_of(&out)["resource"], "/one");
    let targets: Vec<_> = mock.requests().into_iter().map(|r| r.target).collect();
    assert_eq!(
        targets,
        [
            "/policy-mgmt/v1/discover-request?last=true",
            "/policy-mgmt/v1/discover-request?revision=7",
            "/policy-mgmt/v1/discover-request?revision=8",
        ]
    );
}

#[tokio::test]
async fn check_command_reports_each_input() {
    let h = home();
    let dir = h.path();
    let good_spdl = dir.join("good.spdl");
    fs::write(
        &good_spdl,
        "[service.books]\n[policy]\ngrant user alice read /book\n[rolepolicy]\ngrant user bob reader\n",
    )
    .unwrap();
    let bad_spdl = dir.join("bad.spdl");
    fs::write(&bad_spdl, "[service.a]\n[policy]\nnot a policy\n").unwrap();
    let good_json = dir.join("good.json");
    fs::write(&good_json, r#"{"services":[{"name":"a"},{"name":"b"}]}"#).unwrap();
    let bad_json = dir.join("bad.json");
    fs::write(&bad_json, "{").unwrap();

    let (r, out) = spctl(
        "",
        dir,
        &["check", "policy", "grant", "user", "a", "read", "/x"],
    )
    .await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "policy OK\n");
    let (r, out) = spctl("", dir, &["check", "POLICY", "grant user a"]).await;
    assert_eq!(r.unwrap(), 1);
    assert!(!out.is_empty() && !out.contains("OK"));
    let (r, out) = spctl("", dir, &["check", "rolepolicy", "nonsense"]).await;
    assert_eq!(r.unwrap(), 1);
    assert!(!out.contains("OK"), "{out}");
    let (r, out) = spctl("", dir, &["check", "policy"]).await;
    assert_eq!(r.unwrap(), 1);
    assert_eq!(out, "policy: give the policy to check after it\n");
    let (r, out) = spctl("", dir, &["check", "service", "x"]).await;
    assert_eq!(r.unwrap(), 1);
    assert_eq!(out, "unknown kind \"service\": use policy or rolepolicy\n");
    let (r, out) = spctl("", dir, &["check"]).await;
    assert_eq!(r.unwrap(), 1);
    assert!(out.contains("Usage"));

    let files = |names: &[&std::path::Path]| {
        names
            .iter()
            .flat_map(|p| ["-f".to_string(), p.to_string_lossy().into_owned()])
            .collect::<Vec<_>>()
    };
    let args = files(&[&good_spdl, &good_json]);
    let mut argv = vec!["check"];
    argv.extend(args.iter().map(String::as_str));
    let (r, out) = spctl("", dir, &argv).await;
    assert_eq!(r.unwrap(), 0);
    assert!(out.contains("good.spdl: OK, 1 service(s), 1 policies, 1 role policies"));
    assert!(out.contains("good.json: OK, 2 service(s), 0 policies, 0 role policies"));

    let missing = dir.join("missing.spdl");
    let args = files(&[&bad_spdl, &bad_json, &missing]);
    let mut argv = vec!["check", "--file"];
    argv.extend(args.iter().skip(1).map(String::as_str));
    let (r, out) = spctl("", dir, &argv).await;
    assert_eq!(r.unwrap(), 1);
    assert!(out.contains("bad.spdl: 1 error(s)"), "{out}");
    assert!(out.contains("bad.json: 1 error(s)"), "{out}");
    assert!(
        out.contains("missing.spdl: no such file or directory"),
        "{out}"
    );
}

#[test]
fn check_open_errors() {
    let dir = home();
    // An overlong name fails with an error other than not-found/permission
    let long = dir.path().join("x".repeat(4096));
    let mut out = Vec::new();
    assert_eq!(
        run_check(&[], &[long.to_string_lossy().into_owned()], &mut out).unwrap(),
        1
    );
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("open "), "{text}");
    assert!(!text.contains("no such file"), "{text}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let locked = dir.path().join("locked.json");
        fs::write(&locked, "{}").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        // Skip when running with privileges that bypass file modes.
        if fs::File::open(&locked).is_err() {
            let mut out = Vec::new();
            run_check(&[], &[locked.to_string_lossy().into_owned()], &mut out).unwrap();
            assert!(String::from_utf8(out)
                .unwrap()
                .ends_with("locked.json: permission denied\n"));
        }
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn pretty_uses_four_spaces_and_go_escaping() {
    let text = pretty(&json!({"k": ["a&b", "\u{2028}\u{2029}"]})).unwrap();
    assert_eq!(
        text,
        "{\n    \"k\": [\n        \"a\\u0026b\",\n        \"\\u2028\\u2029\"\n    ]\n}"
    );
}

#[tokio::test]
async fn config_list_set_and_stdin() {
    let h = home();
    let dir = h.path();
    let (r, out) = spctl("", dir, &["--timeout=-2s", "config", "--list"]).await;
    assert_eq!(r.unwrap(), 0);
    assert!(out.contains("timeout = -2s\n"), "{out}");

    let (r, out) = spctl("", dir, &["config", "pms-endpoint", "http://x/"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "");
    assert_eq!(
        fs::read_to_string(dir.join(".spctlconfig")).unwrap(),
        "pms-endpoint=http://x/\n"
    );

    let (r, out) = spctl_stdin("", dir, &["config", "token", "--stdin"], " piped \n").await;
    assert_eq!(r.unwrap(), 0, "{out}");
    assert_eq!(
        fs::read_to_string(dir.join(".speedle")).unwrap(),
        "token=piped\n"
    );

    for (args, stdin) in [
        (vec!["config", "--stdin"], "t"),
        (vec!["config", "token", "x", "--stdin"], "t"),
        (vec!["config", "token", "--stdin", "--list"], "t"),
        (vec!["config", "token", "--stdin=true"], ""),
    ] {
        let (r, out) = spctl_stdin("", dir, &args, stdin).await;
        assert_eq!(r.unwrap(), 1, "{args:?}");
        assert!(out.starts_with("Failed to set config, "), "{args:?}: {out}");
    }
    let (r, out) = spctl("", dir, &["config", "bad=key", "v"]).await;
    assert_eq!(r.unwrap(), 1);
    assert_eq!(out, "Failed to set config, invalid configuration entry\n");
    // Explicit --list=false falls through to saving (nothing to save)
    let (r, _) = spctl("", dir, &["config", "--list=false"]).await;
    assert_eq!(r.unwrap(), 0);
}

#[tokio::test]
async fn version_subcommand_arguments() {
    let h = home();
    let (r, out) = spctl("", h.path(), &["version"]).await;
    assert_eq!(r.unwrap(), 0);
    assert_eq!(out, "");
    let (r, out) = spctl("", h.path(), &["version", "extra"]).await;
    assert_eq!(r.unwrap(), 1);
    assert_eq!(out, "Usage: spctl version\n");
}

struct BrokenPipe;

impl std::io::Write for BrokenPipe {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn check_propagates_output_errors() {
    let dir = home();
    let file = dir.path().join("ok.json");
    fs::write(&file, r#"{"services":[]}"#).unwrap();
    let files = [file.to_string_lossy().into_owned()];
    assert!(run_check(&[], &files, BrokenPipe).is_err());
    assert!(run_check(&["policy".into()], &[], BrokenPipe).is_err());
}

#[tokio::test]
async fn create_payload_without_arguments_is_usage() {
    let cli = speedle_bins::spctl::parse_args(["spctl", "create"]).unwrap();
    let Some(speedle_bins::spctl::commands::Command::Create(create)) = cli.command else {
        panic!("expected create");
    };
    assert!(create.payload().await.unwrap().is_none());
}
