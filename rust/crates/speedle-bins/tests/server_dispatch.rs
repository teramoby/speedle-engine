//! In-process tests for the server flag surface, version text and the
//! container dispatcher.
use speedle_bins::{ads, dispatch, pms, server::Server, version::format_version};
use std::ffi::OsString;

#[test]
fn server_identity() {
    assert_eq!(Server::Pms.name(), "speedle-pms");
    assert_eq!(Server::Ads.name(), "speedle-ads");
    assert_eq!(Server::Pms.default_endpoint(), "0.0.0.0:6733");
    assert_eq!(Server::Ads.default_endpoint(), "0.0.0.0:6734");
    assert_eq!(pms::SERVER.name(), "speedle-pms");
    assert_eq!(ads::SERVER.name(), "speedle-ads");
}

#[test]
fn help_text_lists_pflag_style_options() {
    for server in [Server::Pms, Server::Ads] {
        let help = server.command().unwrap().render_help().to_string();
        assert!(
            help.starts_with(&format!("Usage: {} [flags]\n\nFlags:\n", server.name())),
            "{help}"
        );
        for text in [
            format!(
                "REST listen address (default {})",
                server.default_endpoint()
            ),
            "gRPC listen address (disabled when empty)".into(),
            "JSON configuration file".into(),
            "Policy store type: file (default), etcd, mongodb, mysql".into(),
            "Disable transport security (default false)".into(),
            "Server certificate file".into(),
            "Server private key file".into(),
            "Client CA certificate file".into(),
            "Require client certificates".into(),
            "Watch for policy store changes (default true)".into(),
            "Time to use a complete cached snapshot after store failure (default 0s)".into(),
            "Release condition tokens after planning".into(),
            "--filestore-loc".into(),
            "--etcdstore-isembedded".into(),
            "--help".into(),
            "--version".into(),
            "SPDL_<FLAG>".into(),
        ] {
            assert!(
                help.contains(&text),
                "{} help lacks {text:?}",
                server.name()
            );
        }
        // The webhook verification bypass is never exposed
        assert!(!help.contains("asserter-insecure-skip-verify"));
    }
}

#[test]
fn flag_value_rules() {
    let parse = |args: &[&str]| {
        let mut argv = vec!["speedle-pms"];
        argv.extend_from_slice(args);
        Server::Pms.parse_with_env(argv, |_| None)
    };
    // Boolean store switches require '=' and accept a missing value
    let p = parse(&["--etcdstore-isembedded"]).unwrap();
    assert_eq!(
        p.config.store_config.unwrap().store_props["IsEmbeddedEtcd"],
        "true"
    );
    let p = parse(&["--etcdstore-isembedded=false"]).unwrap();
    assert_eq!(
        p.config.store_config.unwrap().store_props["IsEmbeddedEtcd"],
        "false"
    );
    assert!(parse(&["--etcdstore-isembedded", "true"]).is_err());
    // String options take a separate or attached value
    let p = parse(&["--endpoint", "127.0.0.1:1", "--store-type=file"]).unwrap();
    assert_eq!(p.config.server_config.unwrap().endpoint, "127.0.0.1:1");
    let p = parse(&["--insecure", "true"]).unwrap();
    p.validate_flags().unwrap();
    // Help and version are booleans that do not leak into the parameters
    parse(&["--help", "--version=false", "-h"]).unwrap();
    assert!(parse(&["--help=maybe"]).is_err());
    assert!(parse(&["--asserter-insecure-skip-verify=true"]).is_err());
    assert!(parse(&["--no-such-flag"]).is_err());
    // A secure server needs a certificate and key
    let e = parse(&[]).unwrap().validate_flags().unwrap_err();
    assert!(e.to_string().contains("key, cert"), "{e}");
}

#[test]
fn webhook_bypass_cannot_be_enabled_from_the_environment() {
    let p = Server::Ads
        .parse_with_env(["speedle-ads"], |k| match k {
            "SPDL_ASSERTER_INSECURE_SKIP_VERIFY" => Some("true".into()),
            "SPDL_ASSERTER_ENDPOINT" => Some("https://assert".into()),
            "SPDL_INSECURE" => Some("true".into()),
            _ => None,
        })
        .unwrap();
    if let Some(a) = p.config.asserter_webhook_config {
        assert!(!a.insecure_skip_verify);
    }
}

#[test]
fn public_parse_args_use_the_process_environment() {
    let p = pms::parse_args(["speedle-pms", "--endpoint=127.0.0.1:9", "--insecure=true"]).unwrap();
    assert_eq!(p.config.server_config.unwrap().endpoint, "127.0.0.1:9");
    let p = ads::parse_args(["speedle-ads", "--endpoint=127.0.0.1:8"]).unwrap();
    assert_eq!(p.config.server_config.unwrap().endpoint, "127.0.0.1:8");
    assert!(pms::parse_args(["speedle-pms", "--bogus"]).is_err());
    assert!(ads::parse_args(["speedle-ads", "extra"]).is_err());
}

#[test]
fn version_text_mirrors_go_linker_variables() {
    let text = format_version("speedle-pms");
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0], "speedle-pms:");
    assert!(lines[1].starts_with(" Version:       "));
    assert!(lines[2].starts_with(" Go Version:    "));
    assert!(lines[3].starts_with(" Git commit:    "));
    assert!(text.ends_with('\n'));
}

/// Every call shares one `run` instantiation (fn pointer exec, Vec writers).
fn route(args: &[&str]) -> (u8, String, String) {
    let exec: fn(&str, &[OsString]) -> std::io::Result<()> = |path, argv| {
        assert_eq!(path, format!("/{}", argv[0].to_string_lossy()));
        if path == "/spctl" {
            Ok(())
        } else {
            Err(std::io::ErrorKind::NotFound.into())
        }
    };
    let argv: Vec<OsString> = args.iter().map(OsString::from).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = dispatch::run(&argv, &mut out, &mut err, exec);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn dispatcher_routes_only_known_commands() {
    let list = "speedle-pms\nspeedle-ads\nspctl\n";
    assert_eq!(route(&[]), (0, list.into(), String::new()));
    // Paths and shells are never resolved
    for name in ["/spctl", "sh", "spctl ", "SPCTL", "../spctl"] {
        assert_eq!(
            route(&[name, "x"]),
            (2, String::new(), format!("unknown command: {name}\n{list}")),
            "{name}"
        );
    }
    assert_eq!(
        route(&["spctl", "version"]),
        (0, String::new(), String::new())
    );
    let (code, out, err) = route(&["speedle-ads", "-h"]);
    assert_eq!((code, out.as_str()), (127, ""));
    assert!(err.starts_with("exec /speedle-ads: "), "{err}");
    assert_eq!(dispatch::COMMANDS, ["speedle-pms", "speedle-ads", "spctl"]);
}
