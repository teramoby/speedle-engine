//! Ports of Go cmd/spctl/command config tests (settings, precedence, token handling).
use speedle_bins::spctl::config::*;
use std::collections::HashMap;

fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let m: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |k| m.get(k).cloned()
}

#[test]
fn env_flag_names() {
    assert_eq!(environment_flag_name("pms-endpoint"), "SPCTL_PMS_ENDPOINT");
    assert_eq!(environment_flag_name("token"), "SPCTL_TOKEN");
}

#[test]
fn timeout_parse_and_format() {
    assert_eq!(parse_timeout("5s").unwrap(), 5_000_000_000);
    assert_eq!(parse_timeout("-5s").unwrap(), -5_000_000_000);
    assert_eq!(parse_timeout("1m30s").unwrap(), 90_000_000_000);
    assert!(parse_timeout("").is_err());
    assert!(parse_timeout("-").is_err());
    assert!(parse_timeout("-+5s").is_err());
    assert!(parse_timeout("abc").is_err());
    assert_eq!(format_timeout(0), "0s");
    assert_eq!(format_timeout(500), "500ns");
    assert_eq!(format_timeout(1_500), "1.5µs");
    assert_eq!(format_timeout(2_000_000), "2ms");
    assert_eq!(format_timeout(1_234_567), "1.234567ms");
    assert_eq!(format_timeout(5_000_000_000), "5s");
    assert_eq!(format_timeout(5_500_000_000), "5.5s");
    assert_eq!(format_timeout(90_000_000_000), "1m30s");
    assert_eq!(format_timeout(3_600_000_000_000), "1h0m0s");
    assert_eq!(format_timeout(3_725_000_000_000), "1h2m5s");
    assert_eq!(format_timeout(-5_000_000_000), "-5s");
}

#[test]
fn defaults() {
    let c = Config::default();
    assert_eq!(c.pms_endpoint, "http://127.0.0.1:6733/policy-mgmt/v1/");
    assert_eq!(c.timeout, 5_000_000_000);
    assert!(c.token.is_empty() && !c.skipverify);
}

#[test]
fn precedence_cli_env_file_default() {
    let mut files = Settings::new();
    files.insert("pms-endpoint".into(), "http://file/".into());
    files.insert("timeout".into(), "7s".into());
    files.insert("skipverify".into(), "true".into());
    files.insert("cacert".into(), "file-ca".into());
    // file only
    let c = Config::resolve(GlobalFlags::default(), &files, env_of(&[]));
    assert_eq!(c.pms_endpoint, "http://file/");
    assert_eq!(c.timeout, 7_000_000_000);
    assert!(c.skipverify);
    assert_eq!(c.cacert, "file-ca");
    // env beats file
    let c = Config::resolve(
        GlobalFlags::default(),
        &files,
        env_of(&[
            ("SPCTL_PMS_ENDPOINT", "http://env/"),
            ("SPCTL_TIMEOUT", "9s"),
            ("SPCTL_SKIPVERIFY", "false"),
            ("SPCTL_TOKEN", "envtok"),
            ("SPCTL_CERT", "c"),
            ("SPCTL_KEY", "k"),
        ]),
    );
    assert_eq!(c.pms_endpoint, "http://env/");
    assert_eq!(c.timeout, 9_000_000_000);
    assert!(!c.skipverify);
    assert_eq!(
        (c.token.as_str(), c.cert.as_str(), c.key.as_str()),
        ("envtok", "c", "k")
    );
    // cli beats env
    let flags = GlobalFlags {
        pms_endpoint: Some("http://cli/".into()),
        timeout: Some(1),
        skipverify: Some(true),
        token: Some("clitok".into()),
        ..Default::default()
    };
    let c = Config::resolve(
        flags,
        &files,
        env_of(&[
            ("SPCTL_PMS_ENDPOINT", "http://env/"),
            ("SPCTL_TIMEOUT", "9s"),
        ]),
    );
    assert_eq!(c.pms_endpoint, "http://cli/");
    assert_eq!(c.timeout, 1);
    assert!(c.skipverify);
    assert_eq!(c.token, "clitok");
}

#[test]
fn invalid_typed_values_are_ignored() {
    let mut files = Settings::new();
    files.insert("timeout".into(), "garbage".into());
    let c = Config::resolve(
        GlobalFlags::default(),
        &files,
        env_of(&[("SPCTL_TIMEOUT", "bad"), ("SPCTL_SKIPVERIFY", "maybe")]),
    );
    assert_eq!(c.timeout, 5_000_000_000);
    assert!(!c.skipverify);
}

#[test]
fn list_masks_token() {
    let c = Config {
        token: "secret".into(),
        cacert: "ca".into(),
        ..Default::default()
    };
    let mut out = Vec::new();
    c.list(&mut out).unwrap();
    let s = String::from_utf8(out).unwrap();
    assert!(s.contains("cacert = ca\n"));
    assert!(s.contains("pms-endpoint = http://127.0.0.1:6733/policy-mgmt/v1/\n"));
    assert!(s.contains("skipverify = false\n"));
    assert!(s.contains("timeout = 5s\n"));
    assert!(s.contains("token = ********\n"));
    assert!(!s.contains("secret"));
    let mut out = Vec::new();
    Config::default().list(&mut out).unwrap();
    assert!(String::from_utf8(out).unwrap().ends_with("token = \n"));
}

#[test]
fn save_and_read_roundtrip() {
    let d = tempfile::tempdir().unwrap();
    save(
        d.path(),
        &[
            "pms-endpoint".into(),
            "http://x/".into(),
            "timeout".into(),
            "3s".into(),
        ],
    )
    .unwrap();
    let s = read_files(d.path()).unwrap();
    assert_eq!(s["pms-endpoint"], "http://x/");
    assert_eq!(s["timeout"], "3s");
    assert!(!d.path().join(CLOUD_FILE).exists());
    // odd trailing key is ignored
    save(d.path(), &["lonely".into()]).unwrap();
    assert!(!read_files(d.path()).unwrap().contains_key("lonely"));
}

#[test]
fn token_goes_to_private_cloud_file() {
    let d = tempfile::tempdir().unwrap();
    save(d.path(), &["token".into(), "abc".into()]).unwrap();
    let cloud = read_config(d.path(), CLOUD_FILE).unwrap();
    assert_eq!(cloud["token"], "abc");
    assert!(!read_config(d.path(), LEGACY_FILE)
        .unwrap()
        .contains_key("token"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(d.path().join(CLOUD_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o777, 0o600);
    }
    // moving a key back out of the cloud file
    save(d.path(), &["token".into(), "".into()]).unwrap();
    // non-token key that previously lived in cloud file is removed there
    std::fs::write(d.path().join(CLOUD_FILE), "cert=x\ntoken=t\n").unwrap();
    save(d.path(), &["cert".into(), "y".into()]).unwrap();
    let cloud = read_config(d.path(), CLOUD_FILE).unwrap();
    assert!(!cloud.contains_key("cert"));
    assert_eq!(read_config(d.path(), LEGACY_FILE).unwrap()["cert"], "y");
}

#[cfg(unix)]
#[test]
fn loose_permissions_warn_but_read() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join(CLOUD_FILE);
    std::fs::write(&p, "token=abc\nnoequals\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(read_config(d.path(), CLOUD_FILE).unwrap()["token"], "abc");
    // legacy file doesn't trigger the check; merged read lets cloud win
    std::fs::write(d.path().join(LEGACY_FILE), "token=old\nx=1\n").unwrap();
    let all = read_files(d.path()).unwrap();
    assert_eq!(all["token"], "abc");
    assert_eq!(all["x"], "1");
}

#[test]
fn save_rejects_bad_entries() {
    let d = tempfile::tempdir().unwrap();
    for args in [
        vec!["token", "a\nb"],
        vec!["a=b", "v"],
        vec!["a\nb", "v"],
        vec![" token", "v"],
        vec!["k", "v\r"],
    ] {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        assert!(save(d.path(), &a).is_err(), "{args:?}");
    }
}

#[test]
fn read_config_errors() {
    let d = tempfile::tempdir().unwrap();
    assert!(read_config(d.path(), "missing").unwrap().is_empty());
    // a directory cannot be read as a file
    std::fs::create_dir(d.path().join("dir")).unwrap();
    assert!(read_config(d.path(), "dir").is_err());
    assert!(read_files(d.path()).unwrap().is_empty());
    // Open failures other than not-found are reported
    assert!(read_config(d.path(), &"x".repeat(4096)).is_err());
}

#[cfg(unix)]
#[test]
fn save_refuses_symlink() {
    let d = tempfile::tempdir().unwrap();
    let target = d.path().join("target");
    std::fs::write(&target, "").unwrap();
    std::os::unix::fs::symlink(&target, d.path().join(LEGACY_FILE)).unwrap();
    assert!(save(d.path(), &["a".into(), "b".into()]).is_err());
}

#[test]
fn stdin_token() {
    assert_eq!(read_token_from_stdin(&b"  tok\n"[..]).unwrap(), "tok");
    assert!(read_token_from_stdin(&b"   \n"[..]).is_err());
    assert!(read_token_from_stdin(&b"a\nb"[..]).is_err());
    assert!(read_token_from_stdin(&[0xff, 0xfe][..]).is_err());
    let big = vec![b'a'; 65537];
    assert!(read_token_from_stdin(&big[..]).is_err());
    let max = vec![b'a'; 65536];
    assert_eq!(read_token_from_stdin(&max[..]).unwrap().len(), 65536);
}
