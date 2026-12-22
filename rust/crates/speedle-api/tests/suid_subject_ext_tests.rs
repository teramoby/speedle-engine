use std::collections::HashSet;
use std::sync::mpsc;
use std::thread;

use serde_json::json;
use speedle_api::ads::Principal;
use speedle_api::ext::{CustomerFunctionRequest, CustomerFunctionResponse};
use speedle_api::subject::{decode_principal, encode_principal};
use speedle_api::suid::{parse_suid, Suid};

#[test]
fn test_suid_length_and_format() {
    let suid = Suid::default();
    let s = suid.to_string();
    assert_eq!(s.len(), 20);
    assert_eq!(suid.as_bytes().len(), 13);
    assert!(s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    assert!(format!("{suid:?}").contains(&s));
}

#[test]
fn test_no_duplicate() {
    let count = 100_000;
    let mut seen = HashSet::with_capacity(count);
    for _ in 0..count {
        let s = Suid::new().to_string();
        assert!(seen.insert(s), "duplicate SUID generated");
    }
}

#[test]
fn test_concurrent_new() {
    const WORKERS: usize = 8;
    const PER_WORKER: usize = 2000;
    let (tx, rx) = mpsc::channel();
    let mut handles = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let tx = tx.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..PER_WORKER {
                tx.send(Suid::new().to_string()).unwrap();
            }
        }));
    }
    drop(tx);
    for h in handles {
        h.join().unwrap();
    }
    let mut seen = HashSet::with_capacity(WORKERS * PER_WORKER);
    for id in rx {
        assert!(seen.insert(id), "duplicate SUID across threads");
    }
    assert_eq!(seen.len(), WORKERS * PER_WORKER);
}

#[test]
fn test_parse_suid() {
    let id = Suid::new().to_string();
    let policy_path = format!("policy/{id}/x");
    let cases = [
        ("", ""),
        (id.as_str(), id.as_str()),
        (policy_path.as_str(), id.as_str()),
        ("short", "short"),
    ];
    for (src, want) in cases {
        assert_eq!(parse_suid(src), want);
    }
}

#[test]
fn test_encode_and_decode_principal() {
    let cases = [
        (
            "user:alice",
            Principal {
                principal_type: "user".into(),
                name: "alice".into(),
                idd: String::new(),
            },
        ),
        (
            "idd=corp:group:devs",
            Principal {
                principal_type: "group".into(),
                name: "devs".into(),
                idd: "corp".into(),
            },
        ),
    ];
    for (want, principal) in cases {
        assert_eq!(encode_principal(&principal), want);
        assert_eq!(decode_principal(want).as_ref(), Some(&principal));
    }
    assert!(decode_principal("invalid").is_none());
    assert!(decode_principal("idd=corp:missing_name").is_none());
}

#[test]
fn test_ext_types_json() {
    let req = CustomerFunctionRequest {
        params: vec![json!(1), json!("a"), json!(true)],
    };
    let s = serde_json::to_string(&req).unwrap();
    assert_eq!(s, r#"{"params":[1,"a",true]}"#);
    assert_eq!(
        serde_json::from_str::<CustomerFunctionRequest>(&s).unwrap(),
        req
    );
    assert_eq!(
        serde_json::from_str::<CustomerFunctionRequest>(r#"{"params":null}"#)
            .unwrap()
            .params,
        Vec::<serde_json::Value>::new()
    );

    let resp_ok = CustomerFunctionResponse {
        result: Some(json!(42)),
        error: String::new(),
    };
    assert_eq!(serde_json::to_string(&resp_ok).unwrap(), r#"{"result":42}"#);

    let resp_err = CustomerFunctionResponse {
        result: None,
        error: "boom".into(),
    };
    assert_eq!(
        serde_json::to_string(&resp_err).unwrap(),
        r#"{"error":"boom"}"#
    );
}
