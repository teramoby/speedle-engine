use reqwest::{
    header::{HeaderMap, HeaderValue, CONTENT_TYPE, WWW_AUTHENTICATE},
    StatusCode,
};
use serde::ser::{Error as _, Serializer};
use serde::Serialize;
use speedle_api::{
    ads::{Principal, Subject, PRINCIPAL_TYPE_GROUP, PRINCIPAL_TYPE_USER},
    ErrorCode, SpeedleError,
};
use speedle_runtime::httputils::{
    encode_speedle_principals, error_code_to_http_status, extract_speedle_principals,
    send_bad_request, send_basic_auth_error, send_bearer_auth_error, send_created,
    send_empty_list, send_error, send_internal_error, send_ok, send_page_not_found,
    send_response, set_speedle_principals, verify_content_type, ErrorResponse, JSON_CONTENT_TYPE,
    POLICY_ATZ_PATH, POLICY_MGMT_PATH, PRINCIPALS_HEADER,
};
use std::collections::BTreeMap;

#[test]
fn constants_match_go() {
    assert_eq!(POLICY_MGMT_PATH, "/policy-mgmt/v1/");
    assert_eq!(POLICY_ATZ_PATH, "/authz-check/v1/");
    assert_eq!(PRINCIPALS_HEADER, "Speedle-Principals");
    assert_eq!(JSON_CONTENT_TYPE, "application/json; charset=UTF-8");
}

#[test]
fn error_code_to_http_status_all_15_codes() {
    let cases = [
        (ErrorCode::UnknownError, StatusCode::INTERNAL_SERVER_ERROR),
        (ErrorCode::ConfigError, StatusCode::INTERNAL_SERVER_ERROR),
        (ErrorCode::ServerError, StatusCode::INTERNAL_SERVER_ERROR),
        (ErrorCode::LoggingError, StatusCode::INTERNAL_SERVER_ERROR),
        (ErrorCode::InvalidRequest, StatusCode::BAD_REQUEST),
        (ErrorCode::StoreError, StatusCode::INTERNAL_SERVER_ERROR),
        (ErrorCode::EntityNotFound, StatusCode::NOT_FOUND),
        (ErrorCode::EntityAlreadyExists, StatusCode::CONFLICT),
        (ErrorCode::ExceedLimit, StatusCode::FORBIDDEN),
        (
            ErrorCode::SerializationError,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            ErrorCode::EvalEngineError,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (ErrorCode::EvalCacheError, StatusCode::INTERNAL_SERVER_ERROR),
        (
            ErrorCode::BuiltInFuncError,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            ErrorCode::CustomerFuncError,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (ErrorCode::DiscoverError, StatusCode::INTERNAL_SERVER_ERROR),
    ];

    assert_eq!(cases.len(), 15);
    for (code, want) in cases {
        assert_eq!(error_code_to_http_status(code), want, "code={code}");
        let err = SpeedleError::new(code, "x");
        let resp = send_error(&err);
        assert_eq!(resp.status, want);
        assert_eq!(
            resp.headers.get(CONTENT_TYPE).unwrap(),
            JSON_CONTENT_TYPE
        );
        let decoded: ErrorResponse = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(decoded.error, err.to_string());
    }
}

struct FailingSerialize;
impl Serialize for FailingSerialize {
    fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
        Err(S::Error::custom("cannot serialize"))
    }
}

#[test]
fn send_responses_and_edge_cases() {
    let bad = send_bad_request(&ErrorResponse {
        error: "bad".into(),
    });
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad.body, br#"{"error":"bad"}"#);

    let internal = send_internal_error(&serde_json::Value::Null);
    assert_eq!(internal.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(internal.body, b"null");

    let created = send_created(&[1]);
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(created.body, b"[1]");

    let mut map = BTreeMap::new();
    map.insert("a", 1);
    let ok = send_ok(&map);
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.body, br#"{"a":1}"#);

    let empty = send_empty_list();
    assert_eq!(empty.status, StatusCode::OK);
    assert_eq!(empty.body, b"[]");
    assert_eq!(
        empty.headers.get(CONTENT_TYPE).unwrap(),
        JSON_CONTENT_TYPE
    );

    let no_content = send_response(StatusCode::NO_CONTENT, &"ignored");
    assert_eq!(no_content.status, StatusCode::NO_CONTENT);
    assert!(no_content.body.is_empty());

    let fail_ser = send_response(StatusCode::OK, &FailingSerialize);
    assert_eq!(fail_ser.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        fail_ser.body,
        br#"{"error":"SPDL-1005 failed to encode response"}"#
    );

    let not_found = send_page_not_found();
    assert_eq!(not_found.status, StatusCode::NOT_FOUND);
    assert_eq!(
        not_found.headers.get(CONTENT_TYPE).unwrap(),
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        not_found.headers.get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(not_found.body, b"\n");
}

#[test]
fn authentication_challenges() {
    let basic_cases = [
        ("", "Basic"),
        ("speedle", r#"Basic realm="speedle""#),
        (r#"a"b\c"#, r#"Basic realm="a\"b\\c""#),
    ];
    for (realm, want) in basic_cases {
        let resp = send_basic_auth_error(realm).unwrap();
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
        assert_eq!(resp.headers.get(WWW_AUTHENTICATE).unwrap(), want);
        assert!(resp.body.is_empty());
    }

    let bearer_cases = [
        ("", "", "", "Bearer"),
        ("", "invalid_token", "", r#"Bearer error="invalid_token""#),
        ("", "", "expired", r#"Bearer error_description="expired""#),
        (
            "r",
            "e",
            "d",
            r#"Bearer realm="r", error="e", error_description="d""#,
        ),
    ];
    for (realm, err, desc, want) in bearer_cases {
        let resp = send_bearer_auth_error(realm, err, desc).unwrap();
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
        assert_eq!(resp.headers.get(WWW_AUTHENTICATE).unwrap(), want);
    }

    let invalid = send_basic_auth_error("bad\nrealm").unwrap_err();
    assert_eq!(invalid.code(), ErrorCode::InvalidRequest);
}

#[test]
fn verify_content_type_cases() {
    let expected = ["application/xml", "application/json"];
    let cases = [
        (Some("application/json"), Ok(())),
        (Some("application/json; charset=utf-8"), Ok(())),
        (Some("  application/xml ; charset=UTF-8 "), Ok(())),
        (Some("text/plain"), Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)),
        (Some(""), Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)),
        (None, Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)),
    ];
    for (ct, want) in cases {
        let mut headers = HeaderMap::new();
        if let Some(val) = ct {
            headers.insert(CONTENT_TYPE, HeaderValue::from_str(val).unwrap());
        }
        assert_eq!(verify_content_type(&headers, &expected), want, "ct={ct:?}");
    }
}

#[test]
fn speedle_principals_encode_extract_and_set() {
    let mut headers = HeaderMap::new();
    assert_eq!(extract_speedle_principals(&headers), None);

    headers.insert(PRINCIPALS_HEADER, HeaderValue::from_static(""));
    assert_eq!(extract_speedle_principals(&headers), None);

    let subject = Subject {
        principals: vec![
            Principal {
                principal_type: PRINCIPAL_TYPE_GROUP.into(),
                name: "admins".into(),
                ..Default::default()
            },
            Principal {
                principal_type: PRINCIPAL_TYPE_USER.into(),
                name: "alice".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let encoded = encode_speedle_principals(&subject).unwrap().unwrap();
    assert_eq!(encoded.to_str().unwrap(), "alice");

    set_speedle_principals(&mut headers, &subject).unwrap();
    assert_eq!(extract_speedle_principals(&headers), Some("alice"));

    // Subject without user principal removes the header.
    let group_only = Subject {
        principals: vec![Principal {
            principal_type: PRINCIPAL_TYPE_GROUP.into(),
            name: "admins".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(encode_speedle_principals(&group_only).unwrap(), None);
    set_speedle_principals(&mut headers, &group_only).unwrap();
    assert_eq!(extract_speedle_principals(&headers), None);

    // Non-ASCII / control byte in user name fails with InvalidRequest.
    let invalid_subject = Subject {
        principals: vec![Principal {
            principal_type: PRINCIPAL_TYPE_USER.into(),
            name: "bad\nuser".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = set_speedle_principals(&mut headers, &invalid_subject).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidRequest);
}
