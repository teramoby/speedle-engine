use proptest::prelude::*;
use speedle_api::ErrorCode;
use speedle_pdl::{
    check_json_str, check_spdl, check_spdl_str, line_and_column, parse_spdl_reader,
    parse_spdl_str, read_spdl_store,
};
use std::io::Read;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

// Ported from pkg/store/file/spdl_test.go

#[test]
fn spdl_determine_type_and_line_errors() {
    let valid_lines = [
        "     ",
        " \t   ",
        "",
        "[service.abcd]",
        "   \t[service.test]    ",
        "[service.abcd]  # comment",
        "#[abcd]  comment",
        "# grant user fdsa read r",
    ];
    for line in valid_lines {
        let (_, errors) = check_spdl_str(line, "t.spdl");
        assert!(errors.is_empty(), "{line:?}: {errors:?}");
    }

    for (line, prefix) in [
        ("[", "Syntax error near [ at line 1"),
        ("]fdsa", "Syntax error near ]fdsa at line 1"),
        ("[abcd", "Syntax error near [abcd at line 1"),
        ("[abcd] eutkl", "Syntax error near [abcd] eutkl at line 1"),
        ("[]", "Syntax error near [] at line 1"),
    ] {
        let (_, errors) = check_spdl_str(line, "t.spdl");
        assert_eq!(errors.len(), 1, "{line:?}");
        assert_eq!(errors[0].message, prefix, "{line:?}");
    }

    let (_, errors) = check_spdl_str(
        "[service.s]\n[policy]\n    grant user fdsa read r   # fdsaqwer\n",
        "t.spdl",
    );
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn read_spdl_store_fixture_and_error_cases() {
    let fixture = repo_root().join("pkg/store/file/spdl_test.spdl");
    let store = read_spdl_store(&fixture).unwrap();
    assert_eq!(store.services.len(), 2);
    assert_eq!(store.services[0].name, "service1");
    assert_eq!(store.services[0].policies.len(), 1);
    assert_eq!(store.services[0].role_policies.len(), 1);
    assert_eq!(store.services[1].name, "service2");
    assert_eq!(store.services[1].policies.len(), 1);

    let missing = std::env::temp_dir().join("speedle_pdl_nonexistent_123456.spdl");
    let _ = std::fs::remove_file(&missing);
    let err = read_spdl_store(&missing).unwrap_err();
    assert_eq!(err.code(), ErrorCode::StoreError);
    assert!(
        err.message().contains("unable to open file"),
        "got: {}",
        err.message()
    );
    assert!(err.cause().is_some());

    let bad_path = std::env::temp_dir().join(format!(
        "speedle_pdl_bad_{}.spdl",
        std::process::id()
    ));
    std::fs::write(
        &bad_path,
        "[service.app]\n[policy]\nGRANT USER alice read /data1\nGRANT USER alice approve /data1 if amount <=\n",
    )
    .unwrap();
    let err = read_spdl_store(&bad_path).unwrap_err();
    let _ = std::fs::remove_file(&bad_path);
    assert!(
        err.message().starts_with(&format!(
            "{}:4: Invalid condition: Unexpected end of expression",
            bad_path.display()
        )),
        "got: {}",
        err.message()
    );
}

#[test]
fn sample_benchmark_and_doc_spdl_files() {
    let expenses = read_spdl_store(repo_root().join("samples/embedded/expenses/expenses.spdl")).unwrap();
    assert_eq!(expenses.services.len(), 1);
    assert_eq!(expenses.services[0].name, "expenses");
    assert_eq!(expenses.services[0].policies.len(), 2);
    assert_eq!(expenses.services[0].role_policies.len(), 1);

    let scenarios_dir = repo_root().join("benchmarks/private/benchmark-by-llm/scenarios");
    if scenarios_dir.is_dir() {
        let mut count = 0;
        for entry in std::fs::read_dir(&scenarios_dir).unwrap() {
            let path = entry.unwrap().path().join("speedle.spdl");
            if path.is_file() {
                let store = read_spdl_store(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
                assert!(!store.services.is_empty(), "{path:?}");
                count += 1;
            }
        }
        assert!(count >= 1);
    }

    // README.md and docs embedded snippets
    let readme_spdl = "[service.library]\n[policy]\ngrant role librarian read,update book\n[rolepolicy]\ngrant user alice librarian\n";
    let store = parse_spdl_str(readme_spdl, "README.spdl").unwrap();
    assert_eq!(store.services[0].name, "library");
    assert_eq!(store.services[0].policies[0].permissions[0].actions, ["read", "update"]);
    assert_eq!(store.services[0].role_policies[0].roles, ["librarian"]);

    let embedded_spdl = "[service.mysvc]\n[policy]\ngrant user alice get res1\n";
    let store = parse_spdl_str(embedded_spdl, "embedded.spdl").unwrap();
    assert_eq!(store.services[0].name, "mysvc");
}

// Ported from pkg/store/file/check_test.go

#[test]
fn check_spdl_lists_every_error_and_retains_valid() {
    let spdl = "\
[service.orders]
[policy]
GRANT USER alice read /orders
GRANT USER alice approve /orders if amount <=
GRAN USER bob read /orders
[rolepolicy]
GRANT USER carol manager on /orders if a b
[service.hr]
[policy]
GRANT ROLE manager read /hr
";
    let (ps, errs) = check_spdl(spdl.as_bytes(), "p.spdl");
    let got: Vec<&str> = errs.iter().map(|e| e.message.as_str()).collect();
    assert_eq!(
        got,
        [
            "p.spdl:4: Invalid condition: Unexpected end of expression\nGRANT USER alice approve /orders if amount <=\n                                             ^",
            "p.spdl:5: Not found valid effect\nGRAN USER bob read /orders\n^",
            "p.spdl:7: Invalid condition: Cannot transition token types from VARIABLE [a] to VARIABLE [b]\nGRANT USER carol manager on /orders if a b\n                                         ^",
        ]
    );
    assert_eq!(ps.services.len(), 2);
    assert_eq!(ps.services[0].policies.len(), 1);
    assert_eq!(ps.services[1].policies.len(), 1);
}

#[test]
fn check_spdl_section_errors_and_quoted_comments() {
    let (_, errs) = check_spdl_str("[policy]\n[service.a\n[nosuch]\n", "p.spdl");
    assert_eq!(errs.len(), 3);

    let (ps, errs) = check_spdl_str(
        "[service.app]\n[policy]\ngrant user alice read 'book#1' if department == 'R#D' # comment\n",
        "comment.spdl",
    );
    assert!(errs.is_empty(), "{errs:?}");
    let p = &ps.services[0].policies[0];
    assert_eq!(p.condition, "department == 'R#D'");
    assert_eq!(p.permissions[0].resource, "book#1");

    for line in [
        r"grant user 'a\' read 'book#1' # comment",
        r"grant user 'a\' read 'book#1' if x == 'a\' # b' # comment",
    ] {
        let (ps, errs) = check_spdl_str(&format!("[service.app]\n[policy]\n{line}\n"), "q.spdl");
        assert!(errs.is_empty(), "{line}: {errs:?}");
        assert_eq!(ps.services[0].policies[0].permissions[0].resource, "book#1");
    }

    let (_, errs) = check_spdl_str(
        "[service.app]\n[policy]\ngrant user if read 'book#1' # comment\n",
        "quotes.spdl",
    );
    assert_eq!(errs.len(), 1);
    assert!(errs[0]
        .message
        .starts_with(r#"quotes.spdl:3: "if" is a reserved SPDL keyword and cannot be used as a principal name"#));
}

#[test]
fn check_json_parity_errors_and_locations() {
    let store = r#"{"services":[
 {"name":"orders","policies":[
  {"name":"p1","effect":"Deny","permissions":[{"resource":"/o","actions":["read"]}]},
  {"effect":"grant","condition":"amount >"}
 ],"rolePolicies":[{"name":"rp1","effect":"grant"}, {"effect":"deny","roles":["r"],"condition":"(a"}]},
 {"policies":[{"effect":"grant","permissions":[{"resource":"/x"}]}]}
]}"#;
    let (_, errs) = check_json_str(store, "s.json");
    let got: Vec<&str> = errs.iter().map(|e| e.message.as_str()).collect();
    assert_eq!(
        got,
        [
            r#"s.json: service "orders" policy "p1": effect "Deny" is neither "grant" nor "deny""#,
            r#"s.json: service "orders" policy 2: no permissions"#,
            "s.json: service \"orders\" policy 2: invalid condition at character 9: Unexpected end of expression\namount >\n        ^",
            r#"s.json: service "orders" role policy "rp1": no roles"#,
            "s.json: service \"orders\" role policy 2: invalid condition at character 1: Unbalanced parenthesis\n(a\n^",
            "s.json: service 2: no name",
        ]
    );

    let (_, errs) = check_json_str(r#"{"services":[{"name":7}]}"#, "s.json");
    assert_eq!(errs.len(), 1);
    assert_eq!(
        errs[0].message,
        "s.json:1:23: json: cannot unmarshal number into Go struct field Service.services.name of type string"
    );
    assert_eq!((errs[0].line, errs[0].column), (Some(1), Some(23)));

    for (offset, line, col) in [(0, 1, 1), (1, 1, 2), (3, 2, 1), (4, 2, 2), (99, 3, 1)] {
        assert_eq!(line_and_column(b"ab\ncd\n", offset), (line, col));
    }

    // Trailing whitespace is valid
    let (store, errs) = check_json_str("{\"services\":[]}\n\n", "s.json");
    assert!(store.is_some());
    assert!(errs.is_empty());
}

// Targeted coverage for json.rs and spdl_file.rs branches
#[test]
fn targeted_json_and_reader_coverage() {
    struct FailReader;
    impl Read for FailReader {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("boom"))
        }
    }
    let (ps, errs) = check_spdl(FailReader, "fail.spdl");
    assert!(ps.services.is_empty());
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].message, "fail.spdl: boom".trim_start_matches("fail.spdl: "));
    // check_spdl records Diagnostic::new(e.to_string()) directly on read_until error
    assert_eq!(errs[0].message, "boom");

    let err = parse_spdl_reader(FailReader, "fail.spdl").unwrap_err();
    assert_eq!(err.message(), "boom");

    // Quoted control escapes (\a, \b, \v, \f), non-ASCII control/format (\u0085, \u{e0001}),
    // and invalid JSON syntax branches (exponents, single quotes, double quotes).
    let unknown_control = r#"{"services":[{"name":"s","\u0007\u0008\u000b\u000c\u0085\udb40\udc01":1}]}"#;
    let (store, errs) = check_json_str(unknown_control, "u.json");
    assert!(store.is_none());
    assert_eq!(errs.len(), 1);
    assert!(
        errs[0].message.contains(r"\a\b\v\f\u0085\U000e0001"),
        "got: {}",
        errs[0].message
    );

    for (input, expected_substr) in [
        (r#"{"a":1e}"#, "in exponent of numeric literal"),
        (r#"{"a":1E+}"#, "in exponent of numeric literal"),
        (r#"{"a":1e-}"#, "in exponent of numeric literal"),
        (r#"{"a":01}"#, "in numeric literal"),
        (r"{'a':1}", r"invalid character '\'' looking for beginning of object key string"),
        (r#"{"a":1 "b":2}"#, r#"invalid character '"' after object key:value pair"#),
        (r#"{"a":tru"#, "unexpected EOF"),
    ] {
        let (store, errs) = check_json_str(input, "s.json");
        assert!(store.is_none(), "{input}");
        assert_eq!(errs.len(), 1, "{input}");
        assert!(
            errs[0].message.contains(expected_substr),
            "{input}: got {:?}",
            errs[0].message
        );
    }

    // All Kind::go_type and Kind::value mismatch branches
    for (input, expected_msg) in [
        (
            r#"{"functions":[{"resultCachable":"yes"}]}"#,
            "s:1:38: json: cannot unmarshal string into Go struct field Function.functions.resultCachable of type bool",
        ),
        (
            r#"{"functions":[{"resultTTL":"10"}]}"#,
            "s:1:32: json: cannot unmarshal string into Go struct field Function.functions.resultTTL of type int64",
        ),
        (
            r#"{"functions":[{"resultTTL":1.5}]}"#,
            "s:1:31: json: cannot unmarshal number 1.5 into Go struct field Function.functions.resultTTL of type int64",
        ),
        (
            r#"{"functions":[{"resultTTL":99999999999999999999}]}"#,
            "s:1:48: json: cannot unmarshal number 99999999999999999999 into Go struct field Function.functions.resultTTL of type int64",
        ),
        (
            r#"{"services":[{"metadata":123}]}"#,
            "s:1:29: json: cannot unmarshal number into Go struct field Service.services.metadata of type map[string]string",
        ),
        (
            r#"{"services":[{"policies":123}]}"#,
            "s:1:29: json: cannot unmarshal number into Go struct field Service.services.policies of type []*pms.Policy",
        ),
        (
            r#"{"services":[{"rolePolicies":[{"roles":123}]}]}"#,
            "s:1:43: json: cannot unmarshal number into Go struct field RolePolicy.services.rolePolicies.roles of type []string",
        ),
        (
            r#"{"services":[123]}"#,
            "s:1:17: json: cannot unmarshal number into Go struct field PolicyStore.services of type pms.Service",
        ),
        (
            r#"{"services":[{"name":[]}]}"#,
            "s:1:23: json: cannot unmarshal array into Go struct field Service.services.name of type string",
        ),
        (
            r#"{"services":[{"name":{}}]}"#,
            "s:1:23: json: cannot unmarshal object into Go struct field Service.services.name of type string",
        ),
        (
            r#"{"services":[{"name":true}]}"#,
            "s:1:26: json: cannot unmarshal bool into Go struct field Service.services.name of type string",
        ),
        (
            "[]",
            "s:1:2: json: cannot unmarshal array into Go value of type pms.PolicyStore",
        ),
    ] {
        let (store, errs) = check_json_str(input, "s");
        assert!(store.is_none(), "{input}");
        assert_eq!(errs.len(), 1, "{input}");
        assert_eq!(errs[0].message, expected_msg, "{input}");
    }

    // Null defaults for Metadata, Object(Permission), List, Text, Bool, Integer
    let null_store = r#"{
        "functions": [{"name": null, "funcURL": null, "resultCachable": null, "resultTTL": null, "params": null, "metadata": null}],
        "services": [{"name": "svc", "policies": [{"effect": "grant", "permissions": [null], "principals": null, "metadata": null}]}]
    }"#;
    let (store, errs) = check_json_str(null_store, "nulls.json");
    assert!(errs.is_empty(), "{errs:?}");
    let store = store.unwrap();
    assert_eq!(store.functions.len(), 1);
    assert!(!store.functions[0].result_cachable);
    assert_eq!(store.functions[0].result_ttl, 0);
    assert_eq!(store.services[0].policies[0].permissions.len(), 1);
}

// Property-based fuzz parity mirroring FuzzCheckSPDL in pkg/store/file/check_test.go
proptest! {
    #[test]
    fn fuzz_check_spdl_never_panics(s in "\\PC{0,256}") {
        let _ = check_spdl_str(&s, "fuzz.spdl");
    }

    #[test]
    fn fuzz_check_json_never_panics(s in "\\PC{0,256}") {
        let _ = check_json_str(&s, "fuzz.json");
    }
}
