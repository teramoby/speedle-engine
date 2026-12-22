use super::*;

#[test]
fn json_error_locations() {
    for (input, expected) in [
        (r#"{"services":[{"name":"x",}]}"#, "1:26: invalid character '}' looking for beginning of object key string"),
        ("{\"services\":[{\"name\":\"x\",\n \"policies\":[{\"effect\":\"grant\",\"conditon\":\"a\"}]}]}", r#"2:32: json: unknown field "conditon""#),
        (r#"{"services":[]} {"services":[]}"#, "1:17: unexpected data after the policy store"),
        ("{\"services\":[]}\n garbage", "2:2: invalid character 'g' looking for beginning of value"),
        (r#"{"services":[{"name":7}]}"#, "1:23: json: cannot unmarshal number into Go struct field Service.services.name of type string"),
    ] {
        let (store, errors) = check_json_str(input, "s.json");
        assert!(store.is_none());
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].message, format!("s.json:{expected}"));
    }
}

#[test]
fn grouped_subject_and_permissions() {
    let policy = parse_policy(" DENY\t(user\talice\u{2003}from corp, group devs), role admin read,write 'book#1', list expr:/x/.* if x > 0\r\n").unwrap();
    assert_eq!(policy.effect, "deny");
    assert_eq!(
        policy.principals,
        [
            vec!["idd=corp:user:alice", "group:devs"],
            vec!["role:admin"]
        ]
    );
    assert_eq!(policy.permissions.len(), 2);
    assert_eq!(policy.permissions[0].actions, ["read", "write"]);
    assert_eq!(policy.permissions[0].resource, "book#1");
    assert_eq!(policy.permissions[1].resource_expression, "/x/.*");
    assert!(policy.permissions[1].resource.is_empty());
    assert_eq!(policy.condition, "x > 0");
    assert!(policy.id.is_empty());
    for name in ["书籍", "a b", "a,b", "a(b)", "a#b", "a'b", r"a\b"] {
        let p = parse_policy(&format!("grant user a read \"{name}\"")).unwrap();
        assert_eq!(p.permissions[0].resource, name);
    }
}

#[test]
fn role_assignments() {
    let p = parse_role_policy("grant entity bot, user a from org ROLE admin, reader, role ops on doc,expr:^a,EXPR:b,expr:c if inGroup(x)").unwrap();
    assert_eq!(p.roles, ["admin", "reader", "ops"]);
    assert_eq!(p.principals, ["entity:bot", "idd=org:user:a"]);
    assert_eq!(p.resources, ["doc", "EXPR:b"]);
    assert_eq!(p.resource_expressions, ["^a", "c"]);
    assert_eq!(p.condition, "inGroup(x)");
    let p = parse_role_policy("deny role manager employee").unwrap();
    assert!(p.resources.is_empty() && p.resource_expressions.is_empty());
    assert_eq!(
        parse_role_policy("grant user a role")
            .unwrap_err()
            .message(),
        "No role found"
    );
}

#[test]
fn reserved_names_and_indicators() {
    for word in [
        "grant", "DENY", "User", "group", "entity", "role", "from", "on", "IF", "in",
    ] {
        assert!(is_reserved(word));
        for (prefix, suffix, what, role) in [
            ("grant user ", " read /x", "a principal name", false),
            ("deny role x from ", " reader", "an identity domain", true),
            ("grant user a read,", " /x", "an action", false),
            ("grant user a read ", "", "a resource", false),
            ("grant user a role ", "", "a role name", true),
            ("grant user a admin on ", "", "a resource", true),
            (
                "grant user a read /x if 名字 == 1 && ",
                " == 2",
                "a condition attribute or function name",
                false,
            ),
        ] {
            let name = if what.starts_with("a condition") {
                format!("[{word}]")
            } else {
                format!("'{word}'")
            };
            let cmd = format!("{prefix}{name}{suffix}");
            let err = if role {
                parse_role_policy(&cmd).unwrap_err()
            } else {
                parse_policy(&cmd).unwrap_err()
            };
            assert_eq!(err.code(), speedle_api::ErrorCode::UnknownError);
            assert_eq!(err.message(), format!("\"{word}\" is a reserved SPDL keyword and cannot be used as {what}\n{cmd}\n{}^", " ".repeat(prefix.len())));
        }
    }
    for word in ["grant ", "users", "inn", "", "expr:role"] {
        assert!(!is_reserved(word));
    }
    for expr in ["Grant(x)", r"ro\le == 'admin'", "[user] == 1"] {
        let error = parse_policy(&format!("grant user a read /x if {expr}")).unwrap_err();
        assert!(error
            .message()
            .contains("a condition attribute or function name"));
    }
    for expr in [
        "x in ('user','role')",
        "[user.name] == 'x'",
        "x IN ('grant')",
        r"user\-name == 'bob'",
        "ok == true && flag == false",
    ] {
        parse_policy(&format!("grant user a read /x if {expr}")).unwrap();
    }
}

#[test]
fn malformed_statements() {
    for (cmd, message, rest) in [
        (
            "  grantuser a get r",
            "Not found valid effect",
            "grantuser a get r",
        ),
        (
            "grant (user a user b) get r",
            "Principals should be sepereated by commas",
            "user b) get r",
        ),
        ("grant (user a,", "Unexpected EOF found", ""),
        ("grant user a,", "Unexpected EOF found", ""),
        (
            "grant user a from",
            "No idd found after key word \"from\"",
            "",
        ),
        (
            "grant user 'alice read book",
            "Not found principal name",
            "",
        ),
        ("grant user a get,", "Not found action", ""),
        ("grant user a get 'r", "Not found permission", ""),
        ("grant user a get r,", "Not found permission", ""),
        (
            "grant user a get r iff a",
            "Unexpected trailing input",
            "iff a",
        ),
        ("grant user a get r)", "Unexpected trailing input", ")"),
        ("grant user a get r if ", "Unexpected EOF found", ""),
        (
            "grant user 李 get r if 名字 <=",
            "Invalid condition: Unexpected end of expression",
            "",
        ),
    ] {
        let err = parse_policy(cmd).unwrap_err();
        assert_eq!(
            err.message(),
            format!("{message}\n{cmd}\n{}^", " ".repeat(cmd.len() - rest.len()))
        );
    }
    for cmd in [
        "grant (user a, group d) admin",
        "grant user a reader on",
        "grant user a reader on 'book",
        "grant user a reader garbage",
        "grant user a reader if",
        "grant user a reader,",
    ] {
        assert!(parse_role_policy(cmd).is_err(), "{cmd}");
    }
    assert!(parse_policy("grant user a read book if x === 1").is_err());
    assert!(parse_policy("grant user a read book if x =~ '['")
        .unwrap_err()
        .message()
        .starts_with("invalid condition"));
}

#[test]
fn comments_and_merging() {
    let input = r##"[service.app]
[policy]
grant user 'a\' read 'book#1' # trailing
grant user "a'b" read "book#2" IF x == 'a\' # b' # trailing
[service.]
[rolepolicy]
grant user a reader on 'x#1' if z == "a\"#b" # trailing
[service.app]
deny role admin reader
[policy]
grant user a read doc#comment"##;
    let store = parse_spdl_str(input, "p").unwrap();
    assert_eq!(store.services.len(), 2);
    let app = &store.services[0];
    assert_eq!(app.policies.len(), 3);
    assert_eq!(app.policies[0].principals[0][0], "user:a\\");
    assert_eq!(app.policies[0].permissions[0].resource, "book#1");
    assert_eq!(app.policies[1].condition, r"x == 'a\' # b'");
    assert_eq!(app.policies[2].permissions[0].resource, "doc");
    assert_eq!(app.role_policies.len(), 1);
    assert_eq!(app.policies[0].id.len(), 20);
    assert_ne!(app.policies[0].id, app.role_policies[0].id);
    assert_eq!(store.services[1].name, "");
    assert_eq!(
        store.services[1].role_policies[0].condition,
        r##"z == "a\"#b""##
    );
}

#[test]
fn section_diagnostics() {
    let input = "[policy]\n[rolepolicy]\n[service.a\n[nosuch]\n[]\n]x\n[service.hr]\n  grant user a read hr";
    let (_, errors) = check_spdl_str(input, "p");
    assert_eq!(
        errors
            .iter()
            .map(|e| e.message.as_str())
            .collect::<Vec<_>>(),
        [
            "Policy section policy is in wrong service section",
            "Policy section rolepolicy is in wrong service section",
            "Syntax error near [service.a at line 3",
            "Unknown section nosuch",
            "Syntax error near [] at line 5",
            "Syntax error near ]x at line 6",
            "p:8: Wrong policy definition at line 8",
        ]
    );
    assert_eq!((errors[6].line, errors[6].column), (Some(8), Some(3)));
}

#[test]
fn check_recovers_and_load_stops() {
    let input = "[service.orders]\n[policy]\nGRANT USER alice read /orders\nGRANT USER alice approve /orders if amount <=\nGRAN USER bob read /orders\n[rolepolicy]\nGRANT USER carol manager on /orders if a b\n[service.hr]\n[policy]\nGRANT ROLE manager read /hr\n";
    let (store, errors) = check_spdl(input.as_bytes(), "p.spdl");
    assert_eq!(store.services.len(), 2);
    assert!(store.services.iter().all(|s| s.policies.len() == 1));
    assert_eq!(errors.iter().map(|e| e.message.as_str()).collect::<Vec<_>>(), [
        "p.spdl:4: Invalid condition: Unexpected end of expression\nGRANT USER alice approve /orders if amount <=\n                                             ^",
        "p.spdl:5: Not found valid effect\nGRAN USER bob read /orders\n^",
        "p.spdl:7: Invalid condition: Cannot transition token types from VARIABLE [a] to VARIABLE [b]\nGRANT USER carol manager on /orders if a b\n                                         ^",
    ]);
    assert_eq!(
        parse_spdl_str(input, "p.spdl").unwrap_err().message(),
        errors[0].message
    );
}

#[test]
fn json_semantic_diagnostics() {
    let input = r#"{"services":[
        {"name":"orders","policies":[
            {"name":"p1","effect":"Deny","permissions":[{"resource":"/o","actions":["read"]}]},
            {"effect":"grant","condition":"amount >"}
        ],"rolePolicies":[{"name":"rp1","effect":"grant"}, {"effect":"deny","roles":["r"],"condition":"(a"}]},
        {"policies":[{"effect":"grant","permissions":[{"resource":"/x"}]}]},
        null, {"name":"a","policies":[null],"rolePolicies":[null]}
    ]}"#;
    let (store, errors) = check_json_str(input, "s.json");
    assert_eq!(store.unwrap().services.len(), 4);
    assert_eq!(errors.iter().map(|e| e.message.as_str()).collect::<Vec<_>>(), [
        r#"s.json: service "orders" policy "p1": effect "Deny" is neither "grant" nor "deny""#,
        r#"s.json: service "orders" policy 2: no permissions"#,
        "s.json: service \"orders\" policy 2: invalid condition at character 9: Unexpected end of expression\namount >\n        ^",
        r#"s.json: service "orders" role policy "rp1": no roles"#,
        "s.json: service \"orders\" role policy 2: invalid condition at character 1: Unbalanced parenthesis\n(a\n^",
        "s.json: service 2: no name",
        "s.json: service 3: null",
        r#"s.json: service "a" policy 1: null"#,
        r#"s.json: service "a" role policy 1: null"#,
    ]);
}

#[test]
fn valid_json_store() {
    let input = r#"{"functions":[{"name":"f","funcURL":"url","resultTTL":17,"resultCachable":true}],
    "Services":[{"name":"orders","metadata":{"x":"y"},"policies":[
    {"name":"p1","effect":"grant","permissions":[{"resource":"/o","actions":["read"]}],"principals":[["user:alice"]],"condition":"amount <= 5"}],
    "rolePolicies":[{"effect":"deny","roles":["r"],"principals":["user:bob"]}]}]}
    "#;
    let (store, errors) = check_json_str(input, "s");
    assert!(errors.is_empty(), "{errors:?}");
    let store = store.unwrap();
    assert_eq!(store.functions[0].result_ttl, 17);
    assert_eq!(store.services[0].policies[0].principals[0][0], "user:alice");
    assert_eq!(line_and_column(b"ab\ncd\n", 99), (3, 1));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn read_go_fixture() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../pkg/store/file/spdl_test.spdl");
    let store = read_spdl_store(fixture).unwrap();
    assert_eq!(store.services.len(), 2);
    assert_eq!(store.services[0].name, "service1");
    assert_eq!(store.services[1].name, "service2");
}

#[test]
fn json_invalid_tokens() {
    for (data, expected) in [
        ("", "1:1: EOF"),
        ("{", "1:1: unexpected EOF"),
        (
            "{x}",
            "1:2: invalid character 'x' looking for beginning of object key string",
        ),
        (
            r#"{"a":trux}"#,
            "1:9: invalid character 'x' in literal true (expecting 'e')",
        ),
        (
            r#"{"a":1.}"#,
            "1:8: invalid character '}' after decimal point in numeric literal",
        ),
        (
            r#"{"a":"\q"}"#,
            "1:8: invalid character 'q' in string escape code",
        ),
        (
            r#"{"a":"\u0x00"}"#,
            "1:10: invalid character 'x' in \\u hexadecimal character escape",
        ),
        (
            "{\"a\":\"x\n\"}",
            "1:8: invalid character '\\n' in string literal",
        ),
        (
            r#"{"services":[{},]}"#,
            "1:17: invalid character ']' looking for beginning of value",
        ),
    ] {
        let (_, errors) = check_json_str(data, "s");
        assert_eq!(errors[0].message, format!("s:{expected}"));
    }
}

#[test]
fn reader_edges() {
    let input = b"[service.s]\r\n[policy]\r\ngrant user a read good # \xff\r\ngrant user a read \xff\ngrant user a read ok";
    let (store, errors) = check_spdl(&input[..], "s");
    assert_eq!(store.services[0].policies.len(), 2);
    assert_eq!(errors.len(), 1);
    assert!(errors[0].message.starts_with("s:4: Invalid UTF-8\n"));

    struct Broken;
    impl std::io::Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("read failure"))
        }
    }
    assert_eq!(check_json(Broken, "s").1[0].message, "s: read failure");
    assert_eq!(
        parse_spdl_reader(Broken, "s").unwrap_err().message(),
        "read failure"
    );
}

// Shared inputs and expected outcomes from testutil/pdltest/corpus.go.
#[test]
fn grammar_corpus_for_statements_and_files() {
    for (section, cmd, valid) in [
        ("policy", "grant user alice read book", true),
        (
            "policy",
            "DENY (user alice from corp, group devs), entity bot read,write 'book one' if x > 0",
            true,
        ),
        (
            "policy",
            "\tgrant\tuser alice\tread　book\tif\tx > 0\r\n",
            true,
        ),
        (
            "policy",
            "grant user alice read 'book#1' if department == 'R#D'",
            true,
        ),
        ("policy", "grant user \"ali'ce\" read 'book\"one'", true),
        (
            "rolepolicy",
            "grant user alice, group devs role admin, reader on book, expr:^docs/.* if x > 0",
            true,
        ),
        (
            "rolepolicy",
            "grant\tuser\talice admin\ton\tbook\tif\tx > 0",
            true,
        ),
        ("rolepolicy", "grant user alice admin on 'book#1'", true),
        ("policy", "grant user alice read book garbage", false),
        (
            "policy",
            "grant user alice read book iff amount < 10",
            false,
        ),
        ("policy", "grant user alice read book if", false),
        ("policy", "grant user alice read book if  ", false),
        ("policy", "grant user alice read book)", false),
        ("policy", "grant user alice read 'book", false),
        ("policy", "grant user 'alice read book", false),
        ("policy", "grant user '' read book", false),
        ("rolepolicy", "grant user alice admin garbage", false),
        ("rolepolicy", "grant user alice admin iff x > 0", false),
        ("rolepolicy", "grant user alice admin if", false),
        ("rolepolicy", "grant user alice admin on 'book", false),
        ("rolepolicy", "grant user alice admin on", false),
        ("rolepolicy", "grant (user alice, group devs) admin", false),
        ("policy", "grant user alice read book if x === 1", false),
    ] {
        let parsed = match section {
            "policy" => parse_policy(cmd).is_ok(),
            _ => parse_role_policy(cmd).is_ok(),
        };
        assert_eq!(parsed, valid, "{cmd:?}");
        let file = format!("[service.app]\n[{section}]\n{cmd}\n");
        let (_, errors) = check_spdl_str(&file, "corpus.spdl");
        assert_eq!(errors.is_empty(), valid, "{cmd:?}: {errors:?}");
    }
}
