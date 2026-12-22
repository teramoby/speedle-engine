use proptest::prelude::*;
use speedle_api::{pms, ErrorCode};
use speedle_pdl::{is_reserved, parse_policy, parse_role_policy};

// Ported from pkg/pdl/pdl_test.go

#[test]
fn pdl_effect_positive_and_negative() {
    for (cmd, want) in [
        ("grant user alice read book", pms::GRANT),
        ("deny user alice read book", pms::DENY),
        ("GRANT user alice read book", pms::GRANT),
        ("DENY user alice read book", pms::DENY),
        ("Grant user alice read book", pms::GRANT),
        ("Deny user alice read book", pms::DENY),
        ("  Grant user alice read book", pms::GRANT),
        ("  Deny user alice read book", pms::DENY),
        ("\t\tGrant user alice read book", pms::GRANT),
        ("\t\tDeny user alice read book", pms::DENY),
    ] {
        let p = parse_policy(cmd).unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
        assert_eq!(p.effect, want, "{cmd:?}");
    }

    for cmd in [
        "",
        " ",
        "grent user alice read book",
        "Dany user alice read book",
        "grantuser alice read book",
        "denyuser alice read book",
        "grant, user alice read book",
        "deny, user alice read book",
    ] {
        let err = parse_policy(cmd).unwrap_err();
        assert!(
            err.message().starts_with("Not found valid effect"),
            "{cmd:?}: {}",
            err.message()
        );
    }
}

#[test]
fn pdl_principals_matrix() {
    let cases: &[(&str, &[&[&str]])] = &[
        ("grant user yufei.yu list r", &[&["user:yufei.yu"]]),
        ("grant    user      yufei.yu list r", &[&["user:yufei.yu"]]),
        ("grant group Developers list r", &[&["group:Developers"]]),
        (
            "grant    group      Developers list r",
            &[&["group:Developers"]],
        ),
        ("grant role Dev list r", &[&["role:Dev"]]),
        ("grant    role     Dev list r", &[&["role:Dev"]]),
        ("grant USER yufei.yu list r", &[&["user:yufei.yu"]]),
        ("grant    USER      yufei.yu list r", &[&["user:yufei.yu"]]),
        ("grant Group Developers list r", &[&["group:Developers"]]),
        (
            "grant    Group      Developers list r",
            &[&["group:Developers"]],
        ),
        ("grant RoLE Dev list r", &[&["role:Dev"]]),
        ("grant    RoLE     Dev list r", &[&["role:Dev"]]),
        ("grant entity svc1 list r", &[&["entity:svc1"]]),
        ("grant ENTITY svc1 list r", &[&["entity:svc1"]]),
        (r#"grant user "Yufei Yu" list r"#, &[&["user:Yufei Yu"]]),
        ("grant user 'Yufei Yu' list r", &[&["user:Yufei Yu"]]),
        (
            "grant user yufei.yu, user william.cai, user jiexiang.fu list r",
            &[
                &["user:yufei.yu"],
                &["user:william.cai"],
                &["user:jiexiang.fu"],
            ],
        ),
        (
            "grant user yufei.yu from cisco, user william.cai, user jiexiang.fu from oracle list r",
            &[
                &["idd=cisco:user:yufei.yu"],
                &["user:william.cai"],
                &["idd=oracle:user:jiexiang.fu"],
            ],
        ),
        (
            "grant user 'Yufei Yu', user 'William Cai', user 'Bill Fu' list r",
            &[&["user:Yufei Yu"], &["user:William Cai"], &["user:Bill Fu"]],
        ),
        (
            "grant user 'Yufei Yu',group Developers  ,   role 'Dev' list r",
            &[&["user:Yufei Yu"], &["group:Developers"], &["role:Dev"]],
        ),
        ("grant (user william) list r", &[&["user:william"]]),
        (
            "grant (user william,group employee) list r",
            &[&["user:william", "group:employee"]],
        ),
        (
            "grant      (     user      william     ,     group     employee     )     list r",
            &[&["user:william", "group:employee"]],
        ),
        (
            "grant (user william,group employee),role finance list r",
            &[&["user:william", "group:employee"], &["role:finance"]],
        ),
        (
            "grant    (    user    william    ,   group   employee   )   ,   role    finance    list r",
            &[&["user:william", "group:employee"], &["role:finance"]],
        ),
        (
            "grant role finance,(user william,group employee) list r",
            &[&["role:finance"], &["user:william", "group:employee"]],
        ),
        (
            "grant     role    finance   ,   (   user    william   ,   group    employee   )    list r",
            &[&["role:finance"], &["user:william", "group:employee"]],
        ),
        (
            "grant (role finance),(user william,group employee) list r",
            &[&["role:finance"], &["user:william", "group:employee"]],
        ),
        (
            "grant   (   role    finance  )  ,   (   user    william   ,   group    employee   )    list r",
            &[&["role:finance"], &["user:william", "group:employee"]],
        ),
        (
            "grant (role finance,role erp),(user william,group employee) list r",
            &[
                &["role:finance", "role:erp"],
                &["user:william", "group:employee"],
            ],
        ),
        (
            "grant   (   role    finance    ,    role   erp    )  ,   (   user    william   ,   group    employee   )    list r",
            &[
                &["role:finance", "role:erp"],
                &["user:william", "group:employee"],
            ],
        ),
    ];

    for &(cmd, want) in cases {
        let got = parse_policy(cmd).unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
        let expected: Vec<Vec<String>> = want
            .iter()
            .map(|g| g.iter().map(|s| (*s).to_owned()).collect())
            .collect();
        assert_eq!(got.principals, expected, "{cmd:?}");
        assert_eq!(got.permissions[0].actions, ["list"]);
        assert_eq!(got.permissions[0].resource, "r");
    }
}

#[test]
fn pdl_roles_permissions_resources_conditions() {
    for (cmd, want_roles) in [
        ("grant user u Role1 on r", vec!["Role1"]),
        ("grant user u        Role1 on r", vec!["Role1"]),
        (
            "grant user u Role1,Role2,Role3 on r",
            vec!["Role1", "Role2", "Role3"],
        ),
        (
            "grant user u    Role1,   Role2    ,Role3   ,  Role4 on r",
            vec!["Role1", "Role2", "Role3", "Role4"],
        ),
        ("grant user u role Role1 on r", vec!["Role1"]),
        (
            "grant user u    role Role1,   role Role2    , role Role3   ,  role Role4 on r",
            vec!["Role1", "Role2", "Role3", "Role4"],
        ),
    ] {
        let rp = parse_role_policy(cmd).unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
        assert_eq!(rp.roles, want_roles, "{cmd:?}");
        assert_eq!(rp.resources, ["r"]);
    }

    for (cmd, want_actions, want_res) in [
        ("grant user u get core/pods", vec!["get"], "core/pods"),
        ("grant user u    get core/pods", vec!["get"], "core/pods"),
        (
            "grant user u get,list,watch core/pods",
            vec!["get", "list", "watch"],
            "core/pods",
        ),
        (
            "grant user u get, list , watch core/pods",
            vec!["get", "list", "watch"],
            "core/pods",
        ),
        (
            "grant user u get, list , watch 'res with whitespace'",
            vec!["get", "list", "watch"],
            "res with whitespace",
        ),
    ] {
        let p = parse_policy(cmd).unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
        assert_eq!(p.permissions.len(), 1);
        assert_eq!(p.permissions[0].actions, want_actions);
        assert_eq!(p.permissions[0].resource, want_res);
    }

    for (cmd, want_resources) in [
        (
            "grant user u r ON c1/default/core/pods/*",
            vec!["c1/default/core/pods/*"],
        ),
        (
            "grant user u r on c1/default/core/pods/*",
            vec!["c1/default/core/pods/*"],
        ),
        (
            "grant user u r ON       c1/default/core/pods/*",
            vec!["c1/default/core/pods/*"],
        ),
        (
            "grant user u r ON c1/default/core/pods/*,c2/test/core/pods/*",
            vec!["c1/default/core/pods/*", "c2/test/core/pods/*"],
        ),
        ("grant user u r ON r1, r2,r3", vec!["r1", "r2", "r3"]),
    ] {
        let rp = parse_role_policy(cmd).unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
        assert_eq!(rp.resources, want_resources, "{cmd:?}");
    }

    for (cmd, want_cond) in [
        ("grant user u a r if a==3", "a==3"),
        ("grant user u a r IF a==3", "a==3"),
        ("grant user u a r if        a==3      ", "a==3"),
        ("grant user u a r if a == 3", "a == 3"),
        ("grant user u a r if a == 3 &&   b == 4     ", "a == 3 &&   b == 4"),
    ] {
        let p = parse_policy(cmd).unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
        assert_eq!(p.condition, want_cond, "{cmd:?}");
    }

    let full = parse_policy("grant user  user_bool_equal1   get,del res_equal1 if x == false").unwrap();
    assert_eq!(full.principals, [["user:user_bool_equal1"]]);
    assert_eq!(full.permissions[0].actions, ["get", "del"]);
    assert_eq!(full.permissions[0].resource, "res_equal1");
    assert_eq!(full.condition, "x == false");
}

#[test]
fn pdl_invalid_condition_points_into_the_line() {
    let err = parse_policy("grant user alice approve /data1 if amount <=").unwrap_err();
    assert_eq!(
        err.message(),
        "Invalid condition: Unexpected end of expression\n\
         grant user alice approve /data1 if amount <=\n                                            ^"
    );

    let err = parse_role_policy("grant user alice manager on /x if (a > 1").unwrap_err();
    assert_eq!(
        err.message(),
        "Invalid condition: Unbalanced parenthesis\n\
         grant user alice manager on /x if (a > 1\n                                  ^"
    );

    let err = parse_policy("grant user alice read /x if x =~ '['").unwrap_err();
    assert!(
        err.message().contains("invalid condition"),
        "got: {}",
        err.message()
    );
}

// Ported from pkg/pdl/parse_table_test.go

#[test]
fn parse_policy_forms_and_json_round_trip() {
    let p1 =
        parse_policy("grant user alice from corp get,put res1, list expr:/docs/.* if a > 1  ")
            .unwrap();
    assert_eq!(
        p1,
        pms::Policy {
            effect: "grant".into(),
            principals: vec![vec!["idd=corp:user:alice".into()]],
            permissions: vec![
                pms::Permission {
                    resource: "res1".into(),
                    actions: vec!["get".into(), "put".into()],
                    ..Default::default()
                },
                pms::Permission {
                    resource_expression: "/docs/.*".into(),
                    actions: vec!["list".into()],
                    ..Default::default()
                },
            ],
            condition: "a > 1".into(),
            ..Default::default()
        }
    );
    let json = serde_json::to_string(&p1).unwrap();
    let decoded: pms::Policy = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, p1);

    let p2 = parse_policy("DENY ( group devs , entity bot ), role admin delete 'my res'").unwrap();
    assert_eq!(
        p2,
        pms::Policy {
            effect: "deny".into(),
            principals: vec![
                vec!["group:devs".into(), "entity:bot".into()],
                vec!["role:admin".into()],
            ],
            permissions: vec![pms::Permission {
                resource: "my res".into(),
                actions: vec!["delete".into()],
                ..Default::default()
            }],
            ..Default::default()
        }
    );
}

#[test]
fn parse_policy_errors_table() {
    for cmd in [
        "",
        "permit user a get r",
        "grant ",
        "grant user",
        "grant user a",
        "grant user a get",
        "grant user a get r,",
        "grant user a get r, list",
        "grant user a get, r",
        "grant thing a get r",
        "grant user a from",
        "grant (",
        "grant ( ",
        "grant ()",
        "grant (user a",
        "grant (user a user b) get r",
        "grant (user a,",
        "grant (user a, nobody) get r",
        "grant user a, ",
        "grant user a, nobody get r",
        "grant user a get r if ",
    ] {
        assert!(parse_policy(cmd).is_err(), "{cmd:?} unexpectedly succeeded");
    }
}

#[test]
fn parse_role_policy_forms_and_errors_table() {
    let rp1 = parse_role_policy(
        "grant user alice, group devs role admin, role ops on res1, expr:/x/.* if b == 'c'",
    )
    .unwrap();
    assert_eq!(
        rp1,
        pms::RolePolicy {
            effect: "grant".into(),
            principals: vec!["user:alice".into(), "group:devs".into()],
            roles: vec!["admin".into(), "ops".into()],
            resources: vec!["res1".into()],
            resource_expressions: vec!["/x/.*".into()],
            condition: "b == 'c'".into(),
            ..Default::default()
        }
    );

    let rp2 = parse_role_policy("deny entity bot reader").unwrap();
    assert_eq!(
        rp2,
        pms::RolePolicy {
            effect: "deny".into(),
            principals: vec!["entity:bot".into()],
            roles: vec!["reader".into()],
            ..Default::default()
        }
    );

    for cmd in [
        "",
        "grant",
        "grant user",
        "grant user a",
        "grant user a,",
        "grant user a, nobody r",
        "grant user a role",
        "grant user a r,",
        "grant user a r on res,",
    ] {
        assert!(
            parse_role_policy(cmd).is_err(),
            "{cmd:?} unexpectedly succeeded"
        );
    }
}

// Ported from pkg/pdl/reserved_test.go

#[test]
fn reserved_words_rejected_with_exact_indicators() {
    for (kind, cmd, word, what, caret) in [
        ("policy", "grant user role read /x", "role", "a principal name", "           ^"),
        ("policy", "grant group USER read /x", "USER", "a principal name", "            ^"),
        ("policy", "grant entity 'grant' read /x", "grant", "a principal name", "             ^"),
        ("policy", r#"grant (user a, role "Deny") read /x"#, "Deny", "a principal name", "                    ^"),
        ("rolepolicy", "deny role user manager", "user", "a principal name", "          ^"),
        ("policy", "grant user a from on read /x", "on", "an identity domain", "                  ^"),
        ("policy", "grant user william role manager", "role", "an action", "                   ^"),
        ("policy", "grant user a read,From /x", "From", "an action", "                  ^"),
        ("policy", "grant user a read entity", "entity", "a resource", "                  ^"),
        ("policy", "grant user a read /x, if /y", "if", "an action", "                      ^"),
        ("policy", "grant user a read /x, write 'in'", "in", "a resource", "                            ^"),
        ("rolepolicy", "grant user a role group", "group", "a role name", "                  ^"),
        ("rolepolicy", "grant user a manager, 'if'", "if", "a role name", "                      ^"),
        ("rolepolicy", "grant user a role role", "role", "a role name", "                  ^"),
        ("rolepolicy", "grant user a manager on user", "user", "a resource", "                        ^"),
        ("policy", "grant user a read /x if role == 'admin'", "role", "a condition attribute or function name", "                        ^"),
        ("policy", "grant user a read /x if [user] == 'bob'", "user", "a condition attribute or function name", "                        ^"),
        ("policy", "grant user a read /x if amount > 1 && Grant(x)", "Grant", "a condition attribute or function name", "                                      ^"),
        ("policy", "grant user a read /x if Entity > 1", "Entity", "a condition attribute or function name", "                        ^"),
        ("policy", r"grant user a read /x if ro\le == 'admin'", "role", "a condition attribute or function name", "                        ^"),
        ("rolepolicy", "grant user a manager if [from] > 1", "from", "a condition attribute or function name", "                        ^"),
    ] {
        let err = if kind == "policy" {
            parse_policy(cmd).unwrap_err()
        } else {
            parse_role_policy(cmd).unwrap_err()
        };
        assert_eq!(err.code(), ErrorCode::UnknownError);
        let want = format!(
            "\"{word}\" is a reserved SPDL keyword and cannot be used as {what}\n{cmd}\n{caret}"
        );
        assert_eq!(err.message(), want, "{kind} {cmd:?}");
    }
}

#[test]
fn role_prefix_disambiguation_and_non_reserved_contexts() {
    assert!(parse_policy("grant user william role manager").is_err());
    let rp = parse_role_policy("grant user william role manager").unwrap();
    assert_eq!(rp.roles, ["manager"]);
    assert_eq!(rp.principals, ["user:william"]);

    for cmd in [
        "GRANT USER users FROM domain READ /role/user",
        "grant group roles read,update grants if user_name == 'role' && x in ('user', 'deny')",
        "deny (user alice from corp, group admins), role owner delete /x if department IN ('grant')",
        "grant user a read /x if request_user == 'in' && [user.name] == 'x'",
        "grant user a read /x if amount > 1.5 && name =~ '^role'",
        r"grant user a read /x if user\-name == 'bob'",
    ] {
        parse_policy(cmd).unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    }

    for cmd in [
        "grant user alice role admin, ROLE ops on /books, expr:/role/.* if inGroup(x)",
        "grant role manager employee",
    ] {
        parse_role_policy(cmd).unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    }

    for w in [
        "grant", "DENY", "User", "group", "entity", "role", "from", "on", "IF", "in", "uſer",
        "UſER",
    ] {
        assert!(is_reserved(w), "{w:?} should be reserved");
    }
    for w in ["users", "roles", "", "inn", "grant ", "expr:role"] {
        assert!(!is_reserved(w), "{w:?} should not be reserved");
    }
}

// Ported from pkg/pdl/strict_test.go

#[test]
fn quoted_whitespace_and_generated_names_round_trip() {
    let p = parse_policy(
        "grant\t(user\talice\u{2003}from\tcorp, group devs), role admin\tread,write\t'book#1'\tif\tx > 0\r\n",
    )
    .unwrap();
    assert_eq!(
        p.principals,
        [
            vec!["idd=corp:user:alice", "group:devs"],
            vec!["role:admin"]
        ]
    );
    assert_eq!(p.condition, "x > 0");
    assert_eq!(p.permissions[0].resource, "book#1");
    let round_trip: pms::Policy =
        serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
    assert_eq!(round_trip, p);

    let p2 = parse_policy(r#"grant user "ali'ce" read 'book"one'"#).unwrap();
    assert_eq!(p2.principals[0][0], "user:ali'ce");
    assert_eq!(p2.permissions[0].resource, r#"book"one"#);

    for name in [
        "book", "书籍", "a b", "a#b", "a,b", "a(b)", r#"a"b"#, "a'b", r"a\b",
    ] {
        let quote = if name.contains('\'') { '"' } else { '\'' };
        let cmd = format!("grant user alice read {quote}{name}{quote}");
        let p = parse_policy(&cmd).unwrap_or_else(|e| panic!("{name:?}: {e}"));
        assert_eq!(p.permissions[0].resource, name);
    }
}

// Property-based fuzz parity mirroring FuzzParseStatements in pkg/pdl/strict_test.go
proptest! {
    #[test]
    fn fuzz_parse_statements_invariants(text in "\\PC{0,256}") {
        if let Ok(p) = parse_policy(&text) {
            prop_assert!(!p.permissions.is_empty());
            prop_assert!(!p.principals.is_empty());
            prop_assert!(p.effect == "grant" || p.effect == "deny");
            if p.condition.is_empty() {
                let trailing = format!("{text} ) trailing");
                prop_assert!(parse_policy(&trailing).is_err());
            }
        }
        if let Ok(rp) = parse_role_policy(&text) {
            prop_assert!(!rp.roles.is_empty());
            prop_assert!(!rp.principals.is_empty());
            prop_assert!(rp.effect == "grant" || rp.effect == "deny");
        }
    }
}
