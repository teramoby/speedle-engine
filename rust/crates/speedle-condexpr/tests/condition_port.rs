use speedle_condexpr::{
    condition, CondExprError, EvaluableExpression, ExpressionFunction, Functions, Value,
};
use std::{fs, path::PathBuf, sync::Arc};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

#[test]
fn check_accepts_valid_conditions() {
    for c in [
        "",
        "   ",
        "amount < 5",
        "request_time > '2017-09-04 12:00:00'",
        "a in (1, 2) && !(b == 'x')",
        "IsSubSet(groups, ('a', 'b')) && myFunc(x) > 1",
    ] {
        condition::check(c).unwrap_or_else(|e| panic!("check({c:?}) = {e}"));
    }
}

#[test]
fn check_reports_where_and_error_message() {
    let cases = [
        ("amount <=", "Unexpected end of expression", 9),
        ("amount <=   ", "Unexpected end of expression", 9),
        ("(a > 1", "Unbalanced parenthesis", 0),
        ("a > (b + 1))", "Unbalanced parenthesis", 11),
        (
            "a b",
            "Cannot transition token types from VARIABLE [a] to VARIABLE [b]",
            2,
        ),
        ("a == 'x", "Unclosed string literal", 5),
        ("a === b", "Invalid token: '==='", 2),
        (
            "x > 1.2.3",
            "Unable to parse numeric value '1.2.3' to float64",
            4,
        ),
        (
            "x =~ '['",
            "error parsing regexp: missing closing ]: `[`",
            -1,
        ),
    ];
    for (cond, reason, position) in cases {
        let err = condition::check(cond).expect_err(cond);
        assert_eq!(err.reason, reason, "{cond}");
        assert_eq!(err.position, position, "{cond}");
    }

    let err = condition::ConditionError {
        condition: "amount <=".into(),
        position: 9,
        reason: "Unexpected end of expression".into(),
    };
    assert_eq!(
        err.to_string(),
        "invalid condition at character 10: Unexpected end of expression\namount <=\n         ^"
    );

    let err_neg = condition::ConditionError {
        condition: "x =~ '['".into(),
        position: -1,
        reason: "bad regexp".into(),
    };
    assert_eq!(
        err_neg.to_string(),
        "invalid condition \"x =~ '['\": bad regexp"
    );
}

#[test]
fn called_names_and_escaped_quotes() {
    let got = condition::called_names(
        r#"f(a) && g.h (b) && a in (1) && x == 'k(' && [m(] > 1 && "n(" != y && _p2(z)"#,
    );
    assert_eq!(got, vec!["f", "g.h", "_p2"]);

    // More calls than retries (8) after literals with escaped quotes.
    let mut expr = String::from(r#"x == '\'' && y == "\"" && [v\]w] > 0"#);
    for i in 0..10 {
        expr.push_str(&format!(" && f{i}(a)"));
    }
    condition::check(&expr).unwrap();
    assert_eq!(condition::called_names(&expr).len(), 10);

    // Parses quickly for many functions
    let many: String = (0..2000)
        .map(|i| format!("f{i}(x)"))
        .collect::<Vec<_>>()
        .join(" && ");
    condition::check(&many).unwrap();
}

#[test]
fn names_follow_the_parser() {
    let got = condition::names(
        r#"a.b == 'x\'role' && [us\]er] in (1.5, x) && ro\le > 2 && user\-name == "q" && IN && f(1) && 3.2"#,
    );
    let want = [
        ("a.b", 0, false),
        ("us]er", 20, false),
        ("in", 29, true),
        ("x", 38, false),
        ("role", 44, false),
        ("user-name", 57, false),
        ("IN", 78, true),
        ("f", 84, false),
    ];
    let mapped: Vec<(&str, usize, bool)> = got
        .iter()
        .map(|n| (n.name.as_str(), n.position, n.operator))
        .collect();
    assert_eq!(mapped, want);

    assert!(condition::names("").is_empty());
    // Incomplete escaped bracket keeps trailing backslash in names()
    let incomplete = condition::names(r"[abc\");
    assert_eq!(incomplete.len(), 1);
    assert_eq!(incomplete[0].name, r"abc\");
}

#[test]
fn fuzz_condition_check_corpus_and_invariants() {
    let corpus_path = repo_root().join("pkg/eval/condition/testdata/fuzz/FuzzConditionCheck");
    let mut seeds = vec![
        "x > 0".to_owned(),
        "(x".to_owned(),
        "a === b".to_owned(),
        "IsSubSet(x,('a','b'))".to_owned(),
        "unknown(x)".to_owned(),
        "x == 'R#D'".to_owned(),
        "\\".to_owned(),
    ];
    if let Ok(entries) = fs::read_dir(&corpus_path) {
        for entry in entries.flatten() {
            if let Ok(body) = fs::read_to_string(entry.path()) {
                for line in body.lines() {
                    if let Some(rest) = line.strip_prefix("string(\"") {
                        if let Some(inner) = rest.strip_suffix("\")") {
                            let unescaped = inner.replace("\\\\", "\\").replace("\\\"", "\"");
                            seeds.push(unescaped);
                        }
                    }
                }
            }
        }
    }

    // Add deterministic adversarial inputs
    seeds.extend(
        [
            "",
            "   \t\n",
            "'",
            "\"",
            "[",
            "]",
            "\\",
            "'\\",
            "[\\",
            "(",
            ")",
            "()",
            "((()))",
            "0x",
            "0x_",
            "1..2",
            "a..",
            "a.b.c",
            "true ? 1",
            "true ? : 1",
            "true ? 1 , 2 : 3",
            "1 ??",
            "a =~ '['",
            "a !~ '('",
            "名字 + 'α' == '1α'",
            "a + 'b'\\",
            "fn(1, )",
            "(1) 2",
        ]
        .into_iter()
        .map(ToOwned::to_owned),
    );

    for s in seeds {
        let _ = condition::names(&s);
        let _ = condition::called_names(&s);
        if let Err(err) = condition::check(&s) {
            assert!(
                err.position <= s.chars().count() as isize,
                "invalid position {} for {s:?}",
                err.position
            );
            let _ = err.to_string();
        }
    }
}

#[test]
fn conformance_escaped_function_discovery_and_diagnostic_recovery() {
    let identity: ExpressionFunction = Arc::new(|args| Ok(args[0].clone()));
    for expr in [r"f\oo(x)", r"f\oo(x) && b\ar(y)"] {
        condition::check(expr).unwrap();
        let want_names = if expr == r"f\oo(x)" {
            vec!["oo"]
        } else {
            vec!["oo", "ar"]
        };
        assert_eq!(condition::called_names(expr), want_names);

        let funcs = Functions::from([
            ("foo".to_owned(), identity.clone()),
            ("bar".to_owned(), identity.clone()),
        ]);
        let compiled = EvaluableExpression::new_with_functions(expr, &funcs).unwrap();
        let params = serde_json::json!({"x": true, "y": true});
        assert_eq!(compiled.eval(&params).unwrap(), Value::Bool(true));
    }

    for (expr, resolved) in [
        (r"f\oo(x)", vec!["foo"]),
        (r"f\oo(x) && b\ar(y)", vec!["foo", "bar"]),
    ] {
        let placeholder: ExpressionFunction = Arc::new(|_| Ok(true.into()));
        let mut funcs: Functions = condition::called_names(expr)
            .into_iter()
            .map(|n| (n, placeholder.clone()))
            .collect();
        for name in &resolved {
            let err = EvaluableExpression::new_with_functions(expr, &funcs).unwrap_err();
            match err {
                CondExprError::Expression(e) => {
                    assert_eq!(e.message, format!("Undefined function {name}"));
                }
                other => panic!("unexpected error {other:?}"),
            }
            funcs.insert((*name).to_owned(), placeholder.clone());
        }
        EvaluableExpression::new_with_functions(expr, &funcs).unwrap();
        condition::check(expr).unwrap();
    }
}
