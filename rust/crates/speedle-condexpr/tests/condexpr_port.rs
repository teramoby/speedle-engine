use serde_json::json;
use speedle_api::{ErrorCode, SpeedleError};
use speedle_condexpr::{
    builtin_functions, check_arity, CompileOptions, ComplexityError, CondExprError,
    EvaluableExpression, ExpressionFunction, Functions, MapParameters, OperatorSymbol, Parameters,
    SanitizedParameters, TokenKind, Value, MAX_EXPRESSION_NESTING, MAX_EXPRESSION_TOKENS,
};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::PathBuf,
    sync::Arc,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

fn read_corpus_file(rel: &str) -> Vec<String> {
    let path = repo_root().join(rel);
    let content = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
    let lines: Vec<String> = content
        .lines()
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    assert!(!lines.is_empty(), "{path:?} is empty");
    lines
}

fn corpus_functions() -> Functions {
    let mut funcs = builtin_functions();
    let number: ExpressionFunction = Arc::new(|_| Ok(1.0.into()));
    let open: ExpressionFunction = Arc::new(|_| Ok(true.into()));
    funcs.insert("f".into(), Arc::new(|_| Ok("via delegator".into())));
    funcs.insert("isOpen".into(), open);
    funcs.insert("testsum".into(), number.clone());
    funcs.insert("testsum1".into(), number);
    funcs.insert(
        "boom".into(),
        Arc::new(|_| Err(CondExprError::Evaluation("boom function failed".into()))),
    );
    funcs
}

fn corpus_parameters() -> Vec<Value> {
    let full = json!({
        "x": 5.0, "y": 5.0, "other": false, "a": 5.0, "b": 2.0, "c": 2.0, "d": 3.0,
        "e": ["s1", "s2"], "s": "ab", "n": 5.0, "nums": [5.0],
        "huge": 1.7976931348623157e308_f64, "empty": [], "flag": true,
        "arr": ["a", "b"], "s1": ["BJ", "SZ"],
        "s2": ["BJ"], "hyphen-name": 5.0, "grant": 5.0, "rt_str_attr": "abc",
        "request_user": "admin", "request_groups": ["manager"],
        "request_entity": "user:admin", "request_resource": "/node1/x",
        "request_action": "get", "request_time": 1504516800.0, "request_year": 2017.0,
        "request_month": 11.0, "request_day": 13.0, "request_hour": 14.0,
        "request_weekday": "Monday",
    });
    let mismatched = json!({
        "x": "5", "y": true, "other": 1.0, "a": "text", "b": true, "c": "2", "d": [1.0],
        "e": 7.0, "s": 5.0, "n": "5", "nums": "5", "huge": "huge", "empty": 0.0,
        "flag": 1.0, "arr": "a", "s1": 1.0, "s2": false, "hyphen-name": "5", "grant": "5",
        "rt_str_attr": 5.0, "request_user": 1.0, "request_groups": "manager",
        "request_entity": false, "request_resource": 1.0, "request_action": null,
        "request_time": "now", "request_year": "2017", "request_month": true,
        "request_day": 1.0, "request_hour": "14", "request_weekday": 1.0,
    });
    let with_nil = json!({
        "a": 2.0, "s": "ab", "flag": true, "arr": [], "nilValue": null
    });
    let empty = json!({});
    vec![
        full.into(),
        mismatched.into(),
        with_nil.into(),
        empty.into(),
    ]
}

fn same_result(got: &Value, want: &Value) -> bool {
    match (got.as_f64(), want.as_f64()) {
        (Some(a), Some(b)) if a.is_nan() && b.is_nan() => true,
        _ => got == want,
    }
}

#[test]
fn compile_modes_decide_identically_over_corpus() {
    let mut expressions = read_corpus_file("pkg/eval/testdata/condition-conformance-expressions.txt");
    expressions.extend(read_corpus_file("pkg/eval/testdata/engine-policy-conditions.txt"));

    let funcs = corpus_functions();
    let param_sets = corpus_parameters();
    let mut seen = std::collections::HashSet::new();

    for expr_text in expressions {
        if !seen.insert(expr_text.clone()) {
            continue;
        }
        let kept = EvaluableExpression::new_with_functions_and_options(
            &expr_text,
            &funcs,
            CompileOptions {
                drop_tokens_after_plan: false,
            },
        );
        let dropped = EvaluableExpression::new_with_functions_and_options(
            &expr_text,
            &funcs,
            CompileOptions {
                drop_tokens_after_plan: true,
            },
        );
        match (kept, dropped) {
            (Err(e1), Err(e2)) => {
                assert_eq!(e1.to_string(), e2.to_string(), "{expr_text}");
            }
            (Ok(k), Ok(d)) => {
                assert_eq!(k.input_expression(), expr_text);
                assert_eq!(d.input_expression(), expr_text);
                assert!(!k.tokens().is_empty(), "{expr_text}");
                assert!(d.tokens().is_empty() && d.vars().is_empty(), "{expr_text}");

                let mut k_dropped = k.clone();
                k_dropped.drop_tokens();
                assert!(k_dropped.tokens().is_empty() && k_dropped.vars().is_empty());

                for params in &param_sets {
                    let r1 = k.eval(params);
                    let r2 = d.eval(params);
                    let r3 = k_dropped.eval(params);
                    match (&r1, &r2, &r3) {
                        (Ok(v1), Ok(v2), Ok(v3)) => {
                            assert!(same_result(v1, v2), "{expr_text}: {v1:?} vs {v2:?}");
                            assert!(same_result(v1, v3), "{expr_text}: {v1:?} vs {v3:?}");
                        }
                        (Err(e1), Err(e2), Err(e3)) => {
                            assert_eq!(e1.to_string(), e2.to_string(), "{expr_text}");
                            assert_eq!(e1.to_string(), e3.to_string(), "{expr_text}");
                        }
                        _ => panic!("{expr_text}: mismatched results {r1:?} / {r2:?} / {r3:?}"),
                    }
                }
            }
            (a, b) => panic!("{expr_text}: compile mode mismatch: {a:?} vs {b:?}"),
        }
    }
    assert!(seen.len() >= 100, "corpus covered only {}", seen.len());
}

#[test]
fn compile_modes_edge_cases() {
    let cases = [
        (
            "a == 1 && b == '1' && c == 1.0 && '1' != 1",
            vec![
                json!({"a": 1.0, "b": "1", "c": 1.0}),
                json!({"a": "1", "b": 1.0, "c": "1"}),
            ],
        ),
        ("(0/0) != (0/0) && !((0/0) == (0/0))", vec![json!({})]),
        (
            "(nilValue ?? 7) == 7 && nilValue == nilValue",
            vec![json!({"nilValue": null}), json!({}), json!({"nilValue": 3.0})],
        ),
        (
            "Max(a, b) == 2 && Max(a, 1) == 2 && Max(a, b, 3) == 3 && Sqrt(a) == 2",
            vec![
                json!({"a": 4.0, "b": 2.0}),
                json!({"a": 2.0, "b": 2.0}),
                json!({"a": 1.0, "b": 2.0}),
            ],
        ),
        (
            "s =~ '^a.*' && t =~ '^a.*' && t !~ 'z$' && s =~ '^a.*'",
            vec![
                json!({"s": "abc", "t": "abc"}),
                json!({"s": "abc", "t": "zabc"}),
                json!({"s": 1.0, "t": "abc"}),
            ],
        ),
    ];
    let funcs = corpus_functions();
    for (expr, param_sets) in cases {
        let kept = EvaluableExpression::new_with_functions(expr, &funcs).unwrap();
        let dropped = EvaluableExpression::new_with_functions_and_options(
            expr,
            &funcs,
            CompileOptions {
                drop_tokens_after_plan: true,
            },
        )
        .unwrap();
        for p in param_sets {
            let vp: Value = p.into();
            assert_eq!(kept.eval(&vp).ok(), dropped.eval(&vp).ok(), "{expr}");
        }
    }
}

#[test]
fn shared_expression_evaluates_concurrently_and_concurrent_compiles_share_no_state() {
    let expression =
        "a >= 0 && a < 10 && a != 5 && s == 'x' && s != 'y' && flag && (a > 2 ? s == 'x' : flag)";
    let shared = EvaluableExpression::new(expression).unwrap();
    let workers = 8usize;
    let iterations = 64usize;

    let mut requests = Vec::with_capacity(workers * iterations);
    for worker in 0..workers {
        for i in 0..iterations {
            let s_val = ["x", "y", "z"][i % 3];
            let attrs: Value = json!({
                "a": ((worker + i) % 12) as f64,
                "s": s_val,
                "flag": i % 2 == 0,
            })
            .into();
            let reference = EvaluableExpression::new(expression).unwrap();
            let want = reference.eval(&attrs).unwrap();
            requests.push((attrs, want));
        }
    }

    std::thread::scope(|s| {
        for worker in 0..workers {
            let shared_ref = &shared;
            let reqs_ref = &requests;
            s.spawn(move || {
                for i in 0..iterations {
                    let (attrs, want) = &reqs_ref[worker * iterations + i];
                    let got = shared_ref.eval(attrs).unwrap();
                    assert_eq!(&got, want);
                }
            });
        }
    });

    let expr2 = "a >= 0 && a < 10 && s == 'x' && flag && a >= 0";
    std::thread::scope(|s| {
        for worker in 0..workers {
            s.spawn(move || {
                for _ in 0..iterations {
                    let compiled = EvaluableExpression::new(expr2).unwrap();
                    let params: Value = json!({
                        "a": worker as f64,
                        "s": "x",
                        "flag": true,
                    })
                    .into();
                    assert_eq!(compiled.eval(&params).unwrap(), Value::Bool(true));
                }
            });
        }
    });
}

#[test]
fn drop_tokens_after_plan_differential() {
    // Custom differentialFunctions from compile_options_test.go
    let mut diff_funcs = Functions::new();
    diff_funcs.insert("Sqrt".into(), Arc::new(speedle_condexpr::sqrt));
    diff_funcs.insert("Max".into(), Arc::new(speedle_condexpr::max));
    diff_funcs.insert(
        "obj.Add".into(),
        Arc::new(|args| {
            check_arity(args.len(), 2)?;
            let a = args[0].as_f64().ok_or_else(|| {
                CondExprError::Evaluation("arg 0 is not a number".into())
            })?;
            let b = args[1].as_f64().ok_or_else(|| {
                CondExprError::Evaluation("arg 1 is not a number".into())
            })?;
            Ok((a + b).into())
        }),
    );

    let expressions = [
        "a + 2 * 3 - 4 / 2",
        "(a + b) * 2 == 6",
        "a % 2 == 0",
        "2 ** 3 == 8",
        "2 ** 3 ** 2 == 64",
        "-a == -2",
        "-(a + 1) == -3",
        "1 + 2 == 3",
        "0x10 == 16",
        "1 / (0 * (0 - 1)) < 0",
        "a > 1",
        "a >= 2",
        "a < 3",
        "a <= 2",
        "a == 2",
        "a != 3",
        "s + 'x' == 'abx'",
        "s > 'a'",
        "s >= 'ab'",
        "s < 'b'",
        "s <= 'ab'",
        "s =~ '^a'",
        "s !~ 'z$'",
        "s =~ pattern",
        "s !~ pattern",
        "s =~ badPattern",
        "s =~ 1",
        "a > 1 && flag",
        "a > 5 || flag",
        "!flag",
        "flag && missing",
        "flag || missing",
        "a > 1 ? 'big' : 'small'",
        "a > 1 ? (flag ? 1 : 2) : 3",
        "(nilValue ?? a) == 2",
        "missing ?? a",
        "nilValue ?? a ?? 0",
        "a in (1, 2, 3)",
        "a in arr",
        "'a' in arr",
        "'x' in arr",
        "a & 3",
        "a | 4",
        "a ^ 1",
        "a << 2",
        "a >> 1",
        "~a",
        "-(a * 2)",
        "Sqrt(a)",
        "Max(a, b)",
        "Max(a, b, 3)",
        "Sqrt('x')",
        "Sqrt(missing)",
        "Max()",
        "obj.Number == 2",
        "(obj.Add(a, b)) == 3",
        "obj.Missing == 1",
        "missing == 1",
        "a > missing",
        "missing",
        "a && flag",
        "s - a",
        "a < s",
        "flag + 1",
        "!a",
        "true == flag",
        "nilValue == nilValue",
    ];
    let parameter_sets = [
        json!({"a": 2.0, "b": 1.0, "s": "ab", "flag": true, "pattern": "^a", "badPattern": "[", "arr": ["a", "b"], "obj": {"Number": 2}, "nilValue": null}),
        json!({"a": -1.0, "b": 0.0, "s": "", "flag": false, "pattern": "^z", "badPattern": "[", "arr": [1.0, 2.0], "obj": {"Number": 2}}),
        json!({"a": 3.0, "b": 2.0, "s": "b", "flag": true}),
        json!({"a": "text", "b": true, "s": 5.0, "flag": 1.0}),
        json!({}),
    ];

    for expression in expressions {
        let kept = EvaluableExpression::new_with_functions_and_options(
            expression,
            &diff_funcs,
            CompileOptions::default(),
        )
        .unwrap();
        let dropped = EvaluableExpression::new_with_functions_and_options(
            expression,
            &diff_funcs,
            CompileOptions {
                drop_tokens_after_plan: true,
            },
        )
        .unwrap();
        assert!(!kept.tokens().is_empty(), "{expression}");
        assert!(dropped.tokens().is_empty() && dropped.vars().is_empty());
        assert_eq!(kept.input_expression(), expression);
        assert_eq!(dropped.input_expression(), expression);

        for params in &parameter_sets {
            let vp: Value = params.into();
            let r1 = kept.eval(&vp);
            let r2 = dropped.eval(&vp);
            match (&r1, &r2) {
                (Ok(v1), Ok(v2)) => assert!(same_result(v1, v2), "{expression}: {v1:?} vs {v2:?}"),
                (Err(e1), Err(e2)) => assert_eq!(e1.to_string(), e2.to_string(), "{expression}"),
                _ => panic!("{expression}: {r1:?} vs {r2:?}"),
            }
        }
    }

    // Metadata default vs dropped
    let expr = EvaluableExpression::new("x + 1").unwrap();
    assert_eq!(expr.tokens().len(), 3);
    assert_eq!(expr.vars(), vec!["x"]);
    assert_eq!(expr.eval(&json!({"x": 1.0})).unwrap(), Value::Numeric(2.0));

    let dropped = EvaluableExpression::new_with_functions_and_options(
        "x + 1",
        Functions::new(),
        CompileOptions {
            drop_tokens_after_plan: true,
        },
    )
    .unwrap();
    assert!(dropped.tokens().is_empty());
    assert!(dropped.vars().is_empty());
    assert_eq!(
        dropped.eval(&json!({"x": 1.0})).unwrap(),
        Value::Numeric(2.0)
    );
    assert_eq!(dropped.to_sql().unwrap(), "");
}

#[test]
fn complexity_boundaries() {
    for depth in [MAX_EXPRESSION_NESTING, MAX_EXPRESSION_NESTING + 1] {
        let expr = format!("{}true{}", "(".repeat(depth), ")".repeat(depth));
        let res = EvaluableExpression::new(&expr);
        if depth == MAX_EXPRESSION_NESTING {
            assert_eq!(res.unwrap().eval(&()).unwrap(), Value::Bool(true));
        } else {
            let err = res.unwrap_err();
            assert!(matches!(err, CondExprError::Complexity(_)));
            assert_eq!(
                err.to_string(),
                format!("expression exceeds nesting depth limit {MAX_EXPRESSION_NESTING}")
            );
        }
    }

    // Token count boundary: MAX_EXPRESSION_TOKENS / 2 * 2 - 1 = 32767 tokens -> ok; +2 -> 32769 -> error
    let ok_expr = format!("{}true", "true && ".repeat(MAX_EXPRESSION_TOKENS / 2 - 1));
    assert_eq!(
        EvaluableExpression::new(&ok_expr).unwrap().eval(&()).unwrap(),
        Value::Bool(true)
    );
    let too_many = format!("{}true", "true && ".repeat(MAX_EXPRESSION_TOKENS / 2));
    let err = EvaluableExpression::new(&too_many).unwrap_err();
    assert!(matches!(err, CondExprError::Complexity(_)));

    // Quoted parentheses inside strings do not count toward nesting depth.
    let parens = "(".repeat(MAX_EXPRESSION_NESTING + 1);
    let quoted = format!("'{parens}' == '{parens}'");
    assert_eq!(
        EvaluableExpression::new(&quoted).unwrap().eval(&()).unwrap(),
        Value::Bool(true)
    );

    let cerr = ComplexityError {
        limit: "test",
        maximum: 1,
    };
    assert_eq!(cerr.to_string(), "expression exceeds test limit 1");
    let serr = SpeedleError::from(cerr);
    assert_eq!(serr.code(), ErrorCode::EvalEngineError);
}

#[test]
fn condition_conformance_fork_and_integer_sanitization() {
    let mut funcs = Functions::new();
    funcs.insert(
        "obj.Echo".into(),
        Arc::new(|args| {
            check_arity(args.len(), 1)?;
            let n = i64::try_from(args[0].clone()).map_err(|v| {
                CondExprError::Evaluation(format!("cannot convert {v} to integer"))
            })?;
            Ok((n as f64).into())
        }),
    );
    funcs.insert(
        "obj.Add".into(),
        Arc::new(|args| {
            check_arity(args.len(), 2)?;
            let a = args[0].as_f64().unwrap();
            let b = args[1].as_f64().unwrap();
            Ok((a + b).into())
        }),
    );

    let params = json!({
        "x": 5.0, "s": "abc", "pattern": "^a", "badPattern": "[",
        "nilValue": null, "yes": true, "no": false,
        "obj": {"Number": 5}, "bad": 3
    });

    let cases: &[(&str, Option<Value>, bool)] = &[
        ("0xabcdef == 11259375", Some(true.into()), false),
        ("0 == 0", Some(true.into()), false),
        ("0.5 < 1", Some(true.into()), false),
        ("s =~ pattern", Some(true.into()), false),
        ("s !~ pattern", Some(false.into()), false),
        ("s !~ '^z'", Some(true.into()), false),
        ("s =~ badPattern", None, true),
        ("s !~ badPattern", None, true),
        ("s =~ 1", None, true),
        ("(nilValue ?? x) == 5", Some(true.into()), false),
        ("(x ?? missing) == 5", Some(true.into()), false),
        ("(obj.Add(1)) == 5", None, true),
        ("(obj.Echo(1,2)) == 5", None, true),
        ("(no ? 1 : x) == 5", Some(true.into()), false),
        ("(yes ? x : missing) == 5", Some(true.into()), false),
        ("(x ? 1 : 2) == 1", None, true),
        ("no && missing", Some(false.into()), false),
        ("yes || missing", Some(true.into()), false),
        ("yes && x", None, true),
        ("x && yes", None, true),
        ("no || x", None, true),
        ("x || no", None, true),
        ("s - x", None, true),
        ("x - s", None, true),
        ("!x", None, true),
        ("-s", None, true),
        ("x < s", None, true),
        ("(1+2) * 3 == 9", Some(true.into()), false),
        ("(1 + 'a') == '1a'", Some(true.into()), false),
        ("(true + false) == 1", None, true),
        ("('s' - 1) == 0", None, true),
        ("(1 - 's') == 0", None, true),
        ("('s' < 1)", None, true),
        ("(1 + 2 + 3 + 4 + x) == 15", Some(true.into()), false),
        ("(nilValue ?? nilValue ?? x) == 5", Some(true.into()), false),
        ("obj.Number == 5", Some(true.into()), false),
        // In Rust, dotted callbacks in `Functions` use standard shunting-yard call grouping,
        // so `obj.Echo(5) == 5` evaluates `(obj.Echo(5)) == 5` cleanly (no Go reflection quirk).
        ("obj.Echo(5) == 5", Some(true.into()), false),
        ("(obj.Echo(5)) == 5", Some(true.into()), false),
        ("(obj.Add(2,3)) == 5", Some(true.into()), false),
        ("obj.Echo('bad') == 5", None, true),
        ("obj.Echo() == 5", None, true),
        ("obj.Echo(1,2) == 5", None, true),
        ("obj.Missing", None, true),
        ("bad.Number", None, true),
        ("absent.Number", None, true),
    ];

    for &(expr, ref want, bad) in cases {
        let compiled = EvaluableExpression::new_with_functions(expr, &funcs)
            .unwrap_or_else(|e| panic!("compile {expr}: {e}"));
        let res = compiled.eval(&params);
        if bad {
            assert!(res.is_err(), "{expr}: got {res:?}, want error");
        } else {
            assert_eq!(res.unwrap(), want.clone().unwrap(), "{expr}");
        }
    }

    // Numeric coercions across integer types via SanitizedParameters & MapParameters
    for v in [
        Value::from(5i32),
        Value::from(5u32),
        Value::from(5i64),
        Value::from(5u64),
        Value::from(5.0f64),
        Value::Integer(5),
    ] {
        let mut map = MapParameters::new();
        map.insert("x".into(), v.clone());
        let san = SanitizedParameters::new(&map);
        assert_eq!(san.get("x").unwrap(), Value::Numeric(5.0));
        let exp = EvaluableExpression::new("x == 5").unwrap();
        assert_eq!(exp.eval(&map).unwrap(), Value::Bool(true));
    }

    // Typed array in parameters
    let exp = EvaluableExpression::new("'a' in xs").unwrap();
    assert_eq!(
        exp.eval(&json!({"xs": ["a"]})).unwrap(),
        Value::Bool(true)
    );
}

#[test]
fn parser_errors_diagnostics_and_token_metadata() {
    for s in [
        "0xg",
        "0xffffffffffffffffffff",
        "1.2.3",
        "[unclosed",
        "'unclosed",
        "a..b",
        "a.",
        "unknown(1)",
        "1 === 2",
        "1 +",
        "(1",
        "1)",
        "(1))",
        "1 2",
        "'a' =~ '['",
        "true ?",
        "1 <<",
        "@",
        "\\",
        "abc\\",
        "[abc\\",
        "'abc\\",
        "\"abc\\",
    ] {
        assert!(EvaluableExpression::new(s).is_err(), "accepted {s:?}");
    }

    for (input, want) in [
        ("x == [a", "Unclosed parameter bracket"),
        ("x == 'a", "Unclosed string literal"),
        ("x == 'a\\", "Unexpected end of escape sequence"),
    ] {
        let err = EvaluableExpression::new(input).unwrap_err();
        assert_eq!(err.position(), 5, "{input}");
        assert_eq!(err.to_string(), want, "{input}");
    }

    let expr = EvaluableExpression::new("a ? b : c").unwrap();
    assert_eq!(
        expr.to_sql().unwrap_err().to_string(),
        "Ternary operators are unsupported in SQL output"
    );

    // TokenKind Display and OperatorSymbol helpers
    for kind in [
        TokenKind::Unknown,
        TokenKind::Prefix,
        TokenKind::Numeric,
        TokenKind::Boolean,
        TokenKind::String,
        TokenKind::Pattern,
        TokenKind::Time,
        TokenKind::Variable,
        TokenKind::Function,
        TokenKind::Separator,
        TokenKind::Accessor,
        TokenKind::Comparator,
        TokenKind::LogicalOp,
        TokenKind::Modifier,
        TokenKind::Clause,
        TokenKind::ClauseClose,
        TokenKind::Ternary,
    ] {
        assert!(!kind.to_string().is_empty());
    }
    assert_eq!(TokenKind::ClauseClose.to_string(), "CLAUSE_CLOSE");

    for op in [
        OperatorSymbol::Separate,
        OperatorSymbol::TernaryTrue,
        OperatorSymbol::TernaryFalse,
        OperatorSymbol::Coalesce,
        OperatorSymbol::Or,
        OperatorSymbol::And,
        OperatorSymbol::Eq,
        OperatorSymbol::Neq,
        OperatorSymbol::Gt,
        OperatorSymbol::Lt,
        OperatorSymbol::Gte,
        OperatorSymbol::Lte,
        OperatorSymbol::Req,
        OperatorSymbol::Nreq,
        OperatorSymbol::In,
        OperatorSymbol::BitwiseAnd,
        OperatorSymbol::BitwiseOr,
        OperatorSymbol::BitwiseXor,
        OperatorSymbol::BitwiseLshift,
        OperatorSymbol::BitwiseRshift,
        OperatorSymbol::Plus,
        OperatorSymbol::Minus,
        OperatorSymbol::Multiply,
        OperatorSymbol::Divide,
        OperatorSymbol::Modulus,
        OperatorSymbol::Exponent,
        OperatorSymbol::Negate,
        OperatorSymbol::Invert,
        OperatorSymbol::BitwiseNot,
        OperatorSymbol::Value,
        OperatorSymbol::Literal,
        OperatorSymbol::Noop,
        OperatorSymbol::Functional,
        OperatorSymbol::Access,
    ] {
        assert!(!op.as_str().is_empty());
        assert_eq!(op.to_string(), op.as_str());
        assert!(op.precedence() >= 1 && op.precedence() <= 12);
    }

    let exp = EvaluableExpression::new("x + y").unwrap();
    assert_eq!(exp.input_expression(), "x + y");
    assert_eq!(exp.vars(), vec!["x", "y"]);
    assert_eq!(exp.tokens().len(), 3);
    assert_eq!(exp.tokens()[0].operator(), None);
    assert_eq!(exp.tokens()[1].operator(), Some(OperatorSymbol::Plus));

    // Signed zero elision & negation checks
    for expr_str in [
        "1 / (0 * (0 - 1)) < 0",
        "1 / (0 - 0) > 0",
        "1 / (0 - 0) > 0 && 1 / (0 * (0 - 1)) < 0",
        "0 == 0 && 1 / -0 < 0",
    ] {
        assert_eq!(
            EvaluableExpression::new(expr_str).unwrap().eval(&()).unwrap(),
            Value::Bool(true),
            "{expr_str}"
        );
    }
}

#[test]
fn benchmark_condition_fixtures_smoke() {
    fn benchmark_condition(comparisons: usize) -> String {
        (0..comparisons)
            .map(|i| match i % 3 {
                0 => format!("a >= {}", i % 2),
                1 => format!("b < {}", i + 2),
                _ => "s == 'x'".to_owned(),
            })
            .collect::<Vec<_>>()
            .join(" && ")
    }
    let params = BTreeMap::from([
        ("a".to_owned(), Value::Numeric(1.0)),
        ("b".to_owned(), Value::Numeric(0.0)),
        ("s".to_owned(), Value::String("x".into())),
    ]);
    for count in [2, 20, 111] {
        let cond = benchmark_condition(count);
        let expr = EvaluableExpression::new(&cond).unwrap();
        assert_eq!(expr.eval(&params).unwrap(), Value::Bool(true));
    }
    let _ = HashMap::<String, Value>::new();
}
