use serde::Deserialize;
use serde_json::json;
use speedle_condexpr::{
    builtin_functions, condition, EvaluableExpression, ExpressionFunction, Functions, Value,
};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::PathBuf,
    process::Command,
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
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {path:?}: {e}"))
        .lines()
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect()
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
        Arc::new(|_| Err(speedle_condexpr::CondExprError::Evaluation("boom function failed".into()))),
    );
    funcs
}

fn operator_error(value: &str, op: &str) -> String {
    match op {
        "!" => format!("Value '{value}' cannot be used with the prefix '{op}'"),
        "&&" | "||" => {
            format!("Value '{value}' cannot be used with the logical operator '{op}', it is not a bool")
        }
        "+" | "-" | "*" | "/" | "%" => {
            format!("Value '{value}' cannot be used with the modifier '{op}', it is not a number")
        }
        _ => format!("Value '{value}' cannot be used with the comparator '{op}', it is not a number"),
    }
}

fn builtin_error(name: &str) -> String {
    let usage = match name {
        "Sqrt" => "Usage: Sqrt(x)",
        "Max" => "Usage: Max(x1, x2, ...), xi must be numeric",
        "Min" => "Usage: Min(x1, x2, ...), xi must be numeric",
        "Sum" => "Usage: Sum(x1, x2, ...), xi must be numeric",
        "Avg" => "Usage: Avg(x1, x2, ...), xi must be finite numeric",
        "IsSubSet" => "Usage: IsSubSet(S1, S2) - homogeneous scalar sets required",
        _ => unreachable!(),
    };
    format!("SPDL-2003 {usage}")
}

#[test]
fn eval_condition_conformance_matrix() {
    let funcs = corpus_functions();
    let operators = [
        "+", "-", "*", "/", "%", "==", "!=", ">", ">=", "<", "<=", "=~", "in", "&&", "||", "!",
    ];

    struct Case {
        name: String,
        expression: String,
        want: bool,
        compile_err: Option<String>,
        runtime_err: Option<String>,
        attrs: serde_json::Value,
    }

    let mut cases = Vec::new();

    let add_type_cases = |cases: &mut Vec<Case>,
                          typ_name: &str,
                          val: serde_json::Value,
                          val_str: &str,
                          pairs: &[(&str, (&str, &str))]| {
        let pair_map: BTreeMap<&str, (&str, &str)> = pairs.iter().copied().collect();
        for &op in &operators {
            let (pos, neg) = if let Some(&p) = pair_map.get(op) {
                p
            } else if op == "!" {
                ("!x", "!(x + x)")
            } else {
                // Use leak-free owned strings below
                ("", "")
            };
            for (i, expr_tpl) in [pos, neg].into_iter().enumerate() {
                let expression = if expr_tpl.is_empty() {
                    if i == 0 {
                        format!("x {op} x")
                    } else {
                        format!("x {op} other")
                    }
                } else {
                    expr_tpl.to_owned()
                };
                let ok = pair_map.contains_key(op);
                let want = ok && i == 0;
                let runtime_err = if ok {
                    None
                } else {
                    let mut v = val_str;
                    let mut err_op = op;
                    if op == "!" && i == 1 {
                        match typ_name {
                            "string" => v = "aa",
                            "numeric" | "datetime" => v = "10",
                            "array" => err_op = "+",
                            _ => {}
                        }
                    }
                    Some(operator_error(v, err_op))
                };
                cases.push(Case {
                    name: format!("2.1/{typ_name}/{op}/{i}"),
                    expression,
                    want,
                    compile_err: None,
                    runtime_err,
                    attrs: json!({"x": val, "other": false}),
                });
            }
        }
    };

    add_type_cases(
        &mut cases,
        "string",
        json!("a"),
        "a",
        &[
            ("+", ("x + 'b' == 'ab'", "x + 'b' == 'ac'")),
            ("==", ("x == 'a'", "x == 'b'")),
            ("!=", ("x != 'b'", "x != 'a'")),
            (">", ("x > 'A'", "x > 'b'")),
            (">=", ("x >= 'a'", "x >= 'b'")),
            ("<", ("x < 'b'", "x < 'a'")),
            ("<=", ("x <= 'a'", "x <= 'A'")),
            ("=~", ("x =~ '^a$'", "x =~ '^b$'")),
            ("in", ("x in ('a', 'b')", "x in ('b', 'c')")),
        ],
    );
    add_type_cases(
        &mut cases,
        "numeric",
        json!(5.0),
        "5",
        &[
            ("+", ("x + 2 == 7", "x + 2 == 8")),
            ("-", ("x - 2 == 3", "x - 2 == 4")),
            ("*", ("x * 2 == 10", "x * 2 == 11")),
            ("/", ("x / 2 == 2.5", "x / 2 == 3")),
            ("%", ("x % 2 == 1", "x % 2 == 0")),
            ("==", ("x == 5", "x == 6")),
            ("!=", ("x != 6", "x != 5")),
            (">", ("x > 4", "x > 5")),
            (">=", ("x >= 5", "x >= 6")),
            ("<", ("x < 6", "x < 5")),
            ("<=", ("x <= 5", "x <= 4")),
            ("in", ("x in (4, 5)", "x in (4, 6)")),
        ],
    );
    add_type_cases(
        &mut cases,
        "bool",
        json!(true),
        "true",
        &[
            ("==", ("x == true", "x == false")),
            ("!=", ("x != false", "x != true")),
            ("&&", ("x && true", "x && false")),
            ("||", ("x || false", "false || !x")),
            ("!", ("!(!x)", "!x")),
            ("in", ("x in (true, false)", "x in (false, false)")),
        ],
    );
    add_type_cases(
        &mut cases,
        "datetime",
        json!(5.0), // 1970-01-01T00:00:05Z as Unix timestamp
        "5",
        &[
            ("+", ("x + 2 == 7", "x + 2 == 8")),
            ("-", ("x - 2 == 3", "x - 2 == 4")),
            ("*", ("x * 2 == 10", "x * 2 == 11")),
            ("/", ("x / 2 == 2.5", "x / 2 == 3")),
            ("%", ("x % 2 == 1", "x % 2 == 0")),
            ("==", ("x == 5", "x == 6")),
            ("!=", ("x != 6", "x != 5")),
            (">", ("x > 4", "x > 5")),
            (">=", ("x >= 5", "x >= 6")),
            ("<", ("x < 6", "x < 5")),
            ("<=", ("x <= 5", "x <= 4")),
            ("in", ("x in (4, 5)", "x in (4, 6)")),
        ],
    );
    add_type_cases(
        &mut cases,
        "array",
        json!([4.0, 5.0]),
        "[4 5]",
        &[
            ("in", ("5 in x", "6 in x")),
            ("==", ("x == x", "x == 5")),
            ("!=", ("x != 5", "x != x")),
        ],
    );

    // Mismatch matrix
    for kind in ["string", "numeric", "bool", "datetime"] {
        let (val, other) = match kind {
            "string" => (json!("5"), json!(5.0)),
            "bool" => (json!(true), json!("5")),
            _ => (json!(5.0), json!("5")),
        };
        for op in ["==", "!=", ">", ">=", "<", "<=", "=~", "&&", "||"] {
            let want = op == "!=" || (kind == "bool" && op == "||");
            let runtime_err = if op != "==" && op != "!=" && !(kind == "bool" && op == "||") {
                let err_val = if kind == "bool" && op != "&&" {
                    "true"
                } else {
                    "5"
                };
                Some(operator_error(err_val, op))
            } else {
                None
            };
            cases.push(Case {
                name: format!("2.1/{kind}/mismatch-{op}"),
                expression: format!("x {op} y"),
                want,
                compile_err: None,
                runtime_err,
                attrs: json!({"x": val, "y": other}),
            });
        }
    }

    // 2.3 datetime literal comparisons (1136239445 = 2006-01-02T22:04:05Z)
    for (name, expr, want) in [
        ("datetime-constant", "x == '2006-01-02T15:04:05-07:00'", true),
        ("datetime-offset", "x == '2006-01-02T22:04:05Z'", true),
        ("datetime-fraction-truncated", "x == '2006-01-02T22:04:05.9Z'", true),
        ("datetime-not-equal", "x == '2006-01-03T22:04:05Z'", false),
        (
            "datetime-array",
            "x in ('2006-01-02T22:04:05Z','2006-01-03T22:04:05Z')",
            true,
        ),
    ] {
        cases.push(Case {
            name: format!("2.3/{name}"),
            expression: expr.into(),
            want,
            compile_err: None,
            runtime_err: None,
            attrs: json!({"x": 1136239445.0}),
        });
    }

    // 2.4 built-ins & unregistered
    let builtin_attrs = json!({"huge": f64::MAX, "empty": []});
    for (fn_name, expr, name, want, compile_err, runtime_err) in [
        ("unregistered", r"f\oo(1)", "escaped-unknown", false, Some("Undefined function foo".to_owned()), None),
        ("unregistered", r"!f\oo(1)", "negated-escaped-unknown", false, Some("Undefined function foo".to_owned()), None),
        ("Sqrt", "Sqrt(9) == 3", "normal", true, None, None),
        ("Sqrt", "Sqrt(9) == 4", "nonmatch", false, None, None),
        ("Sqrt", "Sqrt(0) == 0", "zero", true, None, None),
        ("Sqrt", "Sqrt(-1) == 0", "negative", false, None, Some(builtin_error("Sqrt"))),
        ("Sqrt", "Sqrt() == 0", "empty", false, None, Some(builtin_error("Sqrt"))),
        ("Sqrt", "Sqrt(1,2) == 1", "arity", false, None, Some(builtin_error("Sqrt"))),
        ("Max", "Max(1,4,2,4) == 4", "duplicates", true, None, None),
        ("Max", "Max(1) == 1", "singleton", true, None, None),
        ("Max", "Max(1,4) == 1", "nonmatch", false, None, None),
        ("Max", "Max() == 0", "empty", false, None, Some(builtin_error("Max"))),
        ("Min", "Min(1,-4,2,-4) == -4", "duplicates", true, None, None),
        ("Min", "Min(1) == 1", "singleton", true, None, None),
        ("Min", "Min(1,4) == 4", "nonmatch", false, None, None),
        ("Min", "Min() == 0", "empty", false, None, Some(builtin_error("Min"))),
        ("Sum", "Sum(1,2,2) == 5", "duplicates", true, None, None),
        ("Sum", "Sum(1) == 1", "singleton", true, None, None),
        ("Sum", "Sum(1,2) == 4", "nonmatch", false, None, None),
        ("Sum", "Sum() == 0", "empty", true, None, None),
        ("Avg", "Avg(1,2,3,2) == 2", "duplicates", true, None, None),
        ("Avg", "Avg(1) == 1", "singleton", true, None, None),
        ("Avg", "Avg(1,2) == 2", "nonmatch", false, None, None),
        ("Avg", "Avg() == 0", "empty", true, None, None),
        ("Max", "Max((1,2)) == 2", "flattened-array", true, None, None),
        ("Min", "Min((1,2)) == 1", "flattened-array", true, None, None),
        ("Sum", "Sum((1,2)) == 3", "flattened-array", true, None, None),
        ("Avg", "Avg((1,2)) == 1.5", "flattened-array", true, None, None),
        ("Sum", "Sum(huge,huge) > 0", "overflow", false, None, Some("SPDL-2003 Sum result is not finite".to_owned())),
        ("Avg", "Avg(huge,huge,huge,huge,huge,huge,huge,huge,huge,huge,huge) > 0", "scaled-rounding-overflow", false, None, Some("SPDL-2003 Avg result is not finite".to_owned())),
        ("IsSubSet", "IsSubSet((0/0,1),(1,2))", "nan-first", false, None, Some(builtin_error("IsSubSet"))),
        ("IsSubSet", "IsSubSet((1,2),(1,1/0))", "infinity-last", false, None, Some(builtin_error("IsSubSet"))),
        ("Avg", "Avg(huge,huge) == huge", "scaled-overflow", true, None, None),
        ("Avg", "Avg(huge,-huge,1) == 1/3", "cancellation", true, None, None),
        ("IsSubSet", "IsSubSet((1,1,2),(1,2,3))", "duplicates", true, None, None),
        ("IsSubSet", "IsSubSet((1,4),(1,2,3))", "nonmatch", false, None, None),
        ("IsSubSet", "IsSubSet(('a','b'),('a','b','c'))", "strings", true, None, None),
        ("IsSubSet", "IsSubSet((true,false),(true,false))", "bools", true, None, None),
        ("IsSubSet", "IsSubSet(('2006-01-02T22:04:05Z','2006-01-03T22:04:05Z'),('2006-01-02T22:04:05Z','2006-01-03T22:04:05Z'))", "datetimes", true, None, None),
        ("IsSubSet", "IsSubSet(empty,(1,2))", "empty-first", false, None, Some(builtin_error("IsSubSet"))),
        ("IsSubSet", "IsSubSet((1,2),empty)", "empty-last", false, None, None),
        ("IsSubSet", "IsSubSet(empty,empty)", "empty-both", false, None, Some(builtin_error("IsSubSet"))),
        ("IsSubSet", "IsSubSet()", "arity-zero", false, None, Some(builtin_error("IsSubSet"))),
        ("IsSubSet", "IsSubSet(1)", "arity-one", false, None, Some(builtin_error("IsSubSet"))),
        ("IsSubSet", "IsSubSet(1,2)", "wrong-last", false, None, Some(builtin_error("IsSubSet"))),
        ("IsSubSet", "IsSubSet((1,2),(1,2),(1,2))", "arity-three-arrays", false, None, Some(builtin_error("IsSubSet"))),
        ("IsSubSet", "IsSubSet(1,2,(1,2))", "flattened-first", true, None, None),
        ("IsSubSet", "IsSubSet((1,'a'),(1,2))", "mixed-first", false, None, Some(builtin_error("IsSubSet"))),
        ("IsSubSet", "IsSubSet((1,2),(1,'a'))", "mixed-last", false, None, Some(builtin_error("IsSubSet"))),
    ] {
        cases.push(Case {
            name: format!("2.4/{fn_name}/{name}"),
            expression: expr.into(),
            want,
            compile_err,
            runtime_err,
            attrs: builtin_attrs.clone(),
        });
    }

    // 1 / 2.2.2 missing & short-circuit logic
    for (expr, want_ok, err) in [
        ("missing", false, Some("No parameter 'missing' found.")),
        ("missing == 1", false, Some("No parameter 'missing' found.")),
        ("!missing", false, Some("No parameter 'missing' found.")),
        ("missing || true", false, Some("No parameter 'missing' found.")),
        ("true || missing", true, None),
        ("missing || false", false, Some("No parameter 'missing' found.")),
        ("false || missing", false, Some("No parameter 'missing' found.")),
        ("missing && true", false, Some("No parameter 'missing' found.")),
        ("true && missing", false, Some("No parameter 'missing' found.")),
        ("missing && false", false, Some("No parameter 'missing' found.")),
        ("false && missing", false, None),
        ("!(missing == 1)", false, Some("No parameter 'missing' found.")),
        ("!(true || missing)", false, None),
    ] {
        cases.push(Case {
            name: format!("1/2.2.2/{expr}"),
            expression: expr.into(),
            want: want_ok,
            compile_err: None,
            runtime_err: err.map(ToOwned::to_owned),
            attrs: json!({}),
        });
    }

    // Known differences
    let ext_attrs = json!({"hyphen-name": 5.0, "grant": 5.0, "s": "5", "n": 5.0, "nums": [5.0]});
    for (name, yes, no, no_err) in [
        ("double-quotes", r#""a" == 'a'"#, r#""a" == 'b'"#, None),
        ("escaped-names", "[hyphen-name] == 5", "[hyphen-name] == 6", None),
        ("ternary", "(true ? 1 : 2) == 1", "(false ? 1 : 2) == 1", None),
        ("coalesce", "(5 ?? 6) == 5", "(5 ?? 6) == 6", None),
        ("bitwise", "(5 & 3) == 1 && (5 | 2) == 7 && (5 ^ 1) == 4 && (1 << 2) == 4 && (4 >> 1) == 2 && ~1 == -2", "(5 & 3) == 0", None),
        ("exponent", "2 ** 3 ** 2 == 64", "2 ** 3 == 9", None),
        ("keyword-attribute", "grant == 5", "grant == 6", None),
        ("string-number-inequality", "s != 5", "s == 5", None),
        ("single-element-array", "n in nums", "n in (5)", Some(operator_error("5", "in"))),
    ] {
        cases.push(Case {
            name: format!("known/{name}/yes"),
            expression: yes.into(),
            want: true,
            compile_err: None,
            runtime_err: None,
            attrs: ext_attrs.clone(),
        });
        cases.push(Case {
            name: format!("known/{name}/no"),
            expression: no.into(),
            want: false,
            compile_err: None,
            runtime_err: no_err,
            attrs: ext_attrs.clone(),
        });
    }

    for c in cases {
        let compiled = EvaluableExpression::new_with_functions(&c.expression, &funcs);
        match (compiled, &c.compile_err) {
            (Err(e), Some(want_err)) => {
                assert_eq!(e.to_string(), *want_err, "{}", c.name);
                continue;
            }
            (Ok(_), Some(want_err)) => {
                panic!("{}: expected compile error {want_err}", c.name);
            }
            (Err(e), None) => {
                panic!("{}: unexpected compile error {e}", c.name);
            }
            (Ok(expr), None) => {
                let res = expr.eval(&c.attrs);
                match (res, &c.runtime_err) {
                    (Ok(v), None) => assert_eq!(v, Value::Bool(c.want), "{}", c.name),
                    (Err(e), Some(want_err)) => {
                        let got = e.to_string();
                        assert_eq!(
                            got, *want_err,
                            "{}: got error {got:?}, want {want_err:?}",
                            c.name
                        );
                    }
                    (Ok(v), Some(want_err)) => {
                        panic!("{}: got {v:?}, want error {want_err:?}", c.name);
                    }
                    (Err(e), None) => {
                        panic!("{}: unexpected eval error {e}", c.name);
                    }
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct GoOracleOutput {
    corpus: Vec<GoEvalRecord>,
    edge: Vec<GoEvalRecord>,
    sql: Vec<GoSqlRecord>,
    check: Vec<GoCheckRecord>,
    names: Vec<GoNamesRecord>,
    time: Vec<GoTimeRecord>,
}

#[derive(Deserialize)]
struct GoEvalRecord {
    expr: String,
    param_idx: usize,
    compile_err: String,
    eval_err: String,
    kind: String,
    val: serde_json::Value,
}

#[derive(Deserialize)]
struct GoSqlRecord {
    expr: String,
    err: String,
    sql: String,
}

#[derive(Deserialize)]
struct GoCheckRecord {
    expr: String,
    pos: isize,
    reason: String,
}

#[derive(Deserialize)]
struct GoNamesRecord {
    expr: String,
    #[serde(default)]
    names: Vec<(String, usize, bool)>,
}

#[derive(serde::Serialize, Deserialize)]
struct GoTimeRecord {
    tz: String,
    expr: String,
    ok: bool,
    unix: f64,
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn go_vs_rust_differential_oracle() {
    if let (Ok(tz), Ok(raw_time)) = (
        std::env::var("SPEEDLE_DIFF_TIME_TZ"),
        std::env::var("SPEEDLE_DIFF_TIME_JSON"),
    ) {
        let recs: Vec<GoTimeRecord> = serde_json::from_str(&raw_time).unwrap();
        for rec in recs.iter().filter(|r| r.tz == tz) {
            let v = EvaluableExpression::new(&rec.expr).unwrap().eval(&()).unwrap();
            let rust_ok = matches!(v, Value::Time(_));
            assert_eq!(rust_ok, rec.ok, "TIME OK MISMATCH [tz={tz}] {:?}: {v:?}", rec.expr);
            if rec.ok {
                assert_eq!(v.as_f64().unwrap(), rec.unix, "TIME UNIX [tz={tz}] {:?}", rec.expr);
            }
        }
        return;
    }

    if Command::new("go").arg("version").output().is_err() {
        // Go toolchain unavailable in environment; conformance matrix above still ran.
        return;
    }

    let root = repo_root();
    let mut expressions = read_corpus_file("pkg/eval/testdata/condition-conformance-expressions.txt");
    expressions.extend(read_corpus_file("pkg/eval/testdata/engine-policy-conditions.txt"));
    let mut seen = HashSet::new();
    expressions.retain(|e| seen.insert(e.clone()));

    let edge_expressions = vec![
        "1 + 2 * 3 ** 2",
        "2 ** 3 ** 2",
        "-2 ** 2",
        "8 / 4 / 2",
        "0x10 >> 1 + 1",
        "0xabcdef == 11259375",
        "1 | 2 & 4",
        "1 << 64",
        "1 >> 64",
        "0xffffffffffffffff >> 60",
        "(-1) & 0xff",
        "(-1) << 1",
        "(-8) >> 1",
        "1 << (-1)",
        "~1",
        "~(-1)",
        "0xff ^ 0x0f",
        "9 % 4 + .5",
        "1 - 2 - 3",
        "Max(1, Min(5, 2), Sqrt(9))",
        "Sum()",
        "Avg()",
        "'x' < 'y' && 'a' <= 'a' && 'b' > 'a' && 'a' >= 'a'",
        "'abc' < 'abd' && 'z' > 'Z'",
        "2 IN (1,2,3)",
        "0 == -0",
        "(0 / 0) != (0 / 0)",
        "'x' + 1 + true == 'x1true'",
        "1.5 + 'x' == '1.5x'",
        "nilValue + 'x'",
        "'abc' =~ '^a' && 'abc' !~ 'z'",
        r"'１２３' =~ '^\\d+$'",
        r"'a' =~ '\\ba\\b'",
        "'a' =~ '['",
        "s =~ badPattern",
        "IsSubSet((1,2),(2,1,3))",
        "IsSubSet(1,2,(1,2))",
        "IsSubSet(empty,(1,2))",
        "(1 > 0) ? true : false",
        "true ? nilValue : 5",
        "false ? missing : 5",
        "nilValue ?? 7",
        "missing ?? 7",
        "true || missing",
        "false && missing",
        "1 && true",
        "!1",
        "-'a'",
        "1e6 + 1e-5",
        "'2023-02-29' == '2023-02-29'",
    ];

    let sql_expressions = vec![
        "x ** 3 % 2 != 0 && !y || s !~ 'abc'",
        "x ?? -1",
        "x ? y : z",
        "a == true && b == false",
        "'2000-01-01T00:00:00.120000+05:30'",
        "'2000-01-01T00:00:00Z'",
        "x == 1000000 || y == 0.00001 || z == 123456",
        "x + -1",
        "name =~ '^a'",
        "(a + b) * (c - d) / e",
    ];

    let check_expressions = vec![
        "",
        "   ",
        "amount <=",
        "amount <=   ",
        "(a > 1",
        "a > (b + 1))",
        "a b",
        "a == 'x",
        "a === b",
        "x > 1.2.3",
        "x =~ '['",
        "名字 ==",
        r"f\oo(x) && b\ar(y)",
        r"IsSubSet(groups, ('a','b')) && Later(x) > 1",
    ];

    let names_expressions = vec![
        "",
        r"甲 IN ([in], 'x', [a\]b],true,false)",
        r#"a.b == 'x\'role' && [us\]er] in (1.5, x) && ro\le > 2 && user\-name == "q" && IN && f(1) && 3.2"#,
    ];

    let time_expressions = vec![
        "'Mon Jan  2 15:04:05 2006'",
        "'Mon Jan  2 15:04:05 MST 2006'",
        "'Mon Jan 02 15:04:05 -0700 2006'",
        "'3:04PM'",
        "'2006-01-02T15:04:05+08:00'",
        "'2006-01-02T15:04:05.123456789Z'",
        "'2006-01-02'",
        "'2006-01-02 15:04'",
        "'2006-01-02 15:04:05'",
        "'2006-01-02 15:04:05-07:00'",
        "'2006-01-02T15Z'",
        "'2006-01-02T15:04+0800'",
        "'2006-01-02T15:04:05-0700'",
        "'2006-01-02T15:04:05.123456789+0100'",
        "'1970-01-01T08:00:00.99+08:00'",
        "'1969-12-31T23:59:59.9Z'",
        "'2023-02-29'",
        "'2024-01-15 12:00:00'",
        "'2024-07-15 12:00:00'",
        "'2024-03-10 01:30:00'",
        "'2024-03-10 03:30:00'",
        "'2024-11-03 00:30:00'",
        "'2024-11-03 02:30:00'",
    ];

    let tmp_dir = std::env::temp_dir().join(format!("speedle_diff_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    let _guard = TempDirGuard(tmp_dir.clone());

    let go_mod = format!(
        "module diffcheck\n\ngo 1.22\n\nrequire github.com/teramoby/speedle-plus v0.0.0\nreplace github.com/teramoby/speedle-plus => {}\n",
        root.display()
    );
    fs::write(tmp_dir.join("go.mod"), go_mod).unwrap();

    let input_json = json!({
        "corpus": expressions,
        "edge": edge_expressions,
        "sql": sql_expressions,
        "check": check_expressions,
        "names": names_expressions,
        "time": time_expressions,
    });
    fs::write(
        tmp_dir.join("input.json"),
        serde_json::to_string(&input_json).unwrap(),
    )
    .unwrap();

    let go_src = r#"package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"time"

	"github.com/teramoby/speedle-plus/pkg/condexpr"
	"github.com/teramoby/speedle-plus/pkg/eval/condition"
	"github.com/teramoby/speedle-plus/pkg/eval/function"
)

type Input struct {
	Corpus []string `json:"corpus"`
	Edge   []string `json:"edge"`
	Sql    []string `json:"sql"`
	Check  []string `json:"check"`
	Names  []string `json:"names"`
	Time   []string `json:"time"`
}

type EvalRecord struct {
	Expr       string      `json:"expr"`
	ParamIdx   int         `json:"param_idx"`
	CompileErr string      `json:"compile_err"`
	EvalErr    string      `json:"eval_err"`
	Kind       string      `json:"kind"`
	Val        interface{} `json:"val"`
}

type SqlRecord struct {
	Expr string `json:"expr"`
	Err  string `json:"err"`
	Sql  string `json:"sql"`
}

type CheckRecord struct {
	Expr   string `json:"expr"`
	Pos    int    `json:"pos"`
	Reason string `json:"reason"`
}

type NamesRecord struct {
	Expr  string          `json:"expr"`
	Names [][]interface{} `json:"names"`
}

type TimeRecord struct {
	Tz   string  `json:"tz"`
	Expr string  `json:"expr"`
	Ok   bool    `json:"ok"`
	Unix float64 `json:"unix"`
}

type Output struct {
	Corpus []EvalRecord  `json:"corpus"`
	Edge   []EvalRecord  `json:"edge"`
	Sql    []SqlRecord   `json:"sql"`
	Check  []CheckRecord `json:"check"`
	Names  []NamesRecord `json:"names"`
	Time   []TimeRecord  `json:"time"`
}

func funcs() map[string]condexpr.ExpressionFunction {
	number := func(args ...interface{}) (interface{}, error) { return 1.0, nil }
	open := func(args ...interface{}) (interface{}, error) { return true, nil }
	return map[string]condexpr.ExpressionFunction{
		"Sqrt": function.Sqrt, "Max": function.Max, "Min": function.Min,
		"Sum": function.Sum, "Avg": function.Avg, "IsSubSet": function.IsSubSet,
		"f":        func(args ...interface{}) (interface{}, error) { return "via delegator", nil },
		"isOpen":   open,
		"testsum":  number,
		"testsum1": number,
		"boom": func(args ...interface{}) (interface{}, error) {
			return nil, fmt.Errorf("boom function failed")
		},
	}
}

func paramSets() []map[string]interface{} {
	full := map[string]interface{}{
		"x": 5.0, "y": 5.0, "other": false, "a": 5.0, "b": 2.0, "c": 2.0, "d": 3.0,
		"e": []interface{}{"s1", "s2"}, "s": "ab", "n": 5.0, "nums": []interface{}{5.0},
		"huge": 1.7976931348623157e308, "empty": []interface{}{}, "flag": true,
		"arr": []interface{}{"a", "b"}, "s1": []interface{}{"BJ", "SZ"},
		"s2": []interface{}{"BJ"}, "hyphen-name": 5.0, "grant": 5.0, "rt_str_attr": "abc",
		"request_user": "admin", "request_groups": []interface{}{"manager"},
		"request_entity": "user:admin", "request_resource": "/node1/x",
		"request_action": "get", "request_time": 1504516800.0, "request_year": 2017.0,
		"request_month": 11.0, "request_day": 13.0, "request_hour": 14.0,
		"request_weekday": "Monday", "nilValue": nil, "badPattern": "[",
	}
	mismatched := map[string]interface{}{
		"x": "5", "y": true, "other": 1.0, "a": "text", "b": true, "c": "2", "d": []interface{}{1.0},
		"e": 7.0, "s": 5.0, "n": "5", "nums": "5", "huge": "huge", "empty": 0.0,
		"flag": 1.0, "arr": "a", "s1": 1.0, "s2": false, "hyphen-name": "5", "grant": "5",
		"rt_str_attr": 5.0, "request_user": 1.0, "request_groups": "manager",
		"request_entity": false, "request_resource": 1.0, "request_action": nil,
		"request_time": "now", "request_year": "2017", "request_month": true,
		"request_day": 1.0, "request_hour": "14", "request_weekday": 1.0,
	}
	withNil := map[string]interface{}{"a": 2.0, "s": "ab", "flag": true, "arr": []interface{}{}, "nilValue": nil}
	return []map[string]interface{}{full, mismatched, withNil, {}}
}

func classify(v interface{}) (string, interface{}) {
	if v == nil {
		return "nil", nil
	}
	switch x := v.(type) {
	case bool:
		return "bool", x
	case string:
		return "string", x
	case float64:
		if math.IsNaN(x) {
			return "nan", nil
		}
		if math.IsInf(x, 1) {
			return "inf", nil
		}
		if math.IsInf(x, -1) {
			return "ninf", nil
		}
		return "num", x
	default:
		return "other", fmt.Sprintf("%v", v)
	}
}

func evalList(exprs []string, sets []map[string]interface{}) []EvalRecord {
	var out []EvalRecord
	fn := funcs()
	for _, e := range exprs {
		compiled, cerr := condexpr.NewEvaluableExpressionWithFunctions(e, fn)
		if cerr != nil {
			out = append(out, EvalRecord{Expr: e, CompileErr: cerr.Error()})
			continue
		}
		for idx, p := range sets {
			val, err := compiled.Evaluate(p)
			rec := EvalRecord{Expr: e, ParamIdx: idx}
			if err != nil {
				rec.EvalErr = err.Error()
			} else {
				rec.Kind, rec.Val = classify(val)
			}
			out = append(out, rec)
		}
	}
	return out
}

func main() {
	if os.Getenv("TIME_SUBPROC") != "" {
		var exprs []string
		_ = json.Unmarshal([]byte(os.Getenv("TIME_EXPRS")), &exprs)
		tz := os.Getenv("TZ")
		var recs []TimeRecord
		for _, e := range exprs {
			c, err := condexpr.NewEvaluableExpression(e)
			if err != nil {
				recs = append(recs, TimeRecord{Tz: tz, Expr: e, Ok: false})
				continue
			}
			v, err := c.Evaluate(nil)
			if err != nil {
				recs = append(recs, TimeRecord{Tz: tz, Expr: e, Ok: false})
				continue
			}
			if f, ok := v.(float64); ok {
				recs = append(recs, TimeRecord{Tz: tz, Expr: e, Ok: true, Unix: f})
			} else {
				recs = append(recs, TimeRecord{Tz: tz, Expr: e, Ok: false})
			}
		}
		b, _ := json.Marshal(recs)
		os.Stdout.Write(b)
		return
	}

	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var in Input
	if err := json.Unmarshal(raw, &in); err != nil {
		panic(err)
	}
	sets := paramSets()
	var out Output
	out.Corpus = evalList(in.Corpus, sets)
	out.Edge = evalList(in.Edge, sets[:1])

	for _, e := range in.Sql {
		c, err := condexpr.NewEvaluableExpression(e)
		if err != nil {
			out.Sql = append(out.Sql, SqlRecord{Expr: e, Err: err.Error()})
			continue
		}
		s, err := c.ToSQLQuery()
		rec := SqlRecord{Expr: e, Sql: s}
		if err != nil {
			rec.Err = err.Error()
		}
		out.Sql = append(out.Sql, rec)
	}

	for _, e := range in.Check {
		err := condition.Check(e)
		if err == nil {
			out.Check = append(out.Check, CheckRecord{Expr: e})
		} else {
			ce := err.(*condition.Error)
			out.Check = append(out.Check, CheckRecord{Expr: e, Pos: ce.Position, Reason: ce.Reason})
		}
	}

	for _, e := range in.Names {
		ns := condition.Names(e)
		items := [][]interface{}{}
		for _, n := range ns {
			items = append(items, []interface{}{n.Name, n.Position, n.Operator})
		}
		out.Names = append(out.Names, NamesRecord{Expr: e, Names: items})
	}

	timeBytes, _ := json.Marshal(in.Time)
	exe, _ := os.Executable()
	for _, tz := range []string{"UTC", "America/New_York", "Asia/Shanghai"} {
		cmd := exec.Command(exe)
		cmd.Env = append(os.Environ(), "TIME_SUBPROC=1", "TZ="+tz, "TIME_EXPRS="+string(timeBytes))
		b, err := cmd.Output()
		if err != nil {
			panic(fmt.Errorf("tz %s: %v", tz, err))
		}
		var recs []TimeRecord
		if err := json.Unmarshal(b, &recs); err != nil {
			panic(err)
		}
		out.Time = append(out.Time, recs...)
	}
	_ = time.Local
	b, _ := json.Marshal(out)
	os.Stdout.Write(b)
}
"#;
    fs::write(tmp_dir.join("main.go"), go_src).unwrap();

    let tidy = Command::new("go")
        .current_dir(&tmp_dir)
        .args(["mod", "tidy"])
        .output()
        .expect("go mod tidy");
    assert!(
        tidy.status.success(),
        "go mod tidy failed: {}",
        String::from_utf8_lossy(&tidy.stderr)
    );

    let output = Command::new("go")
        .current_dir(&tmp_dir)
        .args(["run", ".", "input.json"])
        .output()
        .expect("run go oracle");
    assert!(
        output.status.success(),
        "go oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let go_out: GoOracleOutput =
        serde_json::from_slice(&output.stdout).expect("parse go oracle json");

    let funcs = corpus_functions();
    let sets: [Value; 4] = [
        json!({
            "x": 5.0, "y": 5.0, "other": false, "a": 5.0, "b": 2.0, "c": 2.0, "d": 3.0,
            "e": ["s1", "s2"], "s": "ab", "n": 5.0, "nums": [5.0],
            "huge": 1.7976931348623157e308_f64, "empty": [], "flag": true,
            "arr": ["a", "b"], "s1": ["BJ", "SZ"],
            "s2": ["BJ"], "hyphen-name": 5.0, "grant": 5.0, "rt_str_attr": "abc",
            "request_user": "admin", "request_groups": ["manager"],
            "request_entity": "user:admin", "request_resource": "/node1/x",
            "request_action": "get", "request_time": 1504516800.0, "request_year": 2017.0,
            "request_month": 11.0, "request_day": 13.0, "request_hour": 14.0,
            "request_weekday": "Monday", "nilValue": null, "badPattern": "[",
        })
        .into(),
        json!({
            "x": "5", "y": true, "other": 1.0, "a": "text", "b": true, "c": "2", "d": [1.0],
            "e": 7.0, "s": 5.0, "n": "5", "nums": "5", "huge": "huge", "empty": 0.0,
            "flag": 1.0, "arr": "a", "s1": 1.0, "s2": false, "hyphen-name": "5", "grant": "5",
            "rt_str_attr": 5.0, "request_user": 1.0, "request_groups": "manager",
            "request_entity": false, "request_resource": 1.0, "request_action": null,
            "request_time": "now", "request_year": "2017", "request_month": true,
            "request_day": 1.0, "request_hour": "14", "request_weekday": 1.0,
        })
        .into(),
        json!({"a": 2.0, "s": "ab", "flag": true, "arr": [], "nilValue": null}).into(),
        json!({}).into(),
    ];

    let mut mismatches = Vec::new();

    for rec in go_out.corpus.iter().chain(go_out.edge.iter()) {
        let rust_compiled = EvaluableExpression::new_with_functions(&rec.expr, &funcs);
        if !rec.compile_err.is_empty() {
            if rust_compiled.is_ok() {
                mismatches.push(format!(
                    "COMPILE MISMATCH {:?}: Go errored {:?}, Rust compiled ok",
                    rec.expr, rec.compile_err
                ));
            }
            continue;
        }
        let expr = match rust_compiled {
            Ok(e) => e,
            Err(e) => {
                mismatches.push(format!(
                    "COMPILE MISMATCH {:?}: Go ok, Rust errored {:?}",
                    rec.expr,
                    e.to_string()
                ));
                continue;
            }
        };
        let rust_eval = expr.eval(&sets[rec.param_idx]);
        if !rec.eval_err.is_empty() {
            match rust_eval {
                Ok(v) => mismatches.push(format!(
                    "EVAL MISMATCH {:?} [set {}]: Go errored {:?}, Rust returned {:?}",
                    rec.expr, rec.param_idx, rec.eval_err, v
                )),
                Err(e) => {
                    let rs = e.to_string();
                    let serr = speedle_api::SpeedleError::from(e).to_string();
                    if rs != rec.eval_err && serr != rec.eval_err {
                        mismatches.push(format!(
                            "EVAL ERR TEXT {:?} [set {}]: Go={:?}, Rust={:?}",
                            rec.expr, rec.param_idx, rec.eval_err, rs
                        ));
                    }
                }
            }
            continue;
        }
        match rust_eval {
            Err(e) => mismatches.push(format!(
                "EVAL MISMATCH {:?} [set {}]: Go={}:{}, Rust errored {:?}",
                rec.expr, rec.param_idx, rec.kind, rec.val, e.to_string()
            )),
            Ok(v) => {
                let ok = match rec.kind.as_str() {
                    "nil" => v == Value::Nil,
                    "bool" => v.as_bool() == rec.val.as_bool(),
                    "string" => v.as_str() == rec.val.as_str(),
                    "nan" => v.as_f64().is_some_and(f64::is_nan),
                    "inf" => v.as_f64() == Some(f64::INFINITY),
                    "ninf" => v.as_f64() == Some(f64::NEG_INFINITY),
                    "num" => match (v.as_f64(), rec.val.as_f64()) {
                        (Some(a), Some(b)) => a == b || (a - b).abs() <= 1e-12 * b.abs().max(1.0),
                        _ => false,
                    },
                    _ => true,
                };
                if !ok {
                    mismatches.push(format!(
                        "VALUE MISMATCH {:?} [set {}]: Go={}:{}, Rust={:?}",
                        rec.expr, rec.param_idx, rec.kind, rec.val, v
                    ));
                }
            }
        }
    }

    for rec in &go_out.sql {
        let compiled = EvaluableExpression::new(&rec.expr).unwrap();
        let res = compiled.to_sql();
        if !rec.err.is_empty() {
            match res {
                Ok(s) => mismatches.push(format!("SQL MISMATCH {:?}: Go err {:?}, Rust {:?}", rec.expr, rec.err, s)),
                Err(e) if e.to_string() != rec.err => mismatches.push(format!(
                    "SQL ERR TEXT {:?}: Go={:?}, Rust={:?}",
                    rec.expr, rec.err, e.to_string()
                )),
                _ => {}
            }
        } else {
            match res {
                Err(e) => mismatches.push(format!("SQL MISMATCH {:?}: Go={:?}, Rust err {:?}", rec.expr, rec.sql, e.to_string())),
                Ok(s) if s != rec.sql => mismatches.push(format!("SQL TEXT {:?}: Go={:?}, Rust={:?}", rec.expr, rec.sql, s)),
                _ => {}
            }
        }
    }

    for rec in &go_out.check {
        let res = condition::check(&rec.expr);
        if rec.reason.is_empty() {
            if let Err(e) = res {
                mismatches.push(format!("CHECK MISMATCH {:?}: Go ok, Rust {:?}", rec.expr, e));
            }
        } else {
            match res {
                Ok(()) => mismatches.push(format!("CHECK MISMATCH {:?}: Go {:?}, Rust ok", rec.expr, rec.reason)),
                Err(e) => {
                    if e.position != rec.pos || e.reason != rec.reason {
                        mismatches.push(format!(
                            "CHECK DETAIL {:?}: Go=({}, {:?}), Rust=({}, {:?})",
                            rec.expr, rec.pos, rec.reason, e.position, e.reason
                        ));
                    }
                }
            }
        }
    }

    for rec in &go_out.names {
        let got: Vec<(String, usize, bool)> = condition::names(&rec.expr)
            .into_iter()
            .map(|n| (n.name, n.position, n.operator))
            .collect();
        if got != rec.names {
            mismatches.push(format!("NAMES MISMATCH {:?}: Go={:?}, Rust={:?}", rec.expr, rec.names, got));
        }
    }

    // Time comparison in subprocess for each TZ so Rust's localtime_r matches Go's time.Local
    let time_json = serde_json::to_string(&go_out.time).unwrap();
    let exe = std::env::current_exe().unwrap();
    for tz in ["UTC", "America/New_York", "Asia/Shanghai"] {
        let status = Command::new(&exe)
            .args(["--exact", "go_vs_rust_differential_oracle"])
            .env("TZ", tz)
            .env("SPEEDLE_DIFF_TIME_TZ", tz)
            .env("SPEEDLE_DIFF_TIME_JSON", &time_json)
            .status()
            .unwrap();
        assert!(status.success(), "TZ={tz} time differential check failed");
    }

    assert!(
        mismatches.is_empty(),
        "Found {} Go-vs-Rust differential mismatches:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}
