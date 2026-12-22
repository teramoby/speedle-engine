use super::*;
use serde_json::json;
use speedle_api::{ErrorCode, SpeedleError};

fn evaluate(text: &str) -> Value {
    EvaluableExpression::new_with_functions(text, builtin_functions())
        .unwrap()
        .eval(&())
        .unwrap()
}

#[test]
fn precedence_and_equality() {
    for (expr, n) in [
        ("1 + 2 * 3 ** 2", 19.0),
        ("2 ** 3 ** 2", 64.0),
        ("-2 ** 2", 4.0),
        ("8 / 4 / 2", 1.0),
        ("0x10 >> 1 + 1", 4.0),
        ("1 | 2 & 4", 0.0),
        ("1 << 64", 0.0),
        ("~1", -2.0),
        ("0xff ^ 0x0f", 240.0),
        ("9 % 4 + .5", 1.5),
        ("1 - 2 - 3", -4.0),
        ("Max(1, Min(5, 2), Sqrt(9))", 3.0),
        ("Sum()", 0.0),
        ("Avg()", 0.0),
    ] {
        assert_eq!(evaluate(expr), Value::Numeric(n), "{expr}")
    }
    for s in [
        "true || false && false",
        "!false",
        "'x' < 'y' && 'a' <= 'a'",
        "2 IN (1,2,3)",
        "(1, (2, 3)) == (1, (2, 3))",
        "(1,2) != (1,3)",
        "() == ()",
        "0 == -0",
        "(0 / 0) != (0 / 0)",
        "'x' + 1 + true == 'x1true'",
        "'abc' =~ '^a' && 'abc' !~ 'z'",
        "IsSubSet((1,2),(2,1,3))",
        "(1 > 0) ? true : false",
    ] {
        assert_eq!(evaluate(s), true.into(), "{s}")
    }
}

#[test]
fn short_circuit_and_callback_codes() {
    let mut funcs = Functions::new();
    funcs.insert(
        "Fail".into(),
        Arc::new(|_| Err(SpeedleError::new(ErrorCode::CustomerFuncError, "offline").into())),
    );
    let run = |s: &str| {
        EvaluableExpression::new_with_functions(s, &funcs)
            .unwrap()
            .evaluate(&())
    };
    for expr in [
        "true || Fail()",
        "true ? true : Fail()",
        "false ? Fail() : true",
        "true ?? Fail()",
        "!(false && Fail())",
    ] {
        assert_eq!(run(expr).unwrap(), true.into(), "{expr}");
    }
    for expr in [
        "false || Fail()",
        "true && Fail()",
        "() ?? Fail()",
        "false ? true : Fail()",
        "1 && Fail()",
    ] {
        let err = run(expr).unwrap_err();
        assert!(err.is_custom_function_error());
        assert_eq!(SpeedleError::from(err).to_string(), "SPDL-2004 offline");
    }
    assert!(run("missing ?? true").is_err());
    assert_eq!(run("true ? () : 5").unwrap(), 5.into());
}

#[test]
fn metadata_sql_and_parameters() {
    let text = r"名字 == [a\]b] && user.id == 2 && name =~ '^a'";
    let mut expr = EvaluableExpression::new(text).unwrap();
    let params = json!({"名字":"foo","a]b":"foo","user":{"id":1},"user.id":2,"name":"abc"});
    assert_eq!(expr.tokens()[2].position, 6);
    assert_eq!(expr.tokens().last().unwrap().kind, TokenKind::Pattern);
    assert_eq!(expr.vars(), ["名字", "a]b", "name"]);
    assert_eq!(expr.eval(&params).unwrap(), true.into());
    assert!(expr.to_sql().is_err());
    expr.drop_tokens();
    assert_eq!(expr.input_expression(), text);
    assert!(
        expr.tokens().is_empty() && expr.vars().is_empty() && expr.to_sql().unwrap().is_empty()
    );
    assert_eq!(expr.eval(&params).unwrap(), true.into());
    let map = std::collections::BTreeMap::from([("user".to_owned(), json!({"id":1}))]);
    assert_eq!(
        EvaluableExpression::new("user.id")
            .unwrap()
            .eval(&map)
            .unwrap(),
        1.into()
    );
    let display = |s: &str| EvaluableExpression::new(s).unwrap().to_sql();
    assert_eq!(
        display("x ** 3 % 2 != 0 && !y || s !~ 'abc'").unwrap(),
        "MOD(POW([x], 3), 2) <> 0 AND NOT [y] OR [s] NOT RLIKE 'abc'"
    );
    assert_eq!(display("x ?? -1").unwrap(), "COALESCE([x], -1)");
    assert_eq!(
        display("x ? y : z").unwrap_err().to_string(),
        "Ternary operators are unsupported in SQL output"
    );
}

#[test]
fn all_time_layouts() {
    for s in [
        "Mon Jan  2 15:04:05 2006",
        "Mon Jan  2 15:04:05 MST 2006",
        "Mon Jan 02 15:04:05 -0700 2006",
        "3:04PM",
        "2006-01-02T15:04:05+08:00",
        "2006-01-02T15:04:05.123456789Z",
        "2006-01-02",
        "2006-01-02 15:04",
        "2006-01-02 15:04:05",
        "2006-01-02 15:04:05-07:00",
        "2006-01-02T15Z",
        "2006-01-02T15:04+0800",
        "2006-01-02T15:04:05-0700",
        "2006-01-02T15:04:05.123456789+0100",
    ] {
        assert!(matches!(evaluate(&format!("'{s}'")), Value::Time(_)), "{s}");
    }
    assert_eq!(evaluate("'1970-01-01T08:00:00.99+08:00'"), 0.into());
    assert_eq!(evaluate("'1969-12-31T23:59:59.9Z'"), (-1).into());
    assert_eq!(evaluate("'2023-02-29'"), "2023-02-29".into());
    assert_eq!(
        EvaluableExpression::new("'2000-01-01T00:00:00.120000+05:30'")
            .unwrap()
            .to_sql()
            .unwrap(),
        "'2000-01-01T00:00:00.12+0530'"
    );
}

#[test]
fn precision_and_math_errors() {
    let exact = 9_007_199_254_740_993u64;
    let a: Value = json!([exact]).into();
    let b: Value = json!([exact as f64]).into();
    assert_eq!(is_sub_set(&[a.clone(), b]).unwrap(), false.into());
    assert_eq!(is_sub_set(&[exact.into(), a.clone()]).unwrap(), true.into());
    assert_eq!(serde_json::Value::from(a), json!([exact]));
    assert_eq!(
        is_sub_set(&[(-0.0).into(), json!([0]).into()]).unwrap(),
        true.into()
    );
    assert_eq!(
        is_sub_set(&[json!([]).into(), json!([1]).into()]).unwrap(),
        false.into()
    );
    let big = [f64::MAX.into(), f64::MAX.into()];
    assert_eq!(avg(&big).unwrap(), f64::MAX.into());
    for result in [
        sqrt(&[(-1).into()]),
        sum(&big),
        avg(&[f64::NAN.into()]),
        min(&[]),
        max(&[Value::Nil]),
        is_sub_set(&[json!([1, "x"]).into(), json!([2]).into()]),
        is_sub_set(&[json!([true]).into(), json!([0]).into()]),
        is_sub_set(&[f64::INFINITY.into(), json!([]).into()]),
    ] {
        assert_eq!(result.unwrap_err().code(), ErrorCode::BuiltInFuncError)
    }
}

#[test]
fn diagnostic_positions_and_discovery() {
    for (s, position, reason) in [
        ("姓名 <=  ", 5, "Unexpected end of expression"),
        (
            "x y",
            2,
            "Cannot transition token types from VARIABLE [x] to VARIABLE [y]",
        ),
        ("x == [a", 5, "Unclosed parameter bracket"),
        ("x == 'a", 5, "Unclosed string literal"),
        ("x == 'a\\", 5, "Unexpected end of escape sequence"),
        ("(a > 1", 0, "Unbalanced parenthesis"),
        ("a > (b + 1))", 11, "Unbalanced parenthesis"),
        (
            "x =~ '['",
            -1,
            "error parsing regexp: missing closing ]: \x60[\x60",
        ),
        (
            "x > 1.2.3",
            4,
            "Unable to parse numeric value '1.2.3' to float64",
        ),
    ] {
        let err = condition::check(s).unwrap_err();
        assert_eq!((err.position, err.reason.as_str()), (position, reason));
    }
    assert_eq!(
        condition::check("名字 ==").unwrap_err().to_string(),
        "invalid condition at character 6: Unexpected end of expression\n名字 ==\n     ^"
    );
    for s in [
        "",
        "   ",
        "IsSubSet(groups, ('a','b')) && Later(x) > 1",
        r"my\-func(x)",
    ] {
        condition::check(s).unwrap()
    }
    let names = condition::names(r"甲 IN ([in], 'x', [a\]b],true,false)");
    assert_eq!(
        names
            .iter()
            .map(|n| (n.name.as_str(), n.position, n.operator))
            .collect::<Vec<_>>(),
        [
            ("甲", 0, false),
            ("IN", 2, true),
            ("in", 6, false),
            ("a]b", 17, false),
            ("true", 24, true),
            ("false", 29, true)
        ]
    );
    for s in [
        "0xg",
        "0xffffffffffffffffffff",
        "1.2.3",
        "a..b",
        "a.",
        "unknown(1)",
        "1 === 2",
        "(1 + )",
        "]",
        "\\",
        "true ?",
    ] {
        assert!(EvaluableExpression::new(s).is_err(), "{s}");
    }
}

#[test]
fn limits_and_flat_execution() {
    let chain = format!("-{}1", "1 + ".repeat(MAX_EXPRESSION_TOKENS / 2 - 1));
    assert_eq!(evaluate(&chain), 16382.into());
    let nest = |n| format!("{}1{}", "(".repeat(n), ")".repeat(n));
    assert_eq!(evaluate(&nest(128)), 1.into());
    for s in [nest(129), format!("{chain} + 1")] {
        let err = EvaluableExpression::new(&s).unwrap_err();
        assert!(matches!(err, CondExprError::Complexity(_)));
        assert_eq!(SpeedleError::from(err).code(), ErrorCode::EvalEngineError)
    }
}

#[test]
fn dynamic_regex_and_argument_errors() {
    let params = json!({"s":"ac","p":"^a","bad":"[","tail":"b"});
    let run = |s: &str| EvaluableExpression::new(s).unwrap().eval(&params);
    assert_eq!(run("s =~ p").unwrap(), true.into());
    assert_eq!(run("s =~ '^a' + tail").unwrap(), false.into());
    assert_eq!(
        run("s !~ bad").unwrap_err().to_string(),
        "Unable to compile regexp pattern '[': error parsing regexp: missing closing ]: \x60[\x60"
    );
    assert_eq!(run(r"'１２３' =~ '^\\d+$'").unwrap(), false.into());
    assert_eq!(run(r"'a' =~ '\\ba\\b'").unwrap(), true.into());
    assert_eq!(
        check_arity(0, 1).unwrap_err().to_string(),
        "Too few arguments to parameter call: got 0 arguments, expected 1"
    );
    assert_eq!(
        check_arity(2, 1).unwrap_err().to_string(),
        "Too many arguments to parameter call: got 2 arguments, expected 1"
    );
}

#[test]
fn local_time_offsets() {
    // Run under different TZ settings from the test runner. Never change
    // process-wide timezone state from a parallel test.
    let winter = evaluate("'2024-01-15 12:00:00'");
    let summer = evaluate("'2024-07-15 12:00:00'");
    let (jan, jul) = match std::env::var("TZ").as_deref() {
        Ok("America/New_York") => ("-05:00", "-04:00"),
        Ok("Asia/Shanghai") => ("+08:00", "+08:00"),
        Ok("UTC") => ("Z", "Z"),
        _ => {
            assert!(matches!(winter, Value::Time(_)) && matches!(summer, Value::Time(_)));
            return;
        }
    };
    assert_eq!(winter, evaluate(&format!("'2024-01-15T12:00:00{jan}'")));
    assert_eq!(summer, evaluate(&format!("'2024-07-15T12:00:00{jul}'")));
}

#[test]
fn options_conversion_and_typed_callback() {
    let mut funcs = builtin_functions();
    funcs.insert(
        "obj.Echo".into(),
        Arc::new(|args| {
            check_arity(args.len(), 1)?;
            Ok(args[0].clone())
        }),
    );
    let options = CompileOptions {
        drop_tokens_after_plan: true,
    };
    let ex =
        EvaluableExpression::new_with_functions_and_options("obj.Echo(x) + 1", &funcs, options)
            .unwrap();
    let map = MapParameters::from([("x".to_owned(), 5i64.into())]);
    assert!(ex.tokens().is_empty());
    assert_eq!(ex.eval(&map).unwrap(), 6.into());
    let stamp = chrono::DateTime::from_timestamp(-1, 0).unwrap();
    assert_eq!(
        chrono::DateTime::try_from(Value::from(stamp)).unwrap(),
        stamp
    );
    for n in [u64::MAX, 1 << 63, 0] {
        assert_eq!(u64::try_from(Value::from(n)).unwrap(), n)
    }
    assert!(i64::try_from(Value::Numeric(1.5)).is_err());
    assert_eq!(
        serde_json::from_str::<Value>(r#"{"x":[true,"abc",null]}"#).unwrap(),
        Value::from(json!({"x":[true,"abc",null]}))
    );
    let mut expr = EvaluableExpression::new("x && true").unwrap();
    assert_eq!(
        expr.eval(&map).unwrap_err().to_string(),
        "Value '5' cannot be used with the logical operator '&&', it is not a bool"
    );
    expr.checks_types = false;
    assert!(expr.eval(&map).is_err());
}

#[test]
fn empty_set_and_flattening() {
    let params =
        json!({"empty":[],"one":[1],"big":[9007199254740993u64],"rounded":[9007199254740992u64]});
    let run = |s: &str| {
        EvaluableExpression::new_with_functions(s, builtin_functions())
            .unwrap()
            .eval(&params)
    };
    assert_eq!(run("IsSubSet(one,empty)").unwrap(), false.into());
    assert_eq!(
        run("IsSubSet(empty,one)").unwrap_err().code(),
        ErrorCode::BuiltInFuncError
    );
    assert_eq!(run("IsSubSet(big,rounded)").unwrap(), false.into());
    assert_eq!(run("IsSubSet(1,2,(1,2))").unwrap(), true.into());
    assert_eq!(
        run("IsSubSet((1,2),(1,2),(1,2))").unwrap_err().code(),
        ErrorCode::BuiltInFuncError
    );
}

#[test]
fn late_function_resolution() {
    let many = (0..2000)
        .map(|i| format!("f{i}(x)"))
        .collect::<Vec<_>>()
        .join(" && ");
    condition::check(&many).unwrap();
    assert_eq!(
        condition::called_names(
            r#"f(a) && g.h (b) && a in (1) && x == 'k(' && [m(] > 1 && "n(" != y && _p2(z)"#
        ),
        ["f", "g.h", "_p2"]
    );
    let escaped = (0..9).map(|i| format!(r"f\-{i}(x)")).collect::<Vec<_>>();
    condition::check(&escaped[..8].join(" && ")).unwrap();
    assert_eq!(
        condition::check(&escaped.join(" && ")).unwrap_err().reason,
        "Undefined function f-8"
    );
}
