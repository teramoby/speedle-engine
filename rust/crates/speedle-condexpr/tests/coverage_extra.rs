use serde_json::json;
use speedle_api::{ErrorCode, SpeedleError};
use speedle_condexpr::{
    CondExprError, EvaluableExpression, MapParameters, Parameters, Value,
};
use std::collections::BTreeMap;

#[test]
fn diagnostics_and_expression_formatting() {
    let err = CondExprError::custom_function("boom");
    assert_eq!(err.code(), ErrorCode::CustomerFuncError);
    assert!(err.is_custom_function_error());
    assert_eq!(SpeedleError::from(err).to_string(), "SPDL-2004 boom");

    let expr = EvaluableExpression::new("a < 1 && b >= 2 && c in (1, 2)").unwrap();
    assert_eq!(format!("{expr}"), "a < 1 && b >= 2 && c in (1, 2)");
    assert!(format!("{expr:?}").contains("EvaluableExpression"));
    assert_eq!(expr.to_sql().unwrap(), "[a] < 1 AND [b] >= 2 AND [c] in ( 1 , 2 )");

    // Unknown dotted accessor method produces Undefined function
    let err = EvaluableExpression::new("obj.Unknown(1)")
        .unwrap()
        .eval(&())
        .unwrap_err();
    assert_eq!(err.to_string(), "Undefined function obj.Unknown");

    // Lexer transition diagnostics covering Clause [40] and Accessor [[a b]]
    let e1 = EvaluableExpression::new("1 (2)").unwrap_err();
    assert!(e1.to_string().contains("CLAUSE [40]"), "{e1}");
    let e2 = EvaluableExpression::new("a.b c").unwrap_err();
    assert!(e2.to_string().contains("ACCESSOR [[a b]]"), "{e2}");

    // Planner rejects separator directly after ternary operator
    assert!(EvaluableExpression::new("true ? , 1 : 2").is_err());
}

#[test]
fn regex_escapes_and_error_diagnostics() {
    let run = |s: &str| EvaluableExpression::new(s).unwrap().eval(&());

    // ASCII character classes \d \D \w \W \s \S \b \B and escaped literal
    assert_eq!(run(r"'１2' =~ '^\\D\\d$'").unwrap(), true.into());
    assert_eq!(run(r"'a_1' =~ '^\\w+$'").unwrap(), true.into());
    assert_eq!(run(r"'α' =~ '^\\W$'").unwrap(), true.into());
    assert_eq!(
        run("' ' =~ '^\\\\s$' && '\u{00a0}' =~ '^\\\\S$'").unwrap(),
        true.into()
    );
    assert_eq!(run(r"'a+b' =~ '^a\\+b$'").unwrap(), true.into());

    // Regex compile error translation branches
    for (pat, expected_substr) in [
        (")", "unexpected )"),
        ("*", "missing argument to repetition operator"),
        ("[z-a]", "invalid character class range"),
        ("(?P<bad", "error parsing regexp:"),
    ] {
        let expr = format!("'a' =~ '{pat}'");
        let err = EvaluableExpression::new(&expr).unwrap_err();
        assert!(
            err.to_string().contains(expected_substr),
            "pattern {pat:?}: got {err}"
        );
    }
}

#[test]
fn time_edge_cases_fall_back_to_string() {
    let cases = [
        "2006-01-02 15",
        "2006-01-02 15:04+08:00",
        "2006-01-02 15:04:05+0800",
        "2006-01-02T25:00:00Z",
        "2006-01-02T15:04:05+08:60",
        "123456AM",
        "12:0AM",
        "Xyz Jan  2 15:04:05 2006",
        "Mon Jan  2 15:04:05 20067",
        "Mon Jan  2 15:04:05 ABCD 2006",
        "Mon Jan  2 15:04:05 A1T 2006",
        "Mon Jan  2 15:04:05 ABCDEF 2006",
    ];
    for s in cases {
        let v = EvaluableExpression::new(&format!("'{s}'"))
            .unwrap()
            .eval(&())
            .unwrap();
        assert_eq!(v, Value::String(s.into()), "{s}");
    }

    // Valid 4-letter and 5-letter TZ names ending in 'T' (e.g. CEST, AKDT, WITA)
    for s in [
        "Mon Jan  2 15:04:05 CEST 2006",
        "Mon Jan  2 15:04:05 AKDT 2006",
        "Mon Jan  2 15:04:05 WITA 2006",
    ] {
        let v = EvaluableExpression::new(&format!("'{s}'"))
            .unwrap()
            .eval(&())
            .unwrap();
        assert!(matches!(v, Value::Time(_)), "{s}: {v:?}");
    }
}

#[test]
fn value_conversions_formatting_and_parameters() {
    let big_u64 = u64::MAX;
    let v_int = Value::from(big_u64);
    let v_int2 = Value::from(big_u64 - 1);
    assert_eq!(v_int, Value::Integer(big_u64 as i128));
    assert_ne!(v_int, v_int2);
    assert_ne!(v_int, Value::Numeric(big_u64 as f64));
    assert_ne!(v_int, Value::String("x".into()));
    assert!(v_int.as_f64().is_some());
    assert_eq!(v_int.to_string(), big_u64.to_string());

    // Display formatting for Inf, -Inf, Integer, Object
    assert_eq!(Value::Numeric(f64::INFINITY).to_string(), "+Inf");
    assert_eq!(Value::Numeric(f64::NEG_INFINITY).to_string(), "-Inf");
    let obj = Value::Object(BTreeMap::from([
        ("a".into(), Value::Numeric(1.0)),
        ("b".into(), Value::String("x".into())),
    ]));
    assert_eq!(obj.to_string(), "map[a:1 b:x]");

    // TryFrom conversions (success and failure)
    assert!(bool::try_from(Value::Bool(true)).unwrap());
    assert!(bool::try_from(Value::Nil).is_err());

    assert_eq!(String::try_from(Value::String("hi".into())).unwrap(), "hi");
    assert!(String::try_from(Value::Nil).is_err());

    let arr = vec![Value::Numeric(1.0)];
    assert_eq!(Vec::<Value>::try_from(Value::Array(arr.clone())).unwrap(), arr);
    assert!(Vec::<Value>::try_from(Value::Nil).is_err());

    let map = BTreeMap::from([("k".into(), Value::Bool(false))]);
    assert_eq!(
        BTreeMap::<String, Value>::try_from(Value::Object(map.clone())).unwrap(),
        map
    );
    assert!(BTreeMap::<String, Value>::try_from(Value::Nil).is_err());

    let s_val = Value::String("abc".into());
    assert_eq!(<&str>::try_from(&s_val).unwrap(), "abc");
    assert!(<&str>::try_from(&Value::Nil).is_err());

    assert_eq!(f64::try_from(Value::Numeric(2.5)).unwrap(), 2.5);
    assert!(f64::try_from(Value::String("nope".into())).is_err());

    // JSON <-> Value round trips including u64 > i64::MAX
    let big_json = json!({
        "n": null,
        "b": true,
        "s": "str",
        "f": 1.25,
        "u": u64::MAX,
        "a": [1, "two"],
    });
    let val = Value::from(&big_json);
    let back: serde_json::Value = val.clone().into();
    assert_eq!(back["u"], json!(u64::MAX));
    assert_eq!(back["n"], json!(null));
    assert_eq!(back["b"], json!(true));
    assert_eq!(back["s"], json!("str"));
    assert_eq!(back["a"], json!([1.0, "two"]));

    // Parameters for Value (including nested lookup and non-object fallback)
    assert_eq!(Parameters::get(&val, "u").unwrap(), Value::from(u64::MAX));
    assert!(Parameters::get(&Value::Numeric(1.0), "a.b").is_err());
    let nested = Value::Object(BTreeMap::from([(
        "user".into(),
        Value::Object(BTreeMap::from([("name".into(), Value::String("alice".into()))])),
    )]));
    assert_eq!(
        Parameters::get(&nested, "user.name").unwrap(),
        Value::String("alice".into())
    );
    assert!(Parameters::get(&nested, "user.missing").is_err());
    let _ = MapParameters::new();
}
