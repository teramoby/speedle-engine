use serde_json::json;
use speedle_api::ErrorCode;
use speedle_condexpr::{avg, builtin_functions, is_sub_set, max, min, sqrt, sum, Value};
use std::collections::BTreeMap;

#[test]
fn numeric_builtins_happy_paths() {
    assert_eq!(max(&[1.0.into(), 2.0.into(), 3.0.into()]).unwrap(), 3.0.into());
    assert_eq!(max(&[4.0.into()]).unwrap(), 4.0.into());
    assert_eq!(min(&[3.0.into(), 2.0.into(), 1.0.into()]).unwrap(), 1.0.into());
    assert_eq!(sum(&[1.0.into(), 2.0.into(), 3.0.into()]).unwrap(), 6.0.into());
    assert_eq!(avg(&[1.0.into(), 2.0.into(), 3.0.into()]).unwrap(), 2.0.into());
    assert_eq!(sqrt(&[16.0.into()]).unwrap(), 4.0.into());
    assert_eq!(sqrt(&[0.0.into()]).unwrap(), 0.0.into());

    // Signed zeros follow Go math.Max / math.Min (+0.0 > -0.0)
    let m_max = max(&[(-0.0).into(), 0.0.into()]).unwrap().as_f64().unwrap();
    assert!(m_max.is_sign_positive());
    let m_min = min(&[0.0.into(), (-0.0).into()]).unwrap().as_f64().unwrap();
    assert!(m_min.is_sign_negative());
}

#[test]
fn builtins_reject_bad_arguments_matrix() {
    type BuiltinFn = fn(&[Value]) -> Result<Value, speedle_condexpr::CondExprError>;
    let fns: [(&str, BuiltinFn); 5] = [
        ("Sqrt", sqrt),
        ("Max", max),
        ("Min", min),
        ("Sum", sum),
        ("Avg", avg),
    ];
    let bad_vals = [
        Value::Nil,
        Value::String("1".into()),
        Value::Bool(true),
        Value::Array(vec![1.0.into()]),
        Value::Numeric(f64::NAN),
        Value::Numeric(f64::INFINITY),
        Value::Numeric(f64::NEG_INFINITY),
    ];

    for (name, func) in fns {
        for bad in &bad_vals {
            for pos in 0..2 {
                let args = if name == "Sqrt" {
                    vec![bad.clone()]
                } else {
                    let mut a = vec![Value::Numeric(1.0), Value::Numeric(2.0)];
                    a[pos] = bad.clone();
                    a
                };
                let err = func(&args).unwrap_err();
                assert_eq!(err.code(), ErrorCode::BuiltInFuncError, "{name} {bad:?}");
            }
        }
    }

    for (name, func) in [("Sqrt", sqrt as fn(&[Value]) -> _), ("Max", max), ("Min", min)] {
        assert_eq!(
            func(&[]).unwrap_err().code(),
            ErrorCode::BuiltInFuncError,
            "{name} empty"
        );
    }
    for func in [sum as fn(&[Value]) -> _, avg] {
        assert_eq!(func(&[]).unwrap(), 0.0.into());
    }

    assert_eq!(sqrt(&[(-1.0).into()]).unwrap_err().code(), ErrorCode::BuiltInFuncError);
    assert_eq!(sqrt(&[1.0.into(), 2.0.into()]).unwrap_err().code(), ErrorCode::BuiltInFuncError);
    assert_eq!(
        sum(&[f64::MAX.into(), f64::MAX.into()]).unwrap_err().code(),
        ErrorCode::BuiltInFuncError
    );
    assert_eq!(avg(&[f64::MAX.into(), f64::MAX.into()]).unwrap(), f64::MAX.into());

    // 11 finite maxima overflow even after scaling due to upward rounding
    let eleven = vec![Value::Numeric(f64::MAX); 11];
    assert_eq!(
        avg(&eleven).unwrap_err().code(),
        ErrorCode::BuiltInFuncError
    );
}

#[test]
fn subset_contract_and_arity_and_nonfinite() {
    for args in [
        vec![],
        vec![1.0.into()],
        vec![json!([1.0]).into(), Value::Nil],
        vec![Value::Array(vec![f64::NAN.into()]), json!([1.0]).into()],
        vec![json!([1.0]).into(), Value::Array(vec![f64::INFINITY.into()])],
        vec![json!(["a"]).into(), Value::Numeric(1.0)],
    ] {
        assert_eq!(
            is_sub_set(&args).unwrap_err().code(),
            ErrorCode::BuiltInFuncError,
            "{args:?}"
        );
    }

    let cases: &[(&str, Value, Value, bool, bool)] = &[
        ("strings", json!(["b", "a"]).into(), json!(["a", "b", "c"]).into(), true, false),
        ("duplicates", json!(["a", "a", "b"]).into(), json!(["a", "b"]).into(), true, false),
        ("numeric", json!([1, 2]).into(), json!([2.0, 1.0, 3.0]).into(), true, false),
        (
            "large-uint64-precision",
            Value::Array(vec![Value::from(u64::MAX)]),
            Value::Array(vec![Value::from(u64::MAX - 1)]),
            false,
            false,
        ),
        (
            "exact-vs-rounded-u64",
            Value::Array(vec![Value::from(9_007_199_254_740_993u64)]),
            Value::Array(vec![Value::from(9_007_199_254_740_992u64)]),
            false,
            false,
        ),
        (
            "large-float-outside-i128",
            Value::Array(vec![Value::Numeric(1e40)]),
            Value::Array(vec![Value::Numeric(1e40)]),
            true,
            false,
        ),
        (
            "time-elements",
            Value::Array(vec![Value::Time(100.0)]),
            Value::Array(vec![Value::Numeric(100.0), Value::Time(200.0)]),
            true,
            false,
        ),
        ("bool", json!([true]).into(), json!([false, true]).into(), true, false),
        ("absent", json!(["z"]).into(), json!(["a"]).into(), false, false),
        ("empty-left", json!([]).into(), json!(["a"]).into(), false, false),
        ("empty-right", json!(["a"]).into(), json!([]).into(), false, false),
        ("empty-both", json!([]).into(), json!([]).into(), false, false),
        ("nested", json!([["a"]]).into(), json!([["a"]]).into(), false, true),
        (
            "map",
            Value::Array(vec![Value::Object(BTreeMap::from([("a".into(), 1.into())]))]),
            Value::Array(vec![Value::Object(BTreeMap::from([("a".into(), 1.into())]))]),
            false,
            true,
        ),
        ("mixed", json!(["a", true]).into(), json!(["a", true]).into(), false, true),
        ("nil-element", json!([null]).into(), json!(["a"]).into(), false, true),
        ("nil-right", json!(["a"]).into(), Value::Nil, false, true),
    ];

    for (name, a, b, want, bad) in cases {
        let res = is_sub_set(&[a.clone(), b.clone()]);
        if *bad {
            assert_eq!(res.unwrap_err().code(), ErrorCode::BuiltInFuncError, "{name}");
        } else {
            assert_eq!(res.unwrap(), Value::Bool(*want), "{name}");
        }
    }

    // Flattened first slice
    assert_eq!(
        is_sub_set(&["a".into(), "b".into(), json!(["a", "b"]).into()]).unwrap(),
        Value::Bool(true)
    );

    // Registry contains all 6 built-ins
    let funcs = builtin_functions();
    assert_eq!(funcs.len(), 6);
    for name in ["Sqrt", "Max", "Min", "Sum", "Avg", "IsSubSet"] {
        assert!(funcs.contains_key(name));
    }
}
