//! Helpers for comparing Go and Rust outputs.

use serde_json::Value;
use std::collections::HashMap;
use std::fmt;

/// Replaces server-generated IDs (random SUIDs) with stable placeholders, in
/// first-seen order, so two runs of the same script can be compared.
#[derive(Debug, Default)]
pub struct IdMap {
    ids: HashMap<String, String>,
    order: Vec<String>,
}

impl IdMap {
    /// Record every non-empty string under an `"id"` key in `v`.
    pub fn learn(&mut self, v: &Value) {
        match v {
            Value::Object(m) => {
                for (k, val) in m {
                    match (k.as_str(), val) {
                        ("id", Value::String(s)) if !s.is_empty() => self.add(s),
                        _ => self.learn(val),
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|x| self.learn(x)),
            _ => {}
        }
    }

    pub fn add(&mut self, id: &str) {
        if !self.ids.contains_key(id) {
            self.ids.insert(id.to_owned(), format!("<id{}>", self.order.len() + 1));
            self.order.push(id.to_owned());
        }
    }

    /// The `n`-th learned ID (1-based).
    pub fn nth(&self, n: usize) -> Option<&str> {
        self.order.get(n - 1).map(String::as_str)
    }

    /// Replace every learned ID occurring in `text` (longest first).
    pub fn apply(&self, text: &str) -> String {
        let mut ids: Vec<&String> = self.order.iter().collect();
        ids.sort_by_key(|s| std::cmp::Reverse(s.len()));
        let mut out = text.to_owned();
        for id in ids {
            out = out.replace(id.as_str(), &self.ids[id]);
        }
        out
    }
}

/// Parse `text` as JSON if possible, else keep it as a string value.
pub fn json_or_text(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.trim_end().to_owned()))
}

/// Replace volatile values (`metadata.createtime` timestamps) with a fixed
/// placeholder; the Go and Rust servers are exercised a few ms apart.
pub fn scrub(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, val)| match (k.as_str(), val) {
                    ("createtime", Value::String(_)) => (k.clone(), Value::String("<time>".into())),
                    _ => (k.clone(), scrub(val)),
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(scrub).collect()),
        other => other.clone(),
    }
}

/// Text form of [`scrub`]: blank the value of every `"createtime"` key in
/// (possibly pretty-printed, possibly non-JSON-prefixed) output.
pub fn scrub_text(text: &str) -> String {
    const KEY: &str = "\"createtime\"";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(KEY) {
        let (head, tail) = rest.split_at(pos + KEY.len());
        out.push_str(head);
        // Expect `: "value"` with optional whitespace.
        let after_colon = tail.trim_start().strip_prefix(':').map(str::trim_start);
        match after_colon.and_then(|t| t.strip_prefix('"')).and_then(|t| t.find('"').map(|e| (t, e))) {
            Some((t, end)) => {
                out.push_str(&tail[..tail.len() - t.len() - 1]);
                out.push_str("\"<time>\"");
                rest = &t[end + 1..];
            }
            None => rest = tail,
        }
    }
    out.push_str(rest);
    out
}

/// Every JSON document found in CLI output: the whole text, each line, and
/// the text from the first `{`/`[` (for `"x created\n{...}"` output).
pub fn json_docs(text: &str) -> Vec<Value> {
    let mut docs = Vec::new();
    let mut try_parse = |s: &str| {
        if let Ok(v) = serde_json::from_str::<Value>(s.trim()) {
            docs.push(v);
        }
    };
    try_parse(text);
    if let Some(i) = text.find(['{', '[']) {
        try_parse(&text[i..]);
    }
    text.lines().for_each(&mut try_parse);
    docs
}

/// Undo Go `encoding/json` HTML escaping (`<`, `>`, `&` as `\u003c` ...).
pub fn unescape_html(text: &str) -> String {
    text.replace("\\u003c", "<").replace("\\u003e", ">").replace("\\u0026", "&")
}

/// Treat JSON `null` as an empty array (Go encodes nil slices as `null`).
pub fn null_as_empty(v: &Value) -> Value {
    if v.is_null() {
        Value::Array(vec![])
    } else {
        v.clone()
    }
}

/// Sort an array value by each element's JSON text (order-insensitive compare).
pub fn sorted(v: &Value) -> Value {
    match v {
        Value::Array(a) => {
            let mut a = a.clone();
            a.sort_by_key(|x| x.to_string());
            Value::Array(a)
        }
        other => other.clone(),
    }
}

/// Pass/fail tally for one differential area.
#[derive(Debug)]
pub struct Tally {
    pub area: String,
    pub passed: usize,
    pub failures: Vec<String>,
    /// Mismatches matched by a documented known-divergence rule; reported
    /// but not failing.
    pub known: Vec<String>,
}

impl Tally {
    pub fn new(area: &str) -> Self {
        Self { area: area.into(), passed: 0, failures: Vec::new(), known: Vec::new() }
    }

    /// Record one case; `go` and `rust` are compared for equality.
    pub fn check<T: PartialEq + fmt::Debug>(&mut self, case: &str, go: &T, rust: &T) {
        if go == rust {
            self.passed += 1;
        } else {
            self.failures.push(format!("{case}\n    go:   {go:?}\n    rust: {rust:?}"));
        }
    }

    /// Like [`Tally::check`], but a mismatch for which `known` returns a
    /// reason is recorded as a known divergence instead of a failure.
    pub fn check_or_known<T: PartialEq + fmt::Debug>(
        &mut self,
        case: &str,
        go: &T,
        rust: &T,
        known: impl FnOnce() -> Option<String>,
    ) {
        if go == rust {
            self.passed += 1;
        } else if let Some(reason) = known() {
            self.known.push(format!("{case}\n    reason: {reason}\n    go:   {go:?}\n    rust: {rust:?}"));
        } else {
            self.failures.push(format!("{case}\n    go:   {go:?}\n    rust: {rust:?}"));
        }
    }

    pub fn total(&self) -> usize {
        self.passed + self.failures.len() + self.known.len()
    }

    fn print(&self) {
        println!(
            "DIFF {}: {}/{} matched, {} known divergences, {} mismatched",
            self.area,
            self.passed,
            self.total(),
            self.known.len(),
            self.failures.len()
        );
        for k in &self.known {
            println!("KNOWN [{}] {k}", self.area);
        }
        for f in &self.failures {
            println!("MISMATCH [{}] {f}", self.area);
        }
    }

    /// Print the summary line and failures; panic if anything differed.
    pub fn finish(self) {
        finish_all(vec![self]);
    }
}

/// Print every tally, then panic if any of them recorded a mismatch.
pub fn finish_all(tallies: Vec<Tally>) {
    tallies.iter().for_each(Tally::print);
    let bad: Vec<String> = tallies
        .iter()
        .filter(|t| !t.failures.is_empty())
        .map(|t| format!("{} ({} of {})", t.area, t.failures.len(), t.total()))
        .collect();
    assert!(bad.is_empty(), "Go/Rust mismatches in {} (see stdout)", bad.join(", "));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn id_map_is_stable() {
        let mut m = IdMap::default();
        m.learn(&json!([{"id": "abc"}, {"x": {"id": "abcdef"}}, {"id": ""}]));
        assert_eq!(m.apply("abcdef abc"), "<id2> <id1>");
        assert_eq!(m.nth(1), Some("abc"));
    }

    #[test]
    fn scrub_text_blanks_createtime() {
        let t = "x created\n{\"a\":1,\"createtime\":\"2026-01-01T00:00:00Z\"}\n{\n  \"createtime\": \"y\"\n}";
        assert_eq!(scrub_text(t), "x created\n{\"a\":1,\"createtime\":\"<time>\"}\n{\n  \"createtime\": \"<time>\"\n}");
        assert_eq!(json_docs("policy created\n{\"id\":\"q\"}\n").len(), 2);
        assert_eq!(unescape_html("a \\u003e b"), "a > b");
    }

    #[test]
    fn tally_counts() {
        let mut t = Tally::new("x");
        t.check("a", &1, &1);
        t.check("b", &1, &2);
        t.check_or_known("c", &1, &2, || Some("documented".into()));
        assert_eq!((t.passed, t.failures.len(), t.known.len(), t.total()), (1, 1, 1, 3));
    }
}
