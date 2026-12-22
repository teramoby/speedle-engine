use regex::Regex;
use std::collections::HashMap;

// Go uses ASCII Perl classes even when the surrounding pattern is Unicode.
fn compile(source: &str) -> Result<Regex, regex::Error> {
    let mut pattern = String::with_capacity(source.len());
    let mut chars = source.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            pattern.push(c);
            continue;
        }
        match chars.next() {
            Some('w') => pattern.push_str("[a-zA-Z0-9_]"),
            Some('W') => pattern.push_str("[^a-zA-Z0-9_]"),
            Some('d') => pattern.push_str("[0-9]"),
            Some('D') => pattern.push_str("[^0-9]"),
            Some('s') => pattern.push_str(r"[\t\n\f\r ]"),
            Some('S') => pattern.push_str(r"[^\t\n\f\r ]"),
            Some('b') => pattern.push_str(r"(?-u:\b)"),
            Some('B') => pattern.push_str(r"(?-u:\B)"),
            Some('Q') => {
                let mut quoted = String::new();
                while let Some(q) = chars.next() {
                    if q == '\\' && chars.as_str().starts_with('E') {
                        chars.next();
                        break;
                    }
                    quoted.push(q);
                }
                pattern.push_str(&regex::escape(&quoted));
            }
            Some(x) => {
                pattern.push('\\');
                pattern.push(x);
            }
            None => pattern.push('\\'),
        }
    }
    Regex::new(&pattern)
}

/// One compilation per distinct resource expression, including invalid ones.
#[derive(Default)]
pub struct ExpressionCache {
    entries: HashMap<String, (usize, Result<Regex, regex::Error>)>,
}
impl ExpressionCache {
    pub fn acquire(&mut self, expr: &str) {
        let entry = self
            .entries
            .entry(expr.to_owned())
            .or_insert_with(|| (0, compile(expr)));
        entry.0 += 1;
    }
    pub fn release(&mut self, expr: &str) {
        if let Some((refs, _)) = self.entries.get_mut(expr) {
            *refs -= 1;
            if *refs == 0 {
                self.entries.remove(expr);
            }
        }
    }
    pub fn size(&self) -> usize {
        self.entries.len()
    }
    pub fn match_string(&self, expr: &str, resource: &str) -> Result<bool, regex::Error> {
        match self.entries.get(expr) {
            Some((_, compiled)) => compiled
                .as_ref()
                .map(|re| re.is_match(resource))
                .map_err(Clone::clone),
            None => compile(expr).map(|re| re.is_match(resource)),
        }
    }
}
