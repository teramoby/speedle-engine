use crate::{radix::Radix, ExpressionCache};
use std::collections::HashMap;

#[derive(Default)]
pub(crate) struct Index {
    any: Bucket,
    principals: HashMap<String, PrincipalBucket>,
}

// Large stores commonly have one grant per principal. Keep that first
// exact or unrestricted resource inline, promoting to an index on collision.
enum PrincipalBucket {
    Single { id: usize, resource: Option<String> },
    Indexed(Box<Bucket>),
}
impl PrincipalBucket {
    fn new(id: usize, key: SingleResource<'_>, add: &impl Fn(&mut Bucket)) -> Self {
        match key {
            SingleResource::Any => Self::Single { id, resource: None },
            SingleResource::Exact(r) => Self::Single {
                id,
                resource: Some(r.to_owned()),
            },
            SingleResource::Complex => {
                let mut bucket = Box::<Bucket>::default();
                bucket.all.push(id);
                add(&mut bucket);
                Self::Indexed(bucket)
            }
        }
    }
    fn insert(&mut self, id: usize, add: &impl Fn(&mut Bucket)) {
        if let Self::Single { id: old, resource } = self {
            if *old == id {
                return;
            }
            let mut bucket = Box::<Bucket>::default();
            bucket.all.push(*old);
            if let Some(r) = resource.take() {
                bucket.exact.insert(r, vec![*old]);
            } else {
                bucket.any.push(*old);
            }
            *self = Self::Indexed(bucket);
        }
        if let Self::Indexed(bucket) = self {
            if bucket.all.last() != Some(&id) {
                bucket.all.push(id);
                add(bucket);
            }
        }
    }
    fn collect(&self, resource: Option<&str>, cache: &ExpressionCache, out: &mut Vec<usize>) {
        match self {
            Self::Single { id, resource: r } => {
                if resource.is_none() || r.is_none() || r.as_deref() == resource {
                    out.push(*id);
                }
            }
            Self::Indexed(bucket) => bucket.collect(resource, cache, out),
        }
    }
}
#[derive(Clone, Copy)]
pub(crate) enum SingleResource<'a> {
    Any,
    Exact(&'a str),
    Complex,
}

#[derive(Default)]
pub(crate) struct Bucket {
    all: Vec<usize>,
    pub any: Vec<usize>,
    pub exact: HashMap<String, Vec<usize>>,
    prefixes: Radix,
    suffixes: Radix,
    patterns: HashMap<String, Vec<usize>>,
}

fn literal(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/'))
}

impl Bucket {
    pub fn expression(&mut self, expr: &str, id: usize) {
        let left = expr.strip_prefix('^').unwrap_or(expr);
        let inner = left.strip_suffix('$').unwrap_or(left);
        if inner == ".*" {
            self.any.push(id);
            return;
        }
        if expr.starts_with('^') {
            if let Some(key) = inner.strip_suffix(".*").filter(|s| literal(s)) {
                self.prefixes.insert(key.as_bytes(), id);
                return;
            }
        }
        if expr.ends_with('$') {
            if let Some(key) = inner.strip_prefix(".*").filter(|s| literal(s)) {
                self.suffixes
                    .insert(&key.bytes().rev().collect::<Vec<_>>(), id);
                return;
            }
        }
        self.patterns.entry(expr.into()).or_default().push(id);
    }
    fn collect(&self, resource: Option<&str>, cache: &ExpressionCache, out: &mut Vec<usize>) {
        let Some(r) = resource else {
            out.extend_from_slice(&self.all);
            return;
        };
        out.extend_from_slice(&self.any);
        if let Some(ids) = self.exact.get(r) {
            out.extend_from_slice(ids);
        }
        self.prefixes.collect(r.bytes(), out);
        self.suffixes.collect(r.bytes().rev(), out);
        for (pattern, ids) in &self.patterns {
            if cache.match_string(pattern, r).unwrap_or(false) {
                out.extend_from_slice(ids);
            }
        }
    }
}

impl Index {
    pub fn add<'a>(
        &mut self,
        id: usize,
        principals: impl Iterator<Item = &'a String>,
        resource: SingleResource<'_>,
        add: impl Fn(&mut Bucket),
    ) {
        let mut any = true;
        for key in principals {
            any = false;
            self.principals
                .entry(key.clone())
                .and_modify(|bucket| bucket.insert(id, &add))
                .or_insert_with(|| PrincipalBucket::new(id, resource, &add));
        }
        if any {
            self.any.all.push(id);
            add(&mut self.any);
        }
    }
    pub fn candidates(
        &self,
        principals: &[String],
        resource: Option<&str>,
        cache: &ExpressionCache,
    ) -> Vec<usize> {
        let mut result = vec![];
        self.any.collect(resource, cache, &mut result);
        for p in principals {
            if let Some(bucket) = self.principals.get(p) {
                bucket.collect(resource, cache, &mut result);
            }
        }
        result.sort_unstable();
        result.dedup();
        result
    }
}
