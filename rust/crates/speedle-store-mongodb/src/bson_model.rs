//! Go's BSON tags differ from the JSON tags on the public PMS types.
//! Keep the mapping local to the store, including Go's field order and omitempty rules.

use bson::{doc, Bson, Document};
use serde::de::{DeserializeOwned, Error as _};
use speedle_api::pms::{Function, Permission, Policy, RolePolicy, Service};
use speedle_api::suid::Suid;
use std::collections::BTreeMap;

type Result<T> = bson::de::Result<T>;

fn field<T: Default + DeserializeOwned>(doc: &mut Document, key: &str) -> Result<T> {
    match doc.remove(key) {
        None | Some(Bson::Null) => Ok(T::default()),
        Some(value) => bson::from_bson(value),
    }
}

fn nested<T>(doc: &mut Document, key: &str, decode: fn(Document) -> Result<T>) -> Result<Vec<T>> {
    // Move embedded documents directly. Deserializing them into BSON again
    // would traverse every policy and permission before decoding its fields.
    match doc.remove(key) {
        None | Some(Bson::Null) => Ok(Vec::new()),
        Some(Bson::Array(items)) => items
            .into_iter()
            .map(|item| match item {
                Bson::Document(d) => decode(d),
                _ => Err(bson::de::Error::custom(format!(
                    "expected a document in {key}"
                ))),
            })
            .collect(),
        _ => Err(bson::de::Error::custom(format!(
            "expected an array for {key}"
        ))),
    }
}

fn optional(doc: &mut Document, key: &str, value: impl Into<Bson>) {
    let value = value.into();
    let empty = match &value {
        Bson::String(s) => s.is_empty(),
        Bson::Array(a) => a.is_empty(),
        Bson::Boolean(false) | Bson::Int64(0) => true,
        _ => false,
    };
    if !empty {
        doc.insert(key, value);
    }
}

fn metadata(doc: &mut Document, values: &BTreeMap<String, String>) {
    if !values.is_empty() {
        doc.insert(
            "metadata",
            values
                .iter()
                .map(|(k, v)| (k.clone(), Bson::from(v)))
                .collect::<Document>(),
        );
    }
}

fn encode_permission(p: &Permission) -> Document {
    // Permission has JSON tags only. The Go BSON codec includes all three fields.
    doc! { "resource": &p.resource, "resourceexpression": &p.resource_expression, "actions": &p.actions }
}

fn decode_permission(mut d: Document) -> Result<Permission> {
    Ok(Permission {
        resource: field(&mut d, "resource")?,
        resource_expression: field(&mut d, "resourceexpression")?,
        actions: field(&mut d, "actions")?,
    })
}

pub(super) fn encode_policy(p: &Policy, id: &str) -> Document {
    let mut d = doc! { "_id": id };
    optional(&mut d, "name", &p.name);
    optional(&mut d, "effect", &p.effect);
    optional(
        &mut d,
        "permissions",
        p.permissions
            .iter()
            .map(encode_permission)
            .collect::<Vec<_>>(),
    );
    optional(&mut d, "principals", &p.principals);
    optional(&mut d, "condition", &p.condition);
    metadata(&mut d, &p.metadata);
    d
}

fn decode_policy(mut d: Document) -> Result<Policy> {
    // The Go [][]string representation also allows a nil inner slice.
    let principals: Vec<Option<Vec<String>>> = field(&mut d, "principals")?;
    Ok(Policy {
        id: field(&mut d, "_id")?,
        name: field(&mut d, "name")?,
        effect: field(&mut d, "effect")?,
        permissions: nested(&mut d, "permissions", decode_permission)?,
        principals: principals
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect(),
        condition: field(&mut d, "condition")?,
        metadata: field(&mut d, "metadata")?,
    })
}

pub(super) fn encode_role_policy(p: &RolePolicy, id: &str) -> Document {
    let mut d = doc! { "_id": id };
    optional(&mut d, "name", &p.name);
    optional(&mut d, "effect", &p.effect);
    optional(&mut d, "roles", &p.roles);
    optional(&mut d, "principals", &p.principals);
    optional(&mut d, "resources", &p.resources);
    optional(&mut d, "resourceexpressions", &p.resource_expressions);
    optional(&mut d, "condition", &p.condition);
    metadata(&mut d, &p.metadata);
    d
}

fn decode_role_policy(mut d: Document) -> Result<RolePolicy> {
    Ok(RolePolicy {
        id: field(&mut d, "_id")?,
        name: field(&mut d, "name")?,
        effect: field(&mut d, "effect")?,
        roles: field(&mut d, "roles")?,
        principals: field(&mut d, "principals")?,
        resources: field(&mut d, "resources")?,
        resource_expressions: field(&mut d, "resourceexpressions")?,
        condition: field(&mut d, "condition")?,
        metadata: field(&mut d, "metadata")?,
    })
}

#[derive(Clone, Copy)]
pub(super) enum IdMode {
    Create,
    Restore,
}

impl IdMode {
    fn id(self, supplied: &str) -> String {
        if matches!(self, Self::Restore) && !supplied.is_empty() {
            supplied.to_owned()
        } else {
            Suid::new().to_string()
        }
    }
}

pub(super) fn encode_service(s: &Service, mode: IdMode) -> Document {
    let mut d = doc! { "_id": &s.name };
    optional(&mut d, "type", &s.service_type);
    optional(
        &mut d,
        "policies",
        s.policies
            .iter()
            .map(|p| encode_policy(p, &mode.id(&p.id)))
            .collect::<Vec<_>>(),
    );
    optional(
        &mut d,
        "rolepolicies",
        s.role_policies
            .iter()
            .map(|p| encode_role_policy(p, &mode.id(&p.id)))
            .collect::<Vec<_>>(),
    );
    metadata(&mut d, &s.metadata);
    d
}

pub(super) fn decode_service(mut d: Document) -> Result<Service> {
    Ok(Service {
        name: field(&mut d, "_id")?,
        service_type: field(&mut d, "type")?,
        policies: nested(&mut d, "policies", decode_policy)?,
        role_policies: nested(&mut d, "rolepolicies", decode_role_policy)?,
        metadata: field(&mut d, "metadata")?,
    })
}

pub(super) fn encode_function(f: &Function) -> Document {
    let mut d = doc! { "_id": &f.name };
    optional(&mut d, "description", &f.description);
    d.insert("funcurl", &f.func_url);
    d.insert("localfuncurl", &f.local_func_url);
    optional(&mut d, "ca", &f.ca);
    optional(&mut d, "resultcachable", f.result_cachable);
    optional(&mut d, "resultttl", f.result_ttl);
    optional(&mut d, "params", &f.params);
    optional(&mut d, "result", &f.result);
    metadata(&mut d, &f.metadata);
    d
}

pub(super) fn decode_function(mut d: Document) -> Result<Function> {
    Ok(Function {
        name: field(&mut d, "_id")?,
        description: field(&mut d, "description")?,
        func_url: field(&mut d, "funcurl")?,
        local_func_url: field(&mut d, "localfuncurl")?,
        ca: field(&mut d, "ca")?,
        result_cachable: field(&mut d, "resultcachable")?,
        result_ttl: field(&mut d, "resultttl")?,
        params: field(&mut d, "params")?,
        result: field(&mut d, "result")?,
        metadata: field(&mut d, "metadata")?,
    })
}
