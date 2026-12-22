use crate::ads_pb as pb;
use prost::Message;
use prost_types::{DescriptorProto, FileDescriptorSet};
use serde_json::{json, Value};
use speedle_api::{
    ads::RequestContext,
    gate::{self, Operation},
};
use speedle_runtime::logging::{audit_log, AuditContext, AuditEntry, Format, Logger};
use std::{fmt::Write, sync::LazyLock};

pub(crate) fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    v == &T::default()
}

#[derive(Clone)]
pub(crate) struct Audit {
    pub logger: Logger,
    pub format: Format,
}
impl Audit {
    fn record(&self, entry: AuditEntry) {
        if let Err(err) = audit_log(&self.logger, &AuditContext::default(), &entry) {
            tracing::warn!(%err,"audit write failed");
        }
    }
    pub fn gated(
        &self,
        op: Operation,
        ctx: &RequestContext,
        result: &Result<gate::Response, String>,
        grpc: bool,
    ) {
        let name = if grpc {
            format!("[gRPC]{op}")
        } else {
            op.to_string()
        };
        let req = json!({"serviceName":ctx.service_name,"decisionSource":"upstream"});
        let mut entry = match result {
            Err(e) => AuditEntry::failed(name, req, e),
            Ok(r) if !r.error_message.is_empty() => AuditEntry::failed(name, req, &r.error_message),
            Ok(r) => AuditEntry::succeeded(
                name,
                req,
                json!({"allowed":r.allowed,"reason":r.reason,"roles":r.roles,"permissions":r.permissions}),
            ),
        };
        if !grpc {
            entry.request = entry
                .request
                .remove("requestValue")
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
            entry.response = entry
                .response
                .remove("responseValue")
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
        }
        self.record(entry);
    }
    pub fn local<T: AuditValue>(
        &self,
        op: Operation,
        ctx: &RequestContext,
        result: &speedle_api::Result<T>,
    ) {
        let name = if op == Operation::Discover {
            "[gRPC]Discovery".into()
        } else {
            format!("[gRPC]{op}")
        };
        let mut request = json!(ctx);
        redact(&mut request);
        self.record(match result {
            Err(e) => AuditEntry::failed(name, request, e.to_string()),
            Ok(_) if op == Operation::Discover => AuditEntry::succeeded(name, request, Value::Null),
            Ok(r) => AuditEntry::succeeded(name, request, r.value(self.format)),
        });
    }
}

// Never copy bearer credentials from the wire into a durable log.
fn redact(ctx: &mut Value) {
    if let Some(subject) = ctx.get_mut("subject").and_then(Value::as_object_mut) {
        subject.remove("token");
    }
}

pub(crate) trait AuditValue {
    fn value(&self, format: Format) -> Value;
}
impl AuditValue for pb::IsAllowedResponse {
    fn value(&self, _: Format) -> Value {
        json!(self)
    }
}
impl AuditValue for pb::AllRoleResponse {
    fn value(&self, _: Format) -> Value {
        json!(self.roles)
    }
}
impl AuditValue for pb::AllPermissionResponse {
    fn value(&self, format: Format) -> Value {
        match format {
            Format::Json => json!(self.permissions),
            Format::Text => {
                let items = self
                    .permissions
                    .iter()
                    .map(|p| text("AllPermissionResponse.Permission", &json!(p)))
                    .collect::<Vec<_>>();
                format!("[{}]", items.join(" ")).into()
            }
        }
    }
}
impl AuditValue for pb::EvaluationDebugResponse {
    fn value(&self, format: Format) -> Value {
        let mut value = json!(self);
        if let Some(ctx) = value.get_mut("requestContext") {
            redact(ctx);
        }
        match format {
            Format::Json => value,
            Format::Text => text("EvaluationDebugResponse", &value).into(),
        }
    }
}

// Go's text audit representation follows declaration order, even for nested
// messages. Use the same descriptors as reflection to preserve that order.
static SCHEMA: LazyLock<FileDescriptorSet> = LazyLock::new(|| {
    FileDescriptorSet::decode(pb::FILE_DESCRIPTOR_SET).expect("generated ADS descriptor")
});
fn descriptor(name: &str) -> Option<&'static DescriptorProto> {
    let mut path = name.trim_start_matches(".speedle.ads.").split('.');
    let name = path.next()?;
    let mut desc = SCHEMA
        .file
        .iter()
        .flat_map(|f| &f.message_type)
        .find(|m| m.name() == name)?;
    for segment in path {
        desc = desc.nested_type.iter().find(|m| m.name() == segment)?;
    }
    Some(desc)
}
fn text(name: &str, value: &Value) -> String {
    let Some(desc) = descriptor(name) else {
        return "<nil>".into();
    };
    let mut out = String::new();
    for field in &desc.field {
        let key = field.name();
        let Some(v) = value.get(key) else { continue };
        if key == "attributes" {
            if let Some(map) = v.as_object() {
                for (k, item) in map.iter().collect::<std::collections::BTreeMap<_, _>>() {
                    out.push_str("attributes:<key:");
                    quoted(&mut out, k);
                    out.push_str(" value:");
                    quoted(&mut out, item.as_str().unwrap_or_default());
                    out.push_str(" > ");
                }
            }
            continue;
        }
        for item in v
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_else(|| std::slice::from_ref(v))
        {
            out.push_str(key);
            out.push(':');
            match item {
                Value::String(s) => quoted(&mut out, s),
                Value::Object(_) => {
                    let _ = write!(out, "<{}>", text(field.type_name(), item));
                }
                _ => {
                    let _ = write!(out, "{item}");
                }
            }
            out.push(' ');
        }
    }
    out
}
fn quoted(out: &mut String, s: &str) {
    out.push('"');
    for b in s.bytes() {
        match b {
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b'"' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            32..=126 => out.push(b as char),
            _ => {
                let _ = write!(out, "\\{b:03o}");
            }
        }
    }
    out.push('"');
}
