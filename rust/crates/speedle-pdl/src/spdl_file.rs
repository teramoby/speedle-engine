use crate::{parser, Diagnostic};
use speedle_api::{
    pms::{PolicyStore, Service},
    suid::Suid,
    SpeedleError,
};
use std::io::{BufRead, BufReader, Read};

/// Load a named SPDL document, stopping at the first error.
pub fn parse_spdl_str(text: &str, name: &str) -> Result<PolicyStore, SpeedleError> {
    parse_spdl_reader(text.as_bytes(), name)
}

/// Load SPDL from a stream. The name is used only in diagnostics.
pub fn parse_spdl_reader(reader: impl Read, name: &str) -> Result<PolicyStore, SpeedleError> {
    let (store, errors) = read(reader, name, true);
    match errors.into_iter().next() {
        Some(error) => Err(error.into()),
        None => Ok(store),
    }
}

/// Open and load a local SPDL policy store.
#[cfg(not(target_arch = "wasm32"))]
pub fn read_spdl_store(path: impl AsRef<std::path::Path>) -> Result<PolicyStore, SpeedleError> {
    let path = path.as_ref();
    let name = path.to_string_lossy();
    let file = std::fs::File::open(path).map_err(|err| {
        SpeedleError::wrap(
            err,
            speedle_api::ErrorCode::StoreError,
            format!("unable to open file {name:?}"),
        )
    })?;
    parse_spdl_reader(file, &name)
}

/// Collect every line error and retain successfully parsed statements.
pub fn check_spdl(reader: impl Read, name: &str) -> (PolicyStore, Vec<Diagnostic>) {
    read(reader, name, false)
}

/// String counterpart of [`check_spdl`].
pub fn check_spdl_str(text: &str, name: &str) -> (PolicyStore, Vec<Diagnostic>) {
    check_spdl(text.as_bytes(), name)
}

fn read(reader: impl Read, name: &str, fail_fast: bool) -> (PolicyStore, Vec<Diagnostic>) {
    let mut state = Document::default();
    let mut errors = Vec::new();
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    for number in 1.. {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Err(e) => {
                errors.push(Diagnostic::new(e.to_string()));
                break;
            }
            Ok(_) => {}
        }
        let raw = String::from_utf8_lossy(&buf);
        let text = without_comment(&raw).trim();
        if text.is_empty() {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        let result = if text.starts_with(['[', ']']) {
            state.section(text, number)
        } else {
            let invalid = matches!(raw, std::borrow::Cow::Owned(_))
                && std::str::from_utf8(&buf).is_err_and(|e| e.valid_up_to() < indent + text.len());
            state.statement(text, number, invalid).map_err(|mut error| {
                error.message = format!("{name}:{number}: {}", error.message);
                error
            })
        };
        if let Err(mut error) = result {
            error.line = Some(number);
            error.column = Some(indent + error.column.unwrap_or(1));
            errors.push(error);
            if fail_fast {
                break;
            }
        }
    }
    (state.store, errors)
}

#[derive(Default)]
struct Document {
    store: PolicyStore,
    service: Option<usize>,
    section: Option<Section>,
}

enum Section {
    Policy,
    RolePolicy,
}

impl Document {
    fn section(&mut self, text: &str, number: usize) -> Result<(), Diagnostic> {
        let key = text
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Diagnostic::new(format!("Syntax error near {text} at line {number}")))?;
        if let Some(name) = key.strip_prefix("service.") {
            let services = &mut self.store.services;
            // Reopening an existing service changes only the destination.
            // A new service requires an explicit policy or rolepolicy header.
            self.service = Some(
                if let Some(i) = services.iter().position(|s| s.name == name) {
                    i
                } else {
                    self.section = None;
                    services.push(Service {
                        name: name.into(),
                        ..Default::default()
                    });
                    services.len() - 1
                },
            );
            return Ok(());
        }
        let section = match key {
            "policy" => Section::Policy,
            "rolepolicy" => Section::RolePolicy,
            _ => return Err(Diagnostic::new(format!("Unknown section {key}"))),
        };
        if self.service.is_none() {
            return Err(Diagnostic::new(format!(
                "Policy section {key} is in wrong service section"
            )));
        }
        self.section = Some(section);
        Ok(())
    }

    fn statement(
        &mut self,
        text: &str,
        number: usize,
        invalid_utf8: bool,
    ) -> Result<(), Diagnostic> {
        let (Some(i), Some(section)) = (self.service, &self.section) else {
            return Err(Diagnostic::new(format!(
                "Wrong policy definition at line {number}"
            )));
        };
        if invalid_utf8 {
            return Err(Diagnostic::new(format!("Invalid UTF-8\n{text}\n^")));
        }
        let service = &mut self.store.services[i];
        match section {
            Section::Policy => {
                let mut policy = parser::policy(text)?;
                policy.id = Suid::new().to_string();
                service.policies.push(policy);
            }
            Section::RolePolicy => {
                let mut policy = parser::role_policy(text)?;
                policy.id = Suid::new().to_string();
                service.role_policies.push(policy);
            }
        }
        Ok(())
    }
}

fn without_comment(line: &str) -> &str {
    if !line.contains('#') {
        return line;
    }
    let mut quote = None;
    let mut condition = false;
    let mut boundary = true;
    let mut chars = line.char_indices();
    while let Some((i, c)) = chars.next() {
        if let Some(end) = quote {
            if condition && c == '\\' {
                chars.next();
            } else if c == end {
                quote = None;
            }
        } else if c == '#' {
            return &line[..i];
        } else if (condition || boundary) && matches!(c, '\'' | '"') {
            quote = Some(c);
        } else if !condition
            && boundary
            && line
                .get(i..i + 2)
                .is_some_and(|s| s.eq_ignore_ascii_case("if"))
            && !line[i + 2..].starts_with(|c: char| !c.is_whitespace())
        {
            // Only a complete statement switches to condition-style escapes.
            let prefix = &line[..i];
            condition = parser::policy(prefix).is_ok() || parser::role_policy(prefix).is_ok();
        }
        boundary = c.is_whitespace() || matches!(c, ',' | '(');
    }
    line
}
