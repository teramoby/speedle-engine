use crate::Diagnostic;
use speedle_api::{ads, pms, subject::encode_principal, SpeedleError};
use speedle_condexpr::condition;

const PRINCIPAL_TYPES: [&str; 4] = [
    ads::PRINCIPAL_TYPE_USER,
    ads::PRINCIPAL_TYPE_GROUP,
    ads::PRINCIPAL_TYPE_ROLE,
    ads::PRINCIPAL_TYPE_ENTITY,
];

/// True for a whole SPDL keyword, irrespective of case. Input is not trimmed.
pub fn is_reserved(word: &str) -> bool {
    PRINCIPAL_TYPES.into_iter()
        .chain([pms::GRANT, pms::DENY, "from", "on", "if", "in"])
        .any(|keyword| word.eq_ignore_ascii_case(keyword))
        // Unicode simple folding also equates long s with s in "user".
        || word.eq_ignore_ascii_case("uſer")
}

/// Parse one authorization policy. Name and ID are left empty.
pub fn parse_policy(cmd: &str) -> Result<pms::Policy, SpeedleError> {
    policy(cmd).map_err(Into::into)
}

/// Parse one role assignment. Name and ID are left empty.
pub fn parse_role_policy(cmd: &str) -> Result<pms::RolePolicy, SpeedleError> {
    role_policy(cmd).map_err(Into::into)
}

pub(crate) fn policy(cmd: &str) -> Result<pms::Policy, Diagnostic> {
    let mut input = Parser { cmd, pos: 0 };
    let effect = input.effect()?;
    let principals = input.subject(Parser::group)?;
    // Go's "No permission found" fallback is unreachable: the subject
    // rejects EOF and a missing first action or resource is a token error.
    let mut permissions = Vec::new();
    loop {
        let actions = input.names(NameList::Actions)?;
        let resource = input.name("a resource")?;
        if resource.is_empty() {
            return Err(input.error("Not found permission"));
        }
        let mut permission = pms::Permission {
            actions,
            ..Default::default()
        };
        if let Some(expr) = resource.strip_prefix("expr:") {
            permission.resource_expression = expr.into();
        } else {
            permission.resource = resource.into();
        }
        permissions.push(permission);
        if !input.take(',') {
            break;
        }
    }
    Ok(pms::Policy {
        effect,
        principals,
        permissions,
        condition: input.condition()?,
        ..Default::default()
    })
}

pub(crate) fn role_policy(cmd: &str) -> Result<pms::RolePolicy, Diagnostic> {
    let mut input = Parser { cmd, pos: 0 };
    let mut policy = pms::RolePolicy {
        effect: input.effect()?,
        principals: input.subject(Parser::principal)?,
        roles: input.names(NameList::Roles)?,
        ..Default::default()
    };
    if input.keyword("on") {
        for resource in input.names(NameList::Resources)? {
            if let Some(expr) = resource.strip_prefix("expr:") {
                policy.resource_expressions.push(expr.into());
            } else {
                policy.resources.push(resource);
            }
        }
    }
    policy.condition = input.condition()?;
    Ok(policy)
}

enum NameList {
    Actions,
    Roles,
    Resources,
}

/// Byte offsets deliberately match the SPDL indicator, even for UTF-8.
/// Names borrow the command until they are stored in the output.
struct Parser<'a> {
    cmd: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.cmd[self.pos..]
    }

    fn spaces(&mut self) {
        self.pos = self.cmd.len() - self.rest().trim_start().len();
    }

    fn require_input(&mut self) -> Result<(), Diagnostic> {
        self.spaces();
        if self.rest().is_empty() {
            return Err(self.error("Unexpected EOF found"));
        }
        Ok(())
    }

    fn take(&mut self, c: char) -> bool {
        self.spaces();
        if self.rest().starts_with(c) {
            self.pos += c.len_utf8();
            return true;
        }
        false
    }

    fn keyword(&mut self, word: &str) -> bool {
        self.spaces();
        let rest = self.rest();
        if !rest
            .as_bytes()
            .get(..word.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(word.as_bytes()))
        {
            return false;
        }
        if rest[word.len()..].starts_with(|c: char| !c.is_whitespace()) {
            return false;
        }
        self.pos += word.len();
        true
    }

    fn effect(&mut self) -> Result<String, Diagnostic> {
        [pms::GRANT, pms::DENY]
            .into_iter()
            .find(|word| self.keyword(word))
            .map(String::from)
            .ok_or_else(|| self.error("Not found valid effect"))
    }

    fn name(&mut self, what: &str) -> Result<&'a str, Diagnostic> {
        self.spaces();
        let start = self.pos;
        let rest = self.rest();
        let text = match rest.chars().next() {
            Some(quote @ ('\'' | '"')) => {
                // SPDL name quoting has no escape sequences.
                let Some((text, after)) = rest[1..].split_once(quote) else {
                    self.pos = self.cmd.len();
                    return Ok("");
                };
                self.pos = self.cmd.len() - after.len();
                text
            }
            _ => {
                let len = rest
                    .find(|c: char| c.is_whitespace() || matches!(c, ',' | '(' | ')'))
                    .unwrap_or(rest.len());
                self.pos += len;
                &rest[..len]
            }
        };
        if is_reserved(text) {
            return Err(self.reserved(text, what, start));
        }
        Ok(text)
    }

    fn principal(&mut self) -> Result<String, Diagnostic> {
        let kind = PRINCIPAL_TYPES
            .into_iter()
            .find(|kind| self.keyword(kind))
            .ok_or_else(|| self.error("Not found principal type (user|group|role|entity)"))?;
        let name = self.name("a principal name")?;
        if name.is_empty() {
            return Err(self.error("Not found principal name"));
        }
        let mut idd = "";
        if self.keyword("from") {
            idd = self.name("an identity domain")?;
            if idd.is_empty() {
                return Err(self.error("No idd found after key word \"from\""));
            }
        }
        Ok(encode_principal(&ads::Principal {
            principal_type: kind.into(),
            name: name.into(),
            idd: idd.into(),
        }))
    }

    fn subject<T>(
        &mut self,
        item: fn(&mut Self) -> Result<T, Diagnostic>,
    ) -> Result<Vec<T>, Diagnostic> {
        let mut items = Vec::new();
        loop {
            items.push(item(self)?);
            self.require_input()?;
            if !self.take(',') {
                return Ok(items);
            }
        }
    }

    fn group(&mut self) -> Result<Vec<String>, Diagnostic> {
        self.require_input()?;
        if !self.take('(') {
            return Ok(vec![self.principal()?]);
        }
        self.require_input()?;
        let mut group = Vec::new();
        loop {
            group.push(self.principal()?);
            self.require_input()?;
            if self.take(')') {
                return Ok(group);
            }
            if !self.take(',') {
                // Spelling is part of the legacy diagnostic.
                return Err(self.error("Principals should be sepereated by commas"));
            }
            if self.rest().is_empty() {
                return Err(self.error("Unexpected EOF found"));
            }
        }
    }

    fn names(&mut self, kind: NameList) -> Result<Vec<String>, Diagnostic> {
        let mut names = Vec::new();
        loop {
            let (what, missing) = match kind {
                NameList::Actions => ("an action", "Not found action"),
                NameList::Roles => {
                    self.keyword("role");
                    ("a role name", "Not found role")
                }
                NameList::Resources => ("a resource", "Not found resource"),
            };
            let name = self.name(what)?;
            if name.is_empty() {
                return Err(match kind {
                    NameList::Roles if names.is_empty() => Diagnostic::new("No role found"),
                    NameList::Actions if names.is_empty() => self.error("Not found permission"),
                    _ => self.error(missing),
                });
            }
            names.push(name.into());
            if !self.take(',') {
                return Ok(names);
            }
        }
    }

    fn condition(&mut self) -> Result<String, Diagnostic> {
        if !self.keyword("if") {
            return if self.rest().is_empty() {
                Ok(String::new())
            } else {
                Err(self.error("Unexpected trailing input"))
            };
        }
        self.require_input()?;
        let expr = self.rest().trim_end();
        // The condition engine reports character positions, SPDL uses bytes.
        let offset = |n| self.pos + expr.char_indices().nth(n).map_or(expr.len(), |(i, _)| i);
        if let Err(err) = condition::check(expr) {
            if let Ok(n) = usize::try_from(err.position) {
                return Err(self.at(&format!("Invalid condition: {}", err.reason), offset(n)));
            }
            return Err(Diagnostic::new(err.to_string()));
        }
        for name in condition::names(expr) {
            if !name.operator && is_reserved(&name.name) {
                return Err(self.reserved(
                    &name.name,
                    "a condition attribute or function name",
                    offset(name.position),
                ));
            }
        }
        Ok(expr.into())
    }

    fn reserved(&self, word: &str, what: &str, pos: usize) -> Diagnostic {
        self.at(
            &format!("\"{word}\" is a reserved SPDL keyword and cannot be used as {what}"),
            pos,
        )
    }

    fn error(&self, reason: &str) -> Diagnostic {
        self.at(reason, self.pos)
    }

    fn at(&self, reason: &str, pos: usize) -> Diagnostic {
        Diagnostic {
            message: format!("{reason}\n{}\n{:pos$}^", self.cmd, ""),
            line: None,
            column: Some(pos + 1),
        }
    }
}
