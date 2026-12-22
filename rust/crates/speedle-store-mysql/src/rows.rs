//! Encoding and decoding for the fixed column lists in schema.rs.
use crate::{
    error::translate,
    schema::{FUNCTION, POLICY, ROLE, SERVICE},
};
use serde::de::DeserializeOwned;
use speedle_api::{
    pms::{Function, Policy, RolePolicy, Service},
    suid::Suid,
    ErrorCode, Result, SpeedleError,
};
use speedle_runtime::pmsimpl::check_mysql_key;
use sqlx::{mysql::MySqlRow, types::Json, MySqlConnection, Row};

// MySQL can mark text with a _bin collation as BINARY in the protocol.
// Decode these known VARCHAR/LONGTEXT fields as UTF-8 regardless of that flag.
pub(super) fn text(row: &MySqlRow, index: usize) -> Result<String> {
    row.try_get_unchecked(index).map_err(translate)
}

fn json<T: DeserializeOwned + Default>(row: &MySqlRow, index: usize) -> Result<T> {
    // JSON null is Go's nil slice/map. SQL NULL must never turn a required
    // field (especially principals) into an empty collection.
    let Json(value) = row
        .try_get::<Json<Option<T>>, _>(index)
        .map_err(|_| SpeedleError::new(ErrorCode::SerializationError, "invalid MySQL JSON data"))?;
    Ok(value.unwrap_or_default())
}

pub(super) fn service(row: &MySqlRow) -> Result<Service> {
    Ok(Service {
        name: text(row, 0)?,
        service_type: text(row, 1)?,
        metadata: json(row, 2)?,
        ..Service::default()
    })
}

pub(super) fn policy(row: &MySqlRow) -> Result<Policy> {
    Ok(Policy {
        id: text(row, 0)?,
        name: text(row, 1)?,
        effect: text(row, 2)?,
        permissions: json(row, 3)?,
        principals: json(row, 4)?,
        condition: text(row, 5)?,
        metadata: json(row, 6)?,
    })
}

pub(super) fn role(row: &MySqlRow) -> Result<RolePolicy> {
    Ok(RolePolicy {
        id: text(row, 0)?,
        name: text(row, 1)?,
        effect: text(row, 2)?,
        roles: json(row, 3)?,
        principals: json(row, 4)?,
        resources: json(row, 5)?,
        resource_expressions: json(row, 6)?,
        condition: text(row, 7)?,
        metadata: json(row, 8)?,
    })
}

pub(super) fn function(row: &MySqlRow) -> Result<Function> {
    // Rows predating type declarations can have SQL NULL in both columns.
    let params: Option<Json<Option<Vec<String>>>> = row
        .try_get(7)
        .map_err(|_| SpeedleError::new(ErrorCode::SerializationError, "invalid MySQL JSON data"))?;
    Ok(Function {
        name: text(row, 0)?,
        description: text(row, 1)?,
        func_url: text(row, 2)?,
        local_func_url: text(row, 3)?,
        ca: text(row, 4)?,
        result_cachable: row.try_get(5).map_err(translate)?,
        result_ttl: row.try_get(6).map_err(translate)?,
        params: params.and_then(|v| v.0).unwrap_or_default(),
        result: row
            .try_get_unchecked::<Option<String>, _>(8)
            .map_err(translate)?
            .unwrap_or_default(),
        metadata: json(row, 9)?,
    })
}

#[derive(Clone, Copy)]
pub(super) enum IdMode {
    Fresh,
    Import,
}

impl IdMode {
    fn id(self, supplied: &str) -> Result<String> {
        if matches!(self, Self::Import) && !supplied.is_empty() {
            check_mysql_key(supplied)?;
            Ok(supplied.to_owned())
        } else {
            Ok(Suid::new().to_string())
        }
    }
}

pub(super) async fn insert_policy(
    db: &mut MySqlConnection,
    name: &str,
    p: &Policy,
    mode: IdMode,
) -> Result<String> {
    let id = mode.id(&p.id)?;
    sqlx::query(&format!(
        "INSERT INTO speedle_policies (service_name,{POLICY}) VALUES (?,?,?,?,?,?,?,?)"
    ))
    .bind(name)
    .bind(&id)
    .bind(&p.name)
    .bind(&p.effect)
    .bind(Json(&p.permissions))
    .bind(Json(&p.principals))
    .bind(&p.condition)
    .bind(Json(&p.metadata))
    .execute(db)
    .await
    .map_err(translate)?;
    Ok(id)
}

pub(super) async fn insert_role(
    db: &mut MySqlConnection,
    name: &str,
    p: &RolePolicy,
    mode: IdMode,
) -> Result<String> {
    let id = mode.id(&p.id)?;
    sqlx::query(&format!(
        "INSERT INTO speedle_role_policies (service_name,{ROLE}) VALUES (?,?,?,?,?,?,?,?,?,?)"
    ))
    .bind(name)
    .bind(&id)
    .bind(&p.name)
    .bind(&p.effect)
    .bind(Json(&p.roles))
    .bind(Json(&p.principals))
    .bind(Json(&p.resources))
    .bind(Json(&p.resource_expressions))
    .bind(&p.condition)
    .bind(Json(&p.metadata))
    .execute(db)
    .await
    .map_err(translate)?;
    Ok(id)
}

pub(super) async fn insert_service(
    db: &mut MySqlConnection,
    s: &Service,
    mode: IdMode,
) -> Result<()> {
    check_mysql_key(&s.name)?;
    sqlx::query(&format!(
        "INSERT INTO speedle_services ({SERVICE}) VALUES (?,?,?)"
    ))
    .bind(&s.name)
    .bind(&s.service_type)
    .bind(Json(&s.metadata))
    .execute(&mut *db)
    .await
    .map_err(translate)?;
    for p in &s.policies {
        insert_policy(db, &s.name, p, mode).await?;
    }
    for p in &s.role_policies {
        insert_role(db, &s.name, p, mode).await?;
    }
    Ok(())
}

pub(super) fn validate_function(f: &Function) -> Result<()> {
    if f.func_url.is_empty() {
        return Err(SpeedleError::new(
            ErrorCode::InvalidRequest,
            "function name and funcURL are required",
        ));
    }
    check_mysql_key(&f.name)?;
    f.validate_type_declarations().map_err(|_| {
        SpeedleError::new(
            ErrorCode::InvalidRequest,
            "invalid type declaration in function definition",
        )
    })
}

pub(super) async fn insert_function(db: &mut MySqlConnection, f: &Function) -> Result<()> {
    validate_function(f)?;
    sqlx::query(&format!(
        "INSERT INTO speedle_functions ({FUNCTION}) VALUES (?,?,?,?,?,?,?,?,?,?)"
    ))
    .bind(&f.name)
    .bind(&f.description)
    .bind(&f.func_url)
    .bind(&f.local_func_url)
    .bind(&f.ca)
    .bind(f.result_cachable)
    .bind(f.result_ttl)
    .bind(Json(&f.params))
    .bind(&f.result)
    .bind(Json(&f.metadata))
    .execute(db)
    .await
    .map_err(translate)?;
    Ok(())
}
