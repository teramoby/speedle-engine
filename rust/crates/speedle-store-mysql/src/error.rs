use speedle_api::{ErrorCode, SpeedleError};
use sqlx::mysql::MySqlDatabaseError;

pub(crate) fn config(message: impl Into<String>) -> SpeedleError {
    SpeedleError::new(ErrorCode::ConfigError, message)
}

pub(crate) fn store_error(message: &'static str) -> SpeedleError {
    SpeedleError::new(ErrorCode::StoreError, message)
}

pub(crate) fn missing() -> SpeedleError {
    SpeedleError::new(ErrorCode::EntityNotFound, "MySQL: no rows in result set")
}

// Never format a driver error or attach it as a cause. In addition to the DSN,
// server messages can echo arbitrary (even partially encoded) credentials.
pub(crate) fn translate(err: sqlx::Error) -> SpeedleError {
    use ErrorCode::*;
    let (code, message) = match err {
        sqlx::Error::RowNotFound => return missing(),
        sqlx::Error::PoolClosed => return store_error("MySQL store is closed"),
        sqlx::Error::PoolTimedOut => return store_error("MySQL: connection timeout"),
        sqlx::Error::Io(_) => return store_error("MySQL: connection failure"),
        sqlx::Error::Tls(_) => return store_error("MySQL: TLS handshake failed"),
        sqlx::Error::Database(e) => {
            let number = e
                .try_downcast_ref::<MySqlDatabaseError>()
                .map(|e| e.number());
            match number {
                Some(1062) => (EntityAlreadyExists, "MySQL: duplicate entry"),
                Some(1452) => return missing(),
                Some(1406 | 1366) => (InvalidRequest, "MySQL: invalid column value"),
                Some(1045) => (StoreError, "MySQL: access denied"),
                Some(1049) => (StoreError, "MySQL: unknown database"),
                Some(1146) => (StoreError, "MySQL: table does not exist"),
                Some(n) => {
                    return SpeedleError::new(StoreError, format!("MySQL: database error {n}"))
                }
                None => (StoreError, "MySQL: database error"),
            }
        }
        _ => (StoreError, "MySQL: operation failed"),
    };
    SpeedleError::new(code, message)
}
