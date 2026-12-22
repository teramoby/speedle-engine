//! Entry points shared by the four Speedle executables.
//! Server and spctl argument parsers take argv including the executable name.
//! The container dispatcher takes only the arguments after its own name.

pub mod ads;
pub mod dispatch;
pub mod pms;
pub mod server;
pub mod spctl;
pub mod version;

fn parse_bool(value: &str) -> Result<bool, String> {
    match value {
        "1" | "t" | "T" | "true" | "True" | "TRUE" => Ok(true),
        "0" | "f" | "F" | "false" | "False" | "FALSE" => Ok(false),
        _ => Err(format!("invalid boolean {value:?}")),
    }
}

#[cfg(test)]
mod unit;
