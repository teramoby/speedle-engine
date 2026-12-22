//! Independent application and audit loggers. Install a scoped tracing
//! subscriber with `tracing::subscriber::with_default(logger.subscriber(), ...)`.
//! No global subscriber is installed or replaced.
mod rotation;
mod subscriber;

pub use crate::cfg::{LogConfig, RotationConfig as RotateConfig};
use chrono::Local;
use parking_lot::Mutex;
pub use rotation::RotatingFileWriter;
use serde_json::{Map, Value};
use speedle_api::{ErrorCode, Result, SpeedleError};
use std::{
    io::{self, Write},
    panic::Location,
    str::FromStr,
    sync::Arc,
};

pub const AUDIT_PREFIX: &str = "[AUDIT]";
pub const RESPONSE_SUCCEEDED: &str = "succeeded";
pub const RESPONSE_FAILED: &str = "failed";
pub type Fields = Map<String, Value>;

fn error(msg: impl Into<String>) -> SpeedleError {
    SpeedleError::new(ErrorCode::LoggingError, msg)
}
fn io_error(e: io::Error) -> SpeedleError {
    SpeedleError::wrap(e, ErrorCode::LoggingError, "log output failed")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warning,
    Error,
    Fatal,
    Panic,
}
impl FromStr for Level {
    type Err = SpeedleError;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "trace" | "debug" => Ok(Self::Debug),
            "" | "info" => Ok(Self::Info),
            "warn" | "warning" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            "fatal" => Ok(Self::Fatal),
            "panic" => Ok(Self::Panic),
            _ => Err(error(format!("failed to parse log level: {s:?}"))),
        }
    }
}
impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Fatal => "fatal",
            Self::Panic => "panic",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
}
impl FromStr for Format {
    type Err = SpeedleError;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "" | "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            _ => Err(error(format!("unknown formatter type: {s:?}"))),
        }
    }
}

enum Output {
    Stream(Box<dyn Write + Send>),
    File(Box<RotatingFileWriter>),
}
impl Output {
    fn writer(&mut self) -> &mut dyn Write {
        match self {
            Self::Stream(w) => w,
            Self::File(w) => w,
        }
    }
}
struct State {
    config: LogConfig,
    level: Level,
    format: Format,
    output: Output,
}
impl State {
    fn new(config: LogConfig, writer: Option<Box<dyn Write + Send>>) -> Result<Self> {
        let level = config.level.parse()?;
        let format = config.formatter.parse()?;
        let output = if let Some(w) = writer {
            Output::Stream(w)
        } else {
            match &config.rotation_config {
                Some(r) if matches!(r.filename.as_str(), "stdout" | "-") => {
                    Output::Stream(Box::new(io::stdout()))
                }
                Some(r) if !matches!(r.filename.as_str(), "" | "stderr") => Output::File(Box::new(
                    RotatingFileWriter::new(r.clone()).map_err(io_error)?,
                )),
                _ => Output::Stream(Box::new(io::stderr())),
            }
        };
        Ok(Self {
            config,
            level,
            format,
            output,
        })
    }
}

/// Clones share a synchronized writer and observe successful reconfiguration.
#[derive(Clone)]
pub struct Logger(Arc<Mutex<State>>);

/// Create an independent logger. Use one handle for application events and a
/// second for audit events. A missing or empty filename selects stderr.
/// The names `stdout`, `-` and `stderr` select standard streams.
///
/// ```
/// use speedle_runtime::logging::{init_logging, LogConfig};
/// let logger = init_logging(&LogConfig::default())?;
/// tracing::subscriber::with_default(logger.subscriber(), || {
///     tracing::debug!(service = "ads", "starting");
/// });
/// # Ok::<(), speedle_api::SpeedleError>(())
/// ```
pub fn init_logging(config: &LogConfig) -> Result<Logger> {
    Ok(Logger(Arc::new(Mutex::new(State::new(
        config.clone(),
        None,
    )?))))
}

fn text_token(s: &str) -> String {
    if s.is_empty()
        || s.contains(['=', '"', '\\'])
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        Value::from(s).to_string()
    } else {
        s.to_owned()
    }
}
fn text_value(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        text_token(s)
    } else {
        text_token(&v.to_string())
    }
}

impl Logger {
    pub fn with_writer(config: &LogConfig, writer: impl Write + Send + 'static) -> Result<Self> {
        Ok(Self(Arc::new(Mutex::new(State::new(
            config.clone(),
            Some(Box::new(writer)),
        )?))))
    }
    pub fn reconfigure(&self, patch: &LogConfig) -> Result<()> {
        if patch == &LogConfig::default() {
            return Ok(());
        }
        let mut state = self.0.lock();
        let mut config = state.config.clone();
        if !patch.level.is_empty() {
            config.level.clone_from(&patch.level);
        }
        if !patch.formatter.is_empty() {
            config.formatter.clone_from(&patch.formatter);
        }
        config.set_report_caller |= patch.set_report_caller;
        if patch.rotation_config.is_some() {
            config.rotation_config.clone_from(&patch.rotation_config);
            *state = State::new(config, None)?;
        } else {
            let level = config.level.parse()?;
            let format = config.formatter.parse()?;
            state.level = level;
            state.format = format;
            state.config = config;
        }
        Ok(())
    }
    pub fn rotate(&self) -> Result<()> {
        if let Output::File(w) = &mut self.0.lock().output {
            w.rotate().map_err(io_error)?;
        }
        Ok(())
    }
    pub fn flush(&self) -> Result<()> {
        self.0.lock().output.writer().flush().map_err(io_error)
    }
    pub fn enabled(&self, level: Level) -> bool {
        level >= self.0.lock().level
    }

    #[track_caller]
    pub fn log(&self, level: Level, message: &str, fields: Fields) -> Result<()> {
        let caller = Location::caller();
        self.emit(
            level,
            message,
            fields,
            caller.file(),
            caller.line(),
            "Logger::log",
        )
    }
    fn emit(
        &self,
        level: Level,
        message: &str,
        mut fields: Fields,
        file: &str,
        line: u32,
        function: &str,
    ) -> Result<()> {
        let mut state = self.0.lock();
        if level < state.level {
            return Ok(());
        }
        let report = state.config.set_report_caller;
        for name in ["time", "level", "msg", "logrus_error", "file", "func"] {
            if !report && matches!(name, "file" | "func") {
                continue;
            }
            if let Some(value) = fields.remove(name) {
                fields.insert(format!("fields.{name}"), value);
            }
        }
        let time = Local::now().to_rfc3339();
        let msg = message.strip_suffix('\n').unwrap_or(message);
        if report {
            fields.insert("file".into(), format!("{file}:{line}").into());
            fields.insert("func".into(), function.into());
        }
        let mut record = match state.format {
            Format::Json => {
                fields.insert("time".into(), time.into());
                fields.insert("level".into(), level.as_str().into());
                fields.insert("msg".into(), msg.into());
                Value::Object(fields).to_string()
            }
            Format::Text => {
                let mut text = format!(
                    "time={time} level={} msg={}",
                    level.as_str(),
                    text_token(msg)
                );
                for (key, value) in fields {
                    text.push(' ');
                    text.push_str(&text_token(&key));
                    text.push('=');
                    text.push_str(&text_value(&value));
                }
                text
            }
        };
        record.push('\n');
        state
            .output
            .writer()
            .write_all(record.as_bytes())
            .map_err(io_error)
    }

    #[track_caller]
    pub fn fatal(&self, msg: &str) -> ! {
        let _ = self.log(Level::Fatal, msg, Fields::new());
        let _ = self.flush();
        std::process::exit(1)
    }
    #[track_caller]
    pub fn panic(&self, msg: &str) -> ! {
        let _ = self.log(Level::Panic, msg, Fields::new());
        let _ = self.flush();
        panic!("{msg}")
    }
}

#[derive(Debug, Default, Clone)]
pub struct AuditContext {
    pub tenant_id: String,
}
#[derive(Debug, Clone, Default)]
pub struct AuditEntry {
    pub api_name: String,
    pub request: Fields,
    pub response: Fields,
    /// None means success. Some, including an empty string, means failure.
    pub reason: Option<String>,
}
impl AuditEntry {
    pub fn succeeded(api: impl Into<String>, request: Value, response: Value) -> Self {
        let mut entry = Self {
            api_name: api.into(),
            ..Default::default()
        };
        if !request.is_null() {
            entry.request.insert("requestValue".into(), request);
        }
        if !response.is_null() {
            entry.response.insert("responseValue".into(), response);
        }
        entry
    }
    pub fn failed(api: impl Into<String>, request: Value, reason: impl Into<String>) -> Self {
        Self {
            reason: Some(reason.into()),
            ..Self::succeeded(api, request, Value::Null)
        }
    }
}

#[track_caller]
pub fn audit_log(logger: &Logger, ctx: &AuditContext, entry: &AuditEntry) -> Result<()> {
    let mut fields = entry.request.clone();
    fields.extend(entry.response.clone());
    let (level, status) = if let Some(reason) = &entry.reason {
        fields.insert("reason".into(), reason.clone().into());
        (Level::Error, RESPONSE_FAILED)
    } else {
        (Level::Info, RESPONSE_SUCCEEDED)
    };
    fields.insert("response".into(), status.into());
    fields.insert("tenantid".into(), ctx.tenant_id.clone().into());
    fields.insert(
        "target_index".into(),
        format!("audit-{}-{}", ctx.tenant_id, Local::now().format("%Y%m")).into(),
    );
    logger.log(level, &format!("{AUDIT_PREFIX}{}", entry.api_name), fields)
}
