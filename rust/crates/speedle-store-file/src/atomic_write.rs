//! Publish complete snapshots in the destination directory. Independent ADS
//! processes can keep reading the old inode until they reopen the path.
use serde::Serialize;
use speedle_api::{suid::Suid, ErrorCode, Result, SpeedleError};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
};

fn store_error(context: &'static str) -> impl FnOnce(io::Error) -> SpeedleError {
    move |e| SpeedleError::wrap(e, ErrorCode::StoreError, context)
}

// canonicalize alone cannot resolve a dangling final link. Follow it relative
// to its own directory, and require the eventual parent to exist.
fn destination(path: &Path) -> Result<PathBuf> {
    let mut path = path.to_owned();
    for _ in 0..255 {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_symlink() => {
                let target =
                    fs::read_link(&path).map_err(store_error("read policy file symlink"))?;
                path.pop();
                path.push(target);
                continue;
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(store_error("stat policy file")(e)),
        }
        let name = path.file_name().ok_or_else(|| {
            SpeedleError::new(
                ErrorCode::StoreError,
                "policy target must be a regular file",
            )
        })?;
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        return Ok(dir
            .canonicalize()
            .map_err(store_error("resolve policy file directory"))?
            .join(name));
    }
    Err(SpeedleError::new(
        ErrorCode::StoreError,
        "policy file symlink chain is too long",
    ))
}

struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn temporary(path: &Path, mode: u32) -> Result<(Temporary, File)> {
    let name = path.with_file_name(format!(".speedle-policy-{}", Suid::new()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
    #[cfg(not(unix))]
    let _ = mode;
    let file = opts
        .open(&name)
        .map_err(store_error("create temporary policy file"))?;
    Ok((Temporary(name), file))
}

/// Like the Go builder, bootstrap with 0644 subject to umask. Publish only
/// if still absent so simultaneous openers cannot overwrite a populated file.
pub(super) fn initialize(path: &Path) -> Result<()> {
    match fs::metadata(path) {
        Ok(info) if info.is_file() => return Ok(()),
        Ok(_) => {
            return Err(SpeedleError::new(
                ErrorCode::StoreError,
                "policy target must be a regular file",
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(store_error("stat policy file")(e)),
    }
    let path = destination(path)?;
    let (temp, mut file) = temporary(&path, 0o644)?;
    file.write_all(b"{}")
        .and_then(|()| file.sync_all())
        .map_err(store_error("initialize file"))?;
    match fs::hard_link(&temp.0, &path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_file() => Ok(()),
        result => result.map_err(store_error("create store file")),
    }
}

pub(super) fn replace(path: &Path, data: &impl Serialize) -> Result<()> {
    let path = destination(path)?;
    let existing = match fs::symlink_metadata(&path) {
        Ok(info) => {
            if !info.is_file() {
                return Err(SpeedleError::new(
                    ErrorCode::StoreError,
                    "policy target must be a regular file",
                ));
            }
            // Directory write access alone must not allow replacing a file.
            let mut probe = OpenOptions::new();
            probe.write(true);
            #[cfg(unix)]
            probe.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let file = probe
                .open(&path)
                .map_err(store_error("open policy file for writing"))?;
            Some(file.metadata().map_err(store_error("stat policy file"))?)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(store_error("stat policy file")(e)),
    };

    let (temp, mut file) = temporary(&path, 0o600)?;
    {
        let mut writer = BufWriter::new(&mut file);
        let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
        data.serialize(&mut serde_json::Serializer::with_formatter(
            &mut writer,
            formatter,
        ))
        .map_err(|e| {
            if e.is_io() {
                SpeedleError::wrap(e, ErrorCode::StoreError, "write temporary policy file")
            } else {
                SpeedleError::wrap(e, ErrorCode::SerializationError, "marshal indent failed")
            }
        })?;
        writer
            .flush()
            .map_err(store_error("write temporary policy file"))?;
    }
    if let Some(info) = existing {
        #[cfg(unix)]
        let permissions = fs::Permissions::from_mode(info.permissions().mode() & 0o777);
        #[cfg(not(unix))]
        let permissions = info.permissions();
        file.set_permissions(permissions)
            .map_err(store_error("preserve policy file permissions"))?;
    }
    file.sync_all()
        .map_err(store_error("sync temporary policy file"))?;
    drop(file);
    fs::rename(&temp.0, path).map_err(store_error("replace policy file"))
}
