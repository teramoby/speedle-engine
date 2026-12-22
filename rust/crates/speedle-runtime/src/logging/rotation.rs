use super::RotateConfig;
use chrono::{Local, NaiveDateTime, Utc};
use flate2::{write::GzEncoder, Compression};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const STAMP: &str = "%Y-%m-%dT%H-%M-%S%.3f";
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

fn now(local: bool) -> NaiveDateTime {
    if local {
        Local::now().naive_local()
    } else {
        Utc::now().naive_utc()
    }
}
fn options() -> OpenOptions {
    let mut opts = OpenOptions::new();
    // Let the kernel apply umask. Never change it for the entire process.
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    opts.custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
    opts
}
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

/// Check both the open descriptor and the directory entry. No path-based
/// chmod, truncation or reopening through a symlink is needed.
fn verify(file: &File, path: &Path) -> io::Result<Metadata> {
    let meta = file.metadata()?;
    let entry = fs::symlink_metadata(path)?;
    if !meta.is_file() || !entry.is_file() {
        return Err(io::Error::other("log path must be a regular file"));
    }
    #[cfg(unix)]
    if entry.ino() != meta.ino() || entry.dev() != meta.dev() || meta.nlink() != 1 {
        return Err(io::Error::other("log path changed or has multiple links"));
    }
    Ok(meta)
}
fn restore(file: &File, source: &Metadata) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dest = file.metadata()?;
        if (source.uid(), source.gid()) != (dest.uid(), dest.gid()) {
            std::os::unix::fs::fchown(file, Some(source.uid()), Some(source.gid()))?;
        }
        file.set_permissions(fs::Permissions::from_mode(source.mode() & 0o777))?;
    }
    #[cfg(not(unix))]
    file.set_permissions(source.permissions())?;
    Ok(())
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn compress(path: &Path) -> io::Result<()> {
    let mut input = options().read(true).open(path)?;
    let meta = verify(&input, path)?;
    let target = PathBuf::from(format!("{}.gz", path.display()));
    if exists(&target)? {
        return Ok(());
    }
    let tmp = path.with_file_name(format!(
        ".speedle-log-compress-{}-{}.tmp",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let output = options().write(true).create_new(true).open(&tmp)?;
    let mut publish = || -> io::Result<()> {
        verify(&output, &tmp)?;
        restore(&output, &meta)?;
        let mut gzip = GzEncoder::new(&output, Compression::default());
        io::copy(&mut input, &mut gzip)?;
        gzip.finish()?.sync_all()?;
        verify(&output, &tmp)?;
        // Publish only complete archives and never overwrite an existing entry.
        fs::hard_link(&tmp, &target)?;
        Ok(())
    };
    let result = publish();
    let cleanup = fs::remove_file(&tmp);
    result?;
    cleanup?;
    verify(&input, path)?;
    fs::remove_file(path)
}

/// A single writer owns its active file. Use one instance per path, and a
/// shared Logger for concurrent operations. Backups use lumberjack timestamps.
pub struct RotatingFileWriter {
    config: RotateConfig,
    path: PathBuf,
    dir: PathBuf,
    prefix: String,
    suffix: String,
    file: File,
    max_bytes: u64,
}

impl RotatingFileWriter {
    pub fn new(config: RotateConfig) -> io::Result<Self> {
        let path = PathBuf::from(&config.filename);
        let base = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "missing log filename"))?;
        let (stem, ext) = base.split_at(base.rfind('.').unwrap_or(base.len()));
        let prefix = format!("{stem}-");
        let suffix = ext.to_owned();
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .to_owned();
        let mb = if config.max_size == 0 {
            100
        } else {
            config.max_size
        };
        let max_bytes = mb
            .checked_mul(1024 * 1024)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "log size overflow"))?;
        fs::create_dir_all(&dir)?;
        let file = options().append(true).create(true).open(&path)?;
        verify(&file, &path)?;
        let writer = Self {
            config,
            path,
            dir,
            prefix,
            suffix,
            file,
            max_bytes,
        };
        writer.maintain()?;
        Ok(writer)
    }

    fn maintain(&self) -> io::Result<()> {
        let cfg = &self.config;
        if cfg.max_backups == 0 && cfg.max_age == 0 && !cfg.compress {
            return Ok(());
        }
        let mut backups = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(rest) = name.strip_prefix(&self.prefix) else {
                continue;
            };
            for (end, zipped) in [
                (&self.suffix[..], false),
                (&format!("{}.gz", self.suffix), true),
            ] {
                if let Some(raw) = rest.strip_suffix(end) {
                    if let Ok(time) = NaiveDateTime::parse_from_str(raw, STAMP) {
                        if time.format(STAMP).to_string() == raw {
                            backups.push((time, entry.path(), zipped));
                            break;
                        }
                    }
                }
            }
        }
        backups.sort_unstable_by_key(|b| std::cmp::Reverse(b.0));
        let current = now(cfg.local_time);
        let mut previous = None;
        let mut distinct = 0;
        for (time, path, zipped) in backups {
            if previous != Some(time) {
                distinct += 1;
                previous = Some(time);
            }
            let expired = cfg.max_age > 0 && (current - time).num_days() >= i64::from(cfg.max_age);
            if expired || (cfg.max_backups > 0 && distinct > cfg.max_backups) {
                fs::remove_file(path)?;
            } else if cfg.compress && !zipped {
                compress(&path)?;
            }
        }
        Ok(())
    }

    pub fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        let meta = verify(&self.file, &self.path)?;
        for _ in 0..2000 {
            let stamp = now(self.config.local_time).format(STAMP).to_string();
            let name = format!("{}{stamp}{}", self.prefix, self.suffix);
            let backup = self.dir.join(&name);
            if exists(&backup)? || exists(&self.dir.join(format!("{name}.gz")))? {
                std::thread::sleep(std::time::Duration::from_millis(1));
                continue;
            }
            verify(&self.file, &self.path)?;
            // A hard link reserves the name without clobbering another writer.
            fs::hard_link(&self.path, &backup)?;
            fs::remove_file(&self.path)?;
            verify(&self.file, &backup)?;
            let next = options().append(true).create_new(true).open(&self.path)?;
            verify(&next, &self.path)?;
            restore(&next, &meta)?;
            self.file = next;
            return self.maintain();
        }
        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "exhausted log backup names",
        ))
    }

    /// Reopen after an external rotation, preserving the previous file owner and mode.
    pub fn reopen(&mut self) -> io::Result<()> {
        let old = self.file.metadata()?;
        let next = match options().append(true).create_new(true).open(&self.path) {
            Ok(file) => {
                verify(&file, &self.path)?;
                restore(&file, &old)?;
                file
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let file = options().append(true).open(&self.path)?;
                let current = verify(&file, &self.path)?;
                #[cfg(unix)]
                if current.uid() != old.uid() || current.gid() != old.gid() {
                    return Err(io::Error::other("unexpected replacement log owner"));
                }
                // Never grant additional access to an externally supplied file.
                #[cfg(unix)]
                if current.mode() & !old.mode() & 0o777 != 0 {
                    file.set_permissions(fs::Permissions::from_mode(
                        current.mode() & old.mode() & 0o777,
                    ))?;
                }
                file
            }
            Err(e) => return Err(e),
        };
        self.file = next;
        Ok(())
    }
}
impl Write for RotatingFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.max_bytes {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "write exceeds maximum file size",
            ));
        }
        let meta = match verify(&self.file, &self.path) {
            Ok(meta) => meta,
            Err(_) => {
                self.reopen()?;
                verify(&self.file, &self.path)?
            }
        };
        if meta.len() > self.max_bytes - buf.len() as u64 {
            self.rotate()?;
        }
        self.file.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
