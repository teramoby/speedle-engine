//! Watch directories so replacing a policy file never detaches its watch.
use crate::{blocking, store::read_snapshot, FileStore};
use async_trait::async_trait;
use notify::{Event, EventKind, RecursiveMode, Watcher};
use parking_lot::Mutex;
use speedle_api::{
    pms::{
        storage_change_channel, PolicyStoreWatcher, StorageChangeChannel, StorageChangeSender,
        StoreChangeEvent,
    },
    ErrorCode, Result, SpeedleError,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, SystemTime},
};

pub(super) struct Watch {
    state: Arc<State>,
    wake: mpsc::SyncSender<()>,
    worker: Option<thread::JoinHandle<()>>,
}

#[derive(Default)]
struct State {
    stopped: AtomicBool,
    failed: AtomicBool,
    subscribers: Mutex<Vec<Subscriber>>,
}

// A slow receiver needs at most one failure followed by a reload. Never
// block the watcher (or StopWatch) waiting for a consumer to drain its stream.
struct Subscriber {
    sender: StorageChangeSender,
    lost: bool,
    unavailable: bool,
    reload: bool,
}

impl Subscriber {
    fn flush(&mut self) -> bool {
        if self.sender.is_closed() {
            return false;
        }
        if self.unavailable {
            if let Err(e) = self.sender.try_send(StoreChangeEvent::store_unavailable()) {
                return e.is_full();
            }
            self.unavailable = false;
        }
        if self.reload {
            if let Err(e) = self.sender.try_send(StoreChangeEvent::full_reload(0, None)) {
                return e.is_full();
            }
            self.reload = false;
        }
        true
    }
}

#[derive(PartialEq, Eq)]
struct Stamp {
    modified: SystemTime,
    length: u64,
    #[cfg(unix)]
    inode: u64,
}

fn stamp(path: &Path) -> Option<Stamp> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(Stamp {
        modified: meta.modified().ok()?,
        length: meta.len(),
        #[cfg(unix)]
        inode: std::os::unix::fs::MetadataExt::ino(&meta),
    })
}

fn watch_error(e: impl std::error::Error + Send + Sync + 'static) -> SpeedleError {
    SpeedleError::wrap(e, ErrorCode::StoreError, "watch policy file")
}

impl Watch {
    fn start(path: PathBuf, sender: StorageChangeSender) -> Result<Self> {
        let target = path.canonicalize().map_err(watch_error)?;
        let directory = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
            .map_err(watch_error)?;
        let configured =
            directory.join(path.file_name().ok_or_else(|| {
                SpeedleError::new(ErrorCode::StoreError, "invalid policy file path")
            })?);
        let target_dir = target.parent().map(Path::to_path_buf);
        let state = Arc::new(State::default());
        let (wake, rx) = mpsc::sync_channel(1);
        let callback = state.clone();
        let signal = wake.clone();
        let mut watcher = notify::recommended_watcher(move |event: notify::Result<Event>| {
            match event {
                Ok(e) if e.need_rescan() => {}
                Ok(e)
                    if matches!(e.kind, EventKind::Access(_))
                        || !e.paths.iter().any(|p| p == &configured || p == &target) =>
                {
                    return
                }
                Ok(_) => {}
                Err(_) => callback.failed.store(true, Ordering::Release),
            }
            let _ = signal.try_send(());
        })
        .map_err(watch_error)?;
        watcher
            .watch(&directory, RecursiveMode::NonRecursive)
            .map_err(watch_error)?;
        if let Some(dir) = target_dir.filter(|d| d != &directory) {
            watcher
                .watch(&dir, RecursiveMode::NonRecursive)
                .map_err(watch_error)?;
        }
        let initial = stamp(&path);
        read_snapshot(&path)?;
        let mut watch = Self {
            state: state.clone(),
            wake,
            worker: None,
        };
        watch.subscribe(sender);
        watch.worker = Some(
            thread::Builder::new()
                .name("speedle-file-watch".into())
                .spawn(move || {
                    let _watcher = watcher;
                    state.run(&path, initial, rx);
                })
                .map_err(watch_error)?,
        );
        Ok(watch)
    }

    fn subscribe(&self, sender: StorageChangeSender) {
        self.state.subscribers.lock().push(Subscriber {
            sender,
            lost: false,
            unavailable: false,
            reload: false,
        });
    }

    fn cancel(&self) {
        self.state.stopped.store(true, Ordering::Release);
        let _ = self.wake.try_send(());
    }
}

impl State {
    fn run(&self, path: &Path, mut previous: Option<Stamp>, rx: mpsc::Receiver<()>) {
        let mut lost = false;
        loop {
            let notified = rx.recv_timeout(Duration::from_millis(100)).is_ok();
            if self.stopped.load(Ordering::Acquire) {
                return;
            }
            // Poll metadata as a fallback for missed/coalesced events, including
            // symlinks retargeted to a directory outside the original watch.
            let current = stamp(path);
            let changed = notified || previous != current;
            previous = current;
            let unavailable = self.failed.swap(false, Ordering::AcqRel)
                || previous.is_none()
                || ((changed || lost) && read_snapshot(path).is_err());
            self.subscribers.lock().retain_mut(|sub| {
                if unavailable {
                    sub.unavailable |= !sub.lost;
                    sub.reload = false;
                } else {
                    sub.reload |= changed || lost;
                }
                sub.lost = unavailable;
                sub.flush()
            });
            lost = unavailable;
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[async_trait]
impl PolicyStoreWatcher for FileStore {
    async fn watch(&self) -> Result<StorageChangeChannel> {
        let mut active = self.watch.lock().await;
        let (sender, events) = storage_change_channel(1);
        if let Some(watch) = active.as_ref() {
            watch.subscribe(sender);
        } else {
            let path = self.file_location().to_owned();
            *active = Some(blocking(move || Watch::start(path, sender)).await?);
        }
        Ok(events)
    }

    async fn stop_watch(&self) {
        let mut active = self.watch.lock().await;
        if let Some(mut watch) = active.take() {
            watch.cancel();
            if let Some(worker) = watch.worker.take() {
                let _ = tokio::task::spawn_blocking(move || worker.join()).await;
            }
        }
    }
}
