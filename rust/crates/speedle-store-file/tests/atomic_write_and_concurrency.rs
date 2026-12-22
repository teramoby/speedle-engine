use speedle_api::{
    ads::RequestContext,
    discover::DiscoverRequestManager,
    pms::{Permission, Policy, PolicyStore, Service, ServiceManager, StoreManager, GRANT},
    ErrorCode,
};
use speedle_store_file::FileStore;
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};
use tempfile::TempDir;

#[cfg(unix)]
fn unix_symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[cfg(unix)]
fn unix_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn assert_no_temp_leftovers(dir: &Path) {
    let leftovers: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".speedle-policy-")
        })
        .collect();
    assert!(
        leftovers.is_empty(),
        "temporary files left behind: {leftovers:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_readers_never_observe_partial_policy_file() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("policies.json");
    let writer = FileStore::new(&path);
    let reader = FileStore::new(&path);

    let make_snapshot = |generation: usize| {
        let gen_str = generation.to_string();
        let padding = "data".repeat(128);
        let mut policies = Vec::with_capacity(2000);
        for i in 0..2000 {
            let mut metadata = BTreeMap::new();
            metadata.insert("generation".to_string(), gen_str.clone());
            metadata.insert("padding".to_string(), padding.clone());
            policies.push(Policy {
                id: i.to_string(),
                effect: GRANT.to_string(),
                permissions: vec![Permission {
                    resource: "/r".to_string(),
                    actions: vec!["get".to_string()],
                    ..Default::default()
                }],
                metadata,
                ..Default::default()
            });
        }
        PolicyStore {
            services: vec![Service {
                name: gen_str,
                policies,
                ..Default::default()
            }],
            ..Default::default()
        }
    };

    writer
        .write_policy_store(&make_snapshot(0))
        .await
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();

    let stop_r = stop.clone();
    let reads_r = reads.clone();
    let reader_task = tokio::spawn(async move {
        let _ = started_tx.send(());
        while !stop_r.load(Ordering::Relaxed) {
            let snapshot = reader.read_policy_store().await.unwrap();
            assert_eq!(snapshot.services.len(), 1, "partial snapshot");
            assert_eq!(snapshot.services[0].policies.len(), 2000, "partial policies");
            let gen_name = &snapshot.services[0].name;
            for p in &snapshot.services[0].policies {
                assert_eq!(
                    p.metadata.get("generation").map(String::as_str),
                    Some(gen_name.as_str()),
                    "mixed generations observed"
                );
            }
            reads_r.fetch_add(1, Ordering::Relaxed);
        }
    });

    started_rx.await.unwrap();
    for generation in 1..=10 {
        writer
            .write_policy_store(&make_snapshot(generation))
            .await
            .unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    reader_task.await.unwrap();
    assert!(reads.load(Ordering::Relaxed) > 0, "no concurrent complete read");
    assert_no_temp_leftovers(dir.path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writers_preserve_all_services_across_shared_and_independent_handles() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("concurrent.json");
    let base = FileStore::open(&path).unwrap();

    let mut tasks = Vec::new();
    for i in 0..16 {
        let store = if i % 2 == 0 {
            base.clone()
        } else {
            FileStore::open(&path).unwrap()
        };
        tasks.push(tokio::spawn(async move {
            store
                .create_service(&Service {
                    name: format!("svc-{i}"),
                    ..Default::default()
                })
                .await
                .unwrap();
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }

    let mut names = base.get_service_names().await.unwrap();
    names.sort();
    assert_eq!(names.len(), 16);
    for i in 0..16 {
        assert!(names.contains(&format!("svc-{i}")));
    }
    assert_no_temp_leftovers(dir.path());
}

#[cfg(unix)]
#[tokio::test]
async fn atomic_write_preserves_modes_and_symlinks() {
    for mode in [0o600, 0o640, 0o644] {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target.json");
        let link = dir.path().join("policy.json");
        fs::write(&target, b"{}").unwrap();
        set_unix_mode(&target, mode);
        unix_symlink("target.json", &link);

        let store = FileStore::new(&link);
        store
            .write_policy_store(&PolicyStore {
                services: vec![Service {
                    name: format!("updated-{mode:o}"),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap();

        let lmeta = fs::symlink_metadata(&link).unwrap();
        assert!(lmeta.file_type().is_symlink(), "symlink was replaced");
        assert_eq!(unix_mode(&target), mode, "mode {mode:o} not preserved");

        let direct = FileStore::new(&target).read_policy_store().await.unwrap();
        assert_eq!(direct.services.len(), 1);
        assert_eq!(direct.services[0].name, format!("updated-{mode:o}"));
        assert_no_temp_leftovers(dir.path());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn atomic_write_resolves_relative_multihop_symlink_across_dirs() {
    let dir = TempDir::new().unwrap();
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let target = sub.join("real.json");
    fs::write(&target, b"{}").unwrap();
    set_unix_mode(&target, 0o640);

    let hop2 = dir.path().join("hop2.json");
    let hop1 = dir.path().join("hop1.json");
    unix_symlink("sub/real.json", &hop2);
    unix_symlink("hop2.json", &hop1);

    let store = FileStore::open(&hop1).unwrap();
    store
        .create_service(&Service {
            name: "multihop".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(unix_mode(&target), 0o640);
    let loaded = FileStore::new(&target).read_policy_store().await.unwrap();
    assert_eq!(loaded.services[0].name, "multihop");
    assert_no_temp_leftovers(&sub);
    assert_no_temp_leftovers(dir.path());
}

#[cfg(unix)]
#[tokio::test]
async fn atomic_write_recreates_dangling_symlink_target() {
    let dir = TempDir::new().unwrap();
    let link = dir.path().join("policy.json");
    let target = dir.path().join("missing.json");
    unix_symlink("missing.json", &link);

    // Both write_policy_store (via FileStore::new) and FileStore::open handle dangling symlinks.
    let store = FileStore::new(&link);
    store
        .write_policy_store(&PolicyStore {
            services: vec![Service {
                name: "recreated".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .unwrap();

    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    let loaded = FileStore::new(&target).read_policy_store().await.unwrap();
    assert_eq!(loaded.services[0].name, "recreated");
    assert_no_temp_leftovers(dir.path());

    // Also test FileStore::open on a dangling symlink.
    let link2 = dir.path().join("policy2.json");
    let target2 = dir.path().join("missing2.json");
    unix_symlink("missing2.json", &link2);
    let _opened = FileStore::open(&link2).unwrap();
    assert!(target2.is_file());
    assert_eq!(fs::read_to_string(&target2).unwrap(), "{}");
}

#[cfg(unix)]
#[tokio::test]
async fn atomic_write_rejects_symlink_loops_non_regular_targets_and_readonly_files() {
    let dir = TempDir::new().unwrap();

    // Symlink loop (>255 hops).
    let first = dir.path().join("first.json");
    let second = dir.path().join("second.json");
    unix_symlink("second.json", &first);
    unix_symlink("first.json", &second);
    let err = FileStore::new(&first)
        .write_policy_store(&PolicyStore::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::StoreError);

    // Symlink to a directory.
    let subdir = dir.path().join("subdir");
    fs::create_dir(&subdir).unwrap();
    let dir_link = dir.path().join("dir_link.json");
    unix_symlink(&subdir, &dir_link);
    for res in [
        FileStore::open(&dir_link).map(|_| ()),
        FileStore::new(&dir_link)
            .write_policy_store(&PolicyStore::default())
            .await,
    ] {
        let err = res.unwrap_err();
        assert_eq!(err.code(), ErrorCode::StoreError);
    }

    // Read-only regular file inside a writable directory must not be overwritten.
    // (Skip only when running as uid 0, where root bypasses DAC mode bits.)
    if unsafe { libc::geteuid() } != 0 {
        let ro_path = dir.path().join("readonly.json");
        fs::write(&ro_path, br#"{"services":[]}"#).unwrap();
        set_unix_mode(&ro_path, 0o444);
        let err = FileStore::new(&ro_path)
            .write_policy_store(&PolicyStore {
                services: vec![Service {
                    name: "should-not-write".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::StoreError);
        set_unix_mode(&ro_path, 0o644);
        assert_eq!(
            fs::read_to_string(&ro_path).unwrap(),
            r#"{"services":[]}"#
        );
    }
    assert_no_temp_leftovers(dir.path());
}

#[tokio::test]
async fn atomic_write_rejects_missing_parent_directory() {
    let dir = TempDir::new().unwrap();
    let missing_parent = dir.path().join("missing").join("policies.json");

    let open_err = FileStore::open(&missing_parent).err().unwrap();
    assert_eq!(open_err.code(), ErrorCode::StoreError);

    let store = FileStore::new(&missing_parent);
    let write_err = store
        .write_policy_store(&PolicyStore::default())
        .await
        .unwrap_err();
    assert_eq!(write_err.code(), ErrorCode::StoreError);

    let discover_err = store
        .save_discover_request(&RequestContext {
            service_name: "svc".to_string(),
            resource: "/r".to_string(),
            action: "get".to_string(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(discover_err.code(), ErrorCode::StoreError);

    // Non-directory parent (ENOTDIR) and root/empty filename paths return StoreError.
    let regular = dir.path().join("regular.txt");
    fs::write(&regular, b"x").unwrap();
    let under_file = regular.join("policies.json");
    assert_eq!(FileStore::open(&under_file).err().unwrap().code(), ErrorCode::StoreError);
    assert_eq!(
        FileStore::new(&under_file)
            .write_policy_store(&PolicyStore::default())
            .await
            .unwrap_err()
            .code(),
        ErrorCode::StoreError
    );
    assert_eq!(
        FileStore::new("/")
            .write_policy_store(&PolicyStore::default())
            .await
            .unwrap_err()
            .code(),
        ErrorCode::StoreError
    );
}

#[cfg(unix)]
#[test]
fn atomic_write_preserves_mode_under_restrictive_umask() {
    // Run the umask mutation inside a dedicated child process so we never
    // perturb the process-wide umask of parallel Rust test threads.
    if std::env::var_os("SPEEDLE_STORE_FILE_UMASK_CHILD").is_some() {
        unsafe { libc::umask(0o077) };
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let dir = TempDir::new().unwrap();
            let target = dir.path().join("target.json");
            let link = dir.path().join("policy.json");
            fs::write(&target, b"{}").unwrap();
            set_unix_mode(&target, 0o640);
            unix_symlink("target.json", &link);

            let store = FileStore::new(&link);
            store
                .write_policy_store(&PolicyStore {
                    services: vec![Service {
                        name: "umask-preserved".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                })
                .await
                .unwrap();

            assert_eq!(unix_mode(&target), 0o640);
            assert_no_temp_leftovers(dir.path());
        });
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let out = std::process::Command::new(exe)
        .env("SPEEDLE_STORE_FILE_UMASK_CHILD", "1")
        .args([
            "--exact",
            "atomic_write_preserves_mode_under_restrictive_umask",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "umask child failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
