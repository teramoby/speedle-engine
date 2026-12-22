use flate2::read::GzDecoder;
use parking_lot::Mutex;
use serde_json::{json, Value};
use speedle_api::ErrorCode;
use speedle_runtime::logging::{
    audit_log, init_logging, AuditContext, AuditEntry, Fields, Format, Level, LogConfig, Logger,
    RotateConfig, RotatingFileWriter, AUDIT_PREFIX, RESPONSE_FAILED, RESPONSE_SUCCEEDED,
};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::Arc,
    thread,
};
use tempfile::tempdir;

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().clone()).unwrap()
    }
    fn clear(&self) {
        self.0.lock().clear();
    }
    fn last_json(&self) -> Value {
        let s = self.text();
        let line = s.trim_end().lines().last().unwrap();
        serde_json::from_str(line).unwrap()
    }
}

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn buf_logger(cfg: LogConfig) -> (Logger, SharedBuf) {
    let buf = SharedBuf::default();
    let logger = Logger::with_writer(&cfg, buf.clone()).unwrap();
    (logger, buf)
}

#[test]
fn level_and_format_parsing_and_thresholds() {
    let level_cases = [
        ("trace", Level::Debug, "debug"),
        ("DEBUG", Level::Debug, "debug"),
        ("", Level::Info, "info"),
        ("info", Level::Info, "info"),
        ("warn", Level::Warning, "warning"),
        ("Warning", Level::Warning, "warning"),
        ("error", Level::Error, "error"),
        ("FATAL", Level::Fatal, "fatal"),
        ("panic", Level::Panic, "panic"),
    ];
    for (name, lvl, out_str) in level_cases {
        assert_eq!(name.parse::<Level>().unwrap(), lvl);
        assert_eq!(lvl.as_str(), out_str);

        let (logger, buf) = buf_logger(LogConfig {
            level: name.into(),
            formatter: "json".into(),
            ..Default::default()
        });
        assert!(logger.enabled(lvl));
        if lvl > Level::Debug {
            let below = match lvl {
                Level::Info => Level::Debug,
                Level::Warning => Level::Info,
                Level::Error => Level::Warning,
                Level::Fatal => Level::Error,
                Level::Panic => Level::Fatal,
                Level::Debug => unreachable!(),
            };
            assert!(!logger.enabled(below));
            logger.log(below, "hidden", Fields::new()).unwrap();
        }
        logger.log(lvl, "visible\n", Fields::new()).unwrap();
        logger.flush().unwrap();

        let text = buf.text();
        assert_eq!(text.lines().count(), 1);
        let entry = buf.last_json();
        assert_eq!(entry["level"], out_str);
        assert_eq!(entry["msg"], "visible");
    }

    assert_eq!(
        "loud".parse::<Level>().unwrap_err().code(),
        ErrorCode::LoggingError
    );
    for fmt in ["", "text", "TEXT"] {
        assert_eq!(fmt.parse::<Format>().unwrap(), Format::Text);
    }
    for fmt in ["json", "JSON"] {
        assert_eq!(fmt.parse::<Format>().unwrap(), Format::Json);
    }
    assert_eq!(
        "xml".parse::<Format>().unwrap_err().code(),
        ErrorCode::LoggingError
    );
}

#[test]
fn formats_fields_escaping_caller_and_collisions() {
    for fmt in ["", "text", "TEXT", "json", "JSON"] {
        let (logger, buf) = buf_logger(LogConfig {
            formatter: fmt.into(),
            set_report_caller: true,
            ..Default::default()
        });
        let mut fields = Fields::new();
        fields.insert("level".into(), json!("user"));
        fields.insert("msg".into(), json!("user-message"));
        fields.insert("time".into(), json!("user-time"));
        fields.insert("file".into(), json!("user-file"));
        fields.insert("func".into(), json!("user-func"));
        fields.insert("logrus_error".into(), json!("user-err"));
        fields.insert("count".into(), json!(3));
        fields.insert("special".into(), json!("a=b \"c\""));
        fields.insert("empty".into(), json!(""));

        logger.log(Level::Info, "hello", fields).unwrap();

        if fmt.eq_ignore_ascii_case("json") {
            let entry = buf.last_json();
            assert_eq!(entry["msg"], "hello");
            assert_eq!(entry["level"], "info");
            assert_eq!(entry["fields.level"], "user");
            assert_eq!(entry["fields.msg"], "user-message");
            assert_eq!(entry["fields.time"], "user-time");
            assert_eq!(entry["fields.file"], "user-file");
            assert_eq!(entry["fields.func"], "user-func");
            assert_eq!(entry["fields.logrus_error"], "user-err");
            assert_eq!(entry["count"], 3);
            assert!(entry["file"].as_str().unwrap().contains("logging_test.rs:"));
            assert_eq!(entry["func"], "Logger::log");
        } else {
            let out = buf.text();
            for want in [
                "level=info",
                "msg=hello",
                "fields.level=user",
                "fields.msg=user-message",
                "count=3",
                r#"special="a=b \"c\"""#,
                r#"empty="""#,
                "logging_test.rs:",
            ] {
                assert!(out.contains(want), "missing {want} in {out}");
            }
        }
    }

    // When caller reporting is disabled, file & func are NOT renamed to fields.file/func.
    let (logger, buf) = buf_logger(LogConfig {
        formatter: "json".into(),
        set_report_caller: false,
        ..Default::default()
    });
    let mut fields = Fields::new();
    fields.insert("file".into(), json!("user-file"));
    fields.insert("func".into(), json!("user-func"));
    fields.insert("level".into(), json!("reserved"));
    fields.insert("fields.level".into(), json!("alias"));
    logger.log(Level::Info, "no caller", fields).unwrap();
    let entry = buf.last_json();
    assert_eq!(entry["file"], "user-file");
    assert_eq!(entry["func"], "user-func");
    assert_eq!(entry["fields.level"], "reserved");
}

#[test]
fn reconfigure_is_atomic_and_partial() {
    let dir = tempdir().unwrap();
    let (logger, buf) = buf_logger(LogConfig {
        level: "warn".into(),
        formatter: "json".into(),
        set_report_caller: true,
        ..Default::default()
    });

    // Empty patch is a no-op
    logger.reconfigure(&LogConfig::default()).unwrap();
    // Invalid patch leaves state intact
    assert_eq!(
        logger
            .reconfigure(&LogConfig {
                level: "loud".into(),
                ..Default::default()
            })
            .unwrap_err()
            .code(),
        ErrorCode::LoggingError
    );
    assert_eq!(
        logger
            .reconfigure(&LogConfig {
                formatter: "xml".into(),
                ..Default::default()
            })
            .unwrap_err()
            .code(),
        ErrorCode::LoggingError
    );
    assert!(!logger.enabled(Level::Info));

    // Partial update lowers level to debug while retaining json formatter, caller, and writer
    logger
        .reconfigure(&LogConfig {
            level: "debug".into(),
            ..Default::default()
        })
        .unwrap();
    assert!(logger.enabled(Level::Debug));
    logger.log(Level::Debug, "retained writer", Fields::new()).unwrap();
    let entry = buf.last_json();
    assert_eq!(entry["msg"], "retained writer");
    assert_eq!(entry["level"], "debug");
    assert!(entry["file"].as_str().is_some());

    // Reconfiguring with rotation_config switches output to file
    let log_file = dir.path().join("reconfig.log");
    logger
        .reconfigure(&LogConfig {
            rotation_config: Some(RotateConfig {
                filename: log_file.to_string_lossy().into_owned(),
                max_size: 1,
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap();
    logger.log(Level::Info, "in file", Fields::new()).unwrap();
    logger.rotate().unwrap();
    logger.log(Level::Info, "after rotate", Fields::new()).unwrap();
    let active = fs::read_to_string(&log_file).unwrap();
    assert!(!active.contains("in file"));
    assert!(active.contains("after rotate"));
}

#[test]
fn init_logging_streams_and_panic() {
    for target in ["", "stdout", "-", "stderr"] {
        let l = init_logging(&LogConfig {
            level: "info".into(),
            formatter: "text".into(),
            rotation_config: if target.is_empty() {
                None
            } else {
                Some(RotateConfig {
                    filename: target.into(),
                    ..Default::default()
                })
            },
            ..Default::default()
        })
        .unwrap();
        assert!(l.enabled(Level::Info));
        l.rotate().unwrap();
    }

    let (logger, buf) = buf_logger(LogConfig {
        level: "debug".into(),
        formatter: "json".into(),
        ..Default::default()
    });
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        logger.panic("boom");
    }));
    assert!(res.is_err());
    let entry = buf.last_json();
    assert_eq!(entry["level"], "panic");
    assert_eq!(entry["msg"], "boom");
}

#[test]
fn audit_entries_and_merge_precedence() {
    let (logger, buf) = buf_logger(LogConfig {
        level: "debug".into(),
        formatter: "json".into(),
        ..Default::default()
    });
    let ctx = AuditContext {
        tenant_id: "t1".into(),
    };

    let e1 = AuditEntry::succeeded("CreateService", json!("svc"), json!(3));
    audit_log(&logger, &ctx, &e1).unwrap();
    let rec = buf.last_json();
    assert_eq!(rec["msg"], format!("{AUDIT_PREFIX}CreateService"));
    assert_eq!(rec["level"], "info");
    assert_eq!(rec["response"], RESPONSE_SUCCEEDED);
    assert_eq!(rec["requestValue"], "svc");
    assert_eq!(rec["responseValue"], 3);
    assert_eq!(rec["tenantid"], "t1");
    assert!(rec["target_index"]
        .as_str()
        .unwrap()
        .starts_with("audit-t1-"));

    buf.clear();
    let e2 = AuditEntry::succeeded("ListServices", Value::Null, Value::Null);
    audit_log(&logger, &ctx, &e2).unwrap();
    let rec = buf.last_json();
    assert!(rec.get("requestValue").is_none());
    assert!(rec.get("responseValue").is_none());
    assert_eq!(rec["response"], RESPONSE_SUCCEEDED);

    buf.clear();
    let e3 = AuditEntry::failed("DeleteService", json!("svc"), "not found");
    audit_log(&logger, &ctx, &e3).unwrap();
    let rec = buf.last_json();
    assert_eq!(rec["level"], "error");
    assert_eq!(rec["response"], RESPONSE_FAILED);
    assert_eq!(rec["reason"], "not found");
    assert_eq!(rec["requestValue"], "svc");

    buf.clear();
    let e4 = AuditEntry::failed("DeleteServices", Value::Null, "store down");
    audit_log(&logger, &ctx, &e4).unwrap();
    let rec = buf.last_json();
    assert!(rec.get("requestValue").is_none());
    assert_eq!(rec["reason"], "store down");

    // Merge precedence: response overrides request, audit metadata overrides both
    buf.clear();
    let mut req = Fields::new();
    req.insert("same".into(), json!("request"));
    req.insert("response".into(), json!("wrong"));
    req.insert("tenantid".into(), json!("wrong"));
    req.insert("msg".into(), json!("field"));
    let mut resp = Fields::new();
    resp.insert("same".into(), json!("response"));
    let custom = AuditEntry {
        api_name: "merge".into(),
        request: req,
        response: resp,
        reason: None,
    };
    audit_log(&logger, &ctx, &custom).unwrap();
    let rec = buf.last_json();
    assert_eq!(rec["same"], "response");
    assert_eq!(rec["tenantid"], "t1");
    assert_eq!(rec["response"], RESPONSE_SUCCEEDED);
    assert_eq!(rec["fields.msg"], "field");
}

#[test]
fn tracing_subscriber_spans_and_field_types() {
    let (logger, buf) = buf_logger(LogConfig {
        level: "debug".into(),
        formatter: "json".into(),
        set_report_caller: true,
        ..Default::default()
    });
    let sub = logger.subscriber();
    let err_val = io::Error::new(io::ErrorKind::NotFound, "not found");

    tracing::subscriber::with_default(sub, || {
        let span = tracing::info_span!("req", tenant = "acme", updated = tracing::field::Empty);
        let _enter = span.enter();
        span.record("updated", "yes");

        tracing::debug!(flag = true, neg = -7i64, pos = 42u64, ratio = 1.5f64, "dbg");
        tracing::info!(debug_val = ?vec![1, 2], "info_msg");
        tracing::warn!("warn_msg");
        tracing::error!(error = &err_val as &dyn std::error::Error, "err_msg");
    });

    let out = buf.text();
    let lines: Vec<Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);

    assert_eq!(lines[0]["level"], "debug");
    assert_eq!(lines[0]["msg"], "dbg");
    assert_eq!(lines[0]["tenant"], "acme");
    assert_eq!(lines[0]["updated"], "yes");
    assert_eq!(lines[0]["flag"], true);
    assert_eq!(lines[0]["neg"], -7);
    assert_eq!(lines[0]["pos"], 42);
    assert_eq!(lines[0]["ratio"], 1.5);

    assert_eq!(lines[1]["level"], "info");
    assert_eq!(lines[1]["debug_val"], "[1, 2]");

    assert_eq!(lines[2]["level"], "warning");
    assert_eq!(lines[3]["level"], "error");
    assert_eq!(lines[3]["error"], "not found");

    // Filtered-out event (below threshold)
    let (err_logger, err_buf) = buf_logger(LogConfig {
        level: "error".into(),
        formatter: "text".into(),
        ..Default::default()
    });
    tracing::subscriber::with_default(err_logger.subscriber(), || {
        tracing::info!("filtered_out");
    });
    assert!(err_buf.text().is_empty());

    // Failing writer propagates io_error via log() and writes error to stderr in subscriber
    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("disk full"))
        }
    }
    let fail_logger = Logger::with_writer(&LogConfig::default(), FailingWriter).unwrap();
    assert_eq!(
        fail_logger
            .log(Level::Info, "msg", Fields::new())
            .unwrap_err()
            .code(),
        ErrorCode::LoggingError
    );
    tracing::subscriber::with_default(fail_logger.subscriber(), || {
        tracing::error!("swallowed_to_stderr");
    });
}

#[test]
fn rotation_permissions_symlink_protection_and_reopen() {
    let dir = tempdir().unwrap();

    // Missing filename and overflow errors
    assert!(RotatingFileWriter::new(RotateConfig::default()).is_err());
    assert!(RotatingFileWriter::new(RotateConfig {
        filename: dir.path().join("x.log").to_string_lossy().into_owned(),
        max_size: u64::MAX,
        ..Default::default()
    })
    .is_err());

    // 1. New log file has 0600 permissions (no non-owner bits), preserves across rotate
    let new_path = dir.path().join("sub/new.log");
    let mut w_new = RotatingFileWriter::new(RotateConfig {
        filename: new_path.to_string_lossy().into_owned(),
        max_size: 1,
        ..Default::default()
    })
    .unwrap();
    w_new.write_all(b"first\n").unwrap();
    w_new.flush().unwrap();
    let mode = fs::metadata(&new_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode & 0o077, 0, "mode={mode:o}");
    w_new.rotate().unwrap();
    w_new.write_all(b"second\n").unwrap();
    assert_eq!(
        fs::metadata(&new_path).unwrap().permissions().mode() & 0o777,
        mode
    );
    assert_eq!(fs::read_to_string(&new_path).unwrap(), "second\n");

    // 2. Existing log file preserves 0640 mode across rotation and external deletion/reopen
    let existing_path = dir.path().join("existing.log");
    fs::write(&existing_path, "seed\n").unwrap();
    fs::set_permissions(&existing_path, fs::Permissions::from_mode(0o640)).unwrap();

    let mut w_ex = RotatingFileWriter::new(RotateConfig {
        filename: existing_path.to_string_lossy().into_owned(),
        max_size: 1,
        ..Default::default()
    })
    .unwrap();
    w_ex.write_all(b"before-rotate\n").unwrap();
    w_ex.rotate().unwrap();
    assert_eq!(
        fs::metadata(&existing_path).unwrap().permissions().mode() & 0o777,
        0o640
    );

    // External deletion -> write triggers reopen and restores 0640
    fs::remove_file(&existing_path).unwrap();
    w_ex.write_all(b"reopened-new\n").unwrap();
    assert_eq!(
        fs::metadata(&existing_path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(fs::read_to_string(&existing_path).unwrap(), "reopened-new\n");

    // External replacement with looser mode 0o666 -> reopen tightens to 0o640
    fs::remove_file(&existing_path).unwrap();
    fs::write(&existing_path, "external\n").unwrap();
    fs::set_permissions(&existing_path, fs::Permissions::from_mode(0o666)).unwrap();
    w_ex.write_all(b"appended\n").unwrap();
    let tightened = fs::metadata(&existing_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(tightened & !0o640, 0, "tightened={tightened:o}");

    // 3. Symlink rejection (pre-existing & replacement)
    let target = dir.path().join("secret.txt");
    fs::write(&target, "secret\n").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();

    let sym_path = dir.path().join("sym.log");
    std::os::unix::fs::symlink(&target, &sym_path).unwrap();
    assert!(RotatingFileWriter::new(RotateConfig {
        filename: sym_path.to_string_lossy().into_owned(),
        max_size: 1,
        ..Default::default()
    })
    .is_err());
    assert_eq!(fs::read_to_string(&target).unwrap(), "secret\n");

    // Symlink swap after opening
    fs::remove_file(&existing_path).unwrap();
    std::os::unix::fs::symlink(&target, &existing_path).unwrap();
    assert!(w_ex.write_all(b"should-fail\n").is_err());
    assert_eq!(fs::read_to_string(&target).unwrap(), "secret\n");

    // 4. Write-only 0o200 file preserves 0o200 across rotation
    let wo_path = dir.path().join("writeonly.log");
    fs::write(&wo_path, "seed\n").unwrap();
    fs::set_permissions(&wo_path, fs::Permissions::from_mode(0o200)).unwrap();
    let mut w_wo = RotatingFileWriter::new(RotateConfig {
        filename: wo_path.to_string_lossy().into_owned(),
        max_size: 1,
        ..Default::default()
    })
    .unwrap();
    w_wo.write_all(b"first\n").unwrap();
    w_wo.rotate().unwrap();
    assert_eq!(
        fs::metadata(&wo_path).unwrap().permissions().mode() & 0o777,
        0o200
    );
}

#[test]
fn auto_size_rotation_gzip_compression_and_retention() {
    let dir = tempdir().unwrap();
    let log_path = dir.path().join("auto.log");
    fs::write(&log_path, "seed\n").unwrap();
    fs::set_permissions(&log_path, fs::Permissions::from_mode(0o640)).unwrap();

    // Seed an expired old backup (2020), an unrelated file, and a subdirectory to exercise maintain().
    let old_backup = dir.path().join("auto-2020-01-01T00-00-00.000.log");
    fs::write(&old_backup, "old\n").unwrap();
    fs::create_dir(dir.path().join("subdir")).unwrap();
    fs::write(dir.path().join("unrelated.txt"), "keep").unwrap();

    // Exercise existing-.gz skip in compress() and max_size == 0 (100 MiB default) in an isolated subdir.
    let dup_dir = dir.path().join("dup");
    fs::create_dir(&dup_dir).unwrap();
    let dup_log = dup_dir.join("dup.log");
    let dup_backup = dup_dir.join("dup-2099-01-01T00-00-00.000.log");
    let dup_gz = dup_dir.join("dup-2099-01-01T00-00-00.000.log.gz");
    fs::write(&dup_backup, "dup\n").unwrap();
    fs::write(&dup_gz, "already-gz").unwrap();
    let mut w_dup = RotatingFileWriter::new(RotateConfig {
        filename: dup_log.to_string_lossy().into_owned(),
        max_size: 0,
        max_backups: 2,
        compress: true,
        ..Default::default()
    })
    .unwrap();
    w_dup.write_all(b"default-100mib\n").unwrap();
    w_dup.rotate().unwrap();
    assert_eq!(fs::read_to_string(&dup_gz).unwrap(), "already-gz");

    let mut w = RotatingFileWriter::new(RotateConfig {
        filename: log_path.to_string_lossy().into_owned(),
        max_size: 1, // 1 MiB
        max_backups: 1,
        max_age: 7,
        local_time: true,
        compress: true,
    })
    .unwrap();

    // Old backup should have been pruned by maintain() during new()
    assert!(!old_backup.exists(), "expired backup was not pruned");

    // Single write > 1 MiB is rejected
    let too_big = vec![b'z'; 1024 * 1024 + 1];
    let err = w.write(&too_big).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // Three 400 KiB writes trigger automatic size rotation twice -> 1 retained .gz backup
    let chunk_a = vec![b'a'; 400 * 1024];
    let chunk_b = vec![b'b'; 400 * 1024];
    let chunk_c = vec![b'c'; 400 * 1024];
    w.write_all(&chunk_a).unwrap();
    w.write_all(&chunk_b).unwrap();
    w.write_all(&chunk_c).unwrap();
    w.flush().unwrap();

    assert_eq!(
        fs::metadata(&log_path).unwrap().permissions().mode() & 0o777,
        0o640
    );

    let gz_files: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| {
            let p = e.ok()?.path();
            if p.extension().and_then(|s| s.to_str()) == Some("gz") {
                Some(p)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(gz_files.len(), 1, "gz_files={gz_files:?}");
    assert_eq!(
        fs::metadata(&gz_files[0]).unwrap().permissions().mode() & 0o777,
        0o640
    );

    // Verify gzip archive decompresses cleanly
    let raw = fs::File::open(&gz_files[0]).unwrap();
    let mut dec = GzDecoder::new(raw);
    let mut content = String::new();
    dec.read_to_string(&mut content).unwrap();
    assert!(content.contains("aaaa") || content.contains("bbbb") || content.contains("cccc"));
}

#[test]
fn concurrent_logger_writes_and_rotations_lose_no_records() {
    let dir = tempdir().unwrap();
    let filename = dir.path().join("sync.log");
    fs::write(&filename, "seed\n").unwrap();
    fs::set_permissions(&filename, fs::Permissions::from_mode(0o640)).unwrap();

    let logger = init_logging(&LogConfig {
        level: "info".into(),
        formatter: "json".into(),
        rotation_config: Some(RotateConfig {
            filename: filename.to_string_lossy().into_owned(),
            max_size: 1,
            ..Default::default()
        }),
        ..Default::default()
    })
    .unwrap();
    logger.rotate().unwrap();
    assert_eq!(
        fs::metadata(&filename).unwrap().permissions().mode() & 0o777,
        0o640
    );

    let writers = 4;
    let per_writer = 40;
    let mut handles = Vec::new();
    for g in 0..writers {
        let l = logger.clone();
        handles.push(thread::spawn(move || {
            for i in 0..per_writer {
                let mut f = Fields::new();
                f.insert("id".into(), json!(format!("rec-{g}-{i}")));
                l.log(Level::Info, "sync", f).unwrap();
            }
        }));
    }
    let l_rot = logger.clone();
    handles.push(thread::spawn(move || {
        for _ in 0..10 {
            l_rot.rotate().unwrap();
        }
    }));
    for h in handles {
        h.join().unwrap();
    }
    logger.flush().unwrap();

    let mut combined = String::new();
    for entry in fs::read_dir(dir.path()).unwrap() {
        let p = entry.unwrap().path();
        if Path::new(&p).extension().and_then(|s| s.to_str()) == Some("log") {
            combined.push_str(&fs::read_to_string(p).unwrap());
        }
    }
    for g in 0..writers {
        for i in 0..per_writer {
            let needle = format!("rec-{g}-{i}");
            assert!(combined.contains(&needle), "missing {needle}");
        }
    }
    assert_eq!(
        fs::metadata(&filename).unwrap().permissions().mode() & 0o777,
        0o640
    );
}
