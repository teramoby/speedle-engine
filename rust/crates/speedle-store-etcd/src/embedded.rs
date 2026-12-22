//! Own the process and only directories we created, even on cancellation.
use crate::{config_error, store::Db};
use speedle_api::{suid::Suid, Result};
use std::{
    env, fs, io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{sleep, timeout},
};

fn executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    meta.is_file()
}

fn binary() -> Result<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(value) = env::var_os("SPEEDLE_EMBEDDED_ETCD_BIN").filter(|s| !s.is_empty()) {
        candidates.push(PathBuf::from(value));
    }
    if let Some(path) = env::var_os("PATH") {
        for name in ["etcd", "etcdserver"] {
            candidates.extend(env::split_paths(&path).map(|dir| dir.join(name)));
        }
    }
    let helper =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testutil/storetest/etcdserver");
    candidates.push(helper.join("etcdserver"));
    candidates.push(helper);
    candidates
        .into_iter()
        .find(|p| executable(p))
        .ok_or_else(|| {
            config_error("no executable embedded etcd found, set SPEEDLE_EMBEDDED_ETCD_BIN")
        })
}

// tempfile is a dev-only dependency in this crate.
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> io::Result<Self> {
        let path = env::temp_dir().join(format!("speedle-etcd-{}", Suid::new()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            tracing::warn!(error=%e,"embedded etcd cleanup failed")
        }
    }
}

pub(crate) struct Embedded {
    child: Child,
    tasks: JoinSet<()>,
    _scratch: Scratch,
}
impl Drop for Embedded {
    fn drop(&mut self) {
        self.tasks.abort_all();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn startup(e: io::Error) -> speedle_api::SpeedleError {
    config_error(format!("embedded etcd startup failed: {e}"))
}

impl Embedded {
    pub(crate) async fn start(data_dir: &str, endpoint: &mut String) -> Result<Self> {
        let bin = binary()?;
        if let Some(port) = endpoint.strip_prefix("localhost:") {
            *endpoint = format!("127.0.0.1:{port}");
        }
        let addr = endpoint
            .parse::<SocketAddr>()
            .map_err(|_| config_error("expected loopback address for embedded etcd"))?;
        if !addr.ip().is_loopback() {
            return Err(config_error("embedded etcd must use a loopback address"));
        }
        let listener = TcpListener::bind(addr).await.map_err(startup)?;
        let scratch = Scratch::new().map_err(startup)?;
        let data = if data_dir.is_empty() {
            scratch.0.join("data")
        } else {
            PathBuf::from(data_dir)
        };
        let ready = scratch.0.join("endpoint");
        let helper = bin.file_stem().is_some_and(|name| name == "etcdserver");
        let mut cmd = Command::new(bin);
        cmd.stdin(Stdio::null()).stdout(Stdio::null());
        let listener = if helper {
            cmd.arg(data).arg(&ready);
            Some(listener)
        } else {
            let url = format!("http://{addr}");
            let peer = match addr.ip() {
                IpAddr::V4(_) => "http://127.0.0.1:0",
                IpAddr::V6(_) => "http://[::1]:0",
            };
            cmd.arg("--data-dir").arg(data).args([
                "--listen-client-urls",
                &url,
                "--advertise-client-urls",
                &url,
                "--listen-peer-urls",
                peer,
                "--initial-advertise-peer-urls",
                peer,
                "--initial-cluster",
                &format!("default={peer}"),
                "--log-level",
                "error",
            ]);
            drop(listener);
            None
        };
        let child = cmd.spawn().map_err(startup)?;
        let mut server = Self {
            child,
            tasks: JoinSet::new(),
            _scratch: scratch,
        };
        if let Some(listener) = listener {
            // The repository helper only supports random ports. Keep the
            // configured client address usable for other local Speedle clients.
            let target = timeout(Duration::from_secs(35), async {
                loop {
                    server.running()?;
                    match fs::read_to_string(&ready) {
                        Ok(s) => {
                            return s
                                .trim()
                                .parse::<SocketAddr>()
                                .ok()
                                .filter(|a| a.ip().is_loopback())
                                .ok_or_else(|| {
                                    config_error("invalid embedded etcd helper address")
                                })
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            sleep(Duration::from_millis(40)).await
                        }
                        Err(e) => return Err(startup(e)),
                    }
                }
            })
            .await
            .map_err(|_| config_error("embedded etcd helper timed out"))??;
            server.tasks.spawn(async move {
                let mut connections = JoinSet::new();
                loop {
                    tokio::select! {
                        result = listener.accept() => {
                            let Ok((mut local, _)) = result else { break };
                            connections.spawn(async move {
                                if let Ok(mut upstream) = TcpStream::connect(target).await {
                                    let _ = tokio::io::copy_bidirectional(&mut local, &mut upstream).await;
                                }
                            });
                        }
                        _ = connections.join_next(), if !connections.is_empty() => {}
                    }
                }
            });
        }
        Ok(server)
    }

    pub(crate) async fn stop_forwarding(&mut self) {
        self.tasks.shutdown().await;
    }

    fn running(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait().map_err(startup)? {
            return Err(config_error(format!(
                "embedded etcd exited during startup: {status}"
            )));
        }
        Ok(())
    }

    pub(crate) async fn wait_ready(&mut self, db: &Db) -> Result<()> {
        timeout(Duration::from_secs(20), async {
            loop {
                self.running()?;
                if db.health().await.is_ok() {
                    return self.running();
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| config_error("embedded etcd readiness timed out"))?
    }
}
