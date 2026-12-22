//! Process plumbing for the differential harness and the benchmark runner:
//! building the Go reference and Rust binaries, starting servers on free
//! ports, and a small blocking HTTP client.

use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Repository root (holds `go.mod`).
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().expect("repo root")
}

/// Rust workspace root (holds the workspace `Cargo.toml`).
pub fn rust_root() -> PathBuf {
    repo_root().join("rust")
}

/// Go packages the harness can build, as `(binary name, package path)`.
pub const GO_REF: (&str, &str) = ("goref", "./rust/crates/speedle-bench/testdata/goref");
pub const GO_PMS: (&str, &str) = ("speedle-pms", "./cmd/speedle-pms");
pub const GO_ADS: (&str, &str) = ("speedle-ads", "./cmd/speedle-ads");
pub const GO_SPCTL: (&str, &str) = ("spctl", "./cmd/spctl");

/// Build Go binaries into `dir` with `go build -o dir/<name> <pkg>`.
pub fn go_build(dir: &Path, targets: &[(&str, &str)]) -> Result<()> {
    for (name, pkg) in targets {
        let out = Command::new("go")
            .args(["build", "-o"])
            .arg(dir.join(name))
            .arg(pkg)
            .current_dir(repo_root())
            .output()
            .context("run `go build` (is Go installed?)")?;
        if !out.status.success() {
            bail!("go build {pkg} failed:\n{}", String::from_utf8_lossy(&out.stderr));
        }
    }
    Ok(())
}

/// Cargo profile directory (`target/<profile>`) of the running executable.
fn profile_dir() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    exe.ancestors()
        .find(|p| matches!(p.file_name().and_then(|n| n.to_str()), Some("debug" | "release")))
        .map(Path::to_path_buf)
        .context("current executable is not under target/<profile>")
}

/// Build the `speedle-bins` binaries with the same profile and target dir as
/// the running executable, returning the directory holding them.
pub fn cargo_build_bins() -> Result<PathBuf> {
    let profile = profile_dir()?;
    let target = profile.parent().context("target dir")?;
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.args(["build", "--offline", "-q", "-p", "speedle-bins", "--bins", "--target-dir"])
        .arg(target)
        .current_dir(rust_root());
    if profile.file_name().is_some_and(|n| n == "release") {
        cmd.arg("--release");
    }
    let out = cmd.output().context("run cargo build")?;
    if !out.status.success() {
        bail!("cargo build -p speedle-bins failed:\n{}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(profile)
}

/// Run `bin args...` feeding `input` as JSON on stdin, decoding stdout JSON.
pub fn run_json<I: Serialize, O: DeserializeOwned>(bin: &Path, args: &[&str], input: &I) -> Result<O> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawn {}", bin.display()))?;
    let data = serde_json::to_vec(input)?;
    let mut stdin = child.stdin.take().context("stdin")?;
    let writer = std::thread::spawn(move || stdin.write_all(&data));
    let out = child.wait_with_output()?;
    writer.join().expect("stdin writer").context("write stdin")?;
    if !out.status.success() {
        bail!("{} {:?} failed: {}", bin.display(), args, String::from_utf8_lossy(&out.stderr));
    }
    serde_json::from_slice(&out.stdout).with_context(|| format!("decode {} output", bin.display()))
}

/// Run a command, returning its output (never fails on a non-zero exit).
pub fn run(cmd: &mut Command) -> Result<Output> {
    cmd.stdin(Stdio::null()).output().with_context(|| format!("spawn {cmd:?}"))
}

/// Reserve a free loopback port (released immediately; small reuse race).
pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).expect("free port")
}

/// A server child process, killed on drop.
pub struct Server {
    child: Child,
    pub addr: SocketAddr,
    pub name: String,
}

impl Server {
    /// Start `bin` with `args` plus `--endpoint 127.0.0.1:<port>`, waiting
    /// until the port accepts connections.
    pub fn start(name: &str, bin: &Path, args: &[&str], log: &Path) -> Result<Self> {
        let port = free_port();
        let endpoint = format!("127.0.0.1:{port}");
        let logf = std::fs::File::create(log)?;
        let child = Command::new(bin)
            .args(args)
            .arg("--endpoint")
            .arg(&endpoint)
            .stdin(Stdio::null())
            .stdout(logf.try_clone()?)
            .stderr(logf)
            .spawn()
            .with_context(|| format!("spawn {}", bin.display()))?;
        let mut server = Server { child, addr: endpoint.parse()?, name: name.into() };
        let deadline = Instant::now() + Duration::from_secs(20);
        while TcpStream::connect_timeout(&server.addr, Duration::from_millis(200)).is_err() {
            if let Some(status) = server.child.try_wait()? {
                bail!("{name} exited early ({status}):\n{}", std::fs::read_to_string(log).unwrap_or_default());
            }
            if Instant::now() > deadline {
                bail!("{name} did not listen on {endpoint}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(server)
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A response with the parts the differential tests compare.
#[derive(Debug, Clone, PartialEq)]
pub struct Resp {
    pub status: u16,
    pub content_type: String,
    pub body: String,
}

/// Blocking HTTP client backed by reqwest on a private Tokio runtime.
pub struct Http {
    rt: tokio::runtime::Runtime,
    client: reqwest::Client,
}

impl Default for Http {
    fn default() -> Self {
        Self::new()
    }
}

impl Http {
    pub fn new() -> Self {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        let client = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().expect("client");
        Self { rt, client }
    }

    pub fn request(&self, method: &str, url: &str, body: Option<&str>) -> Result<Resp> {
        let method = reqwest::Method::from_bytes(method.as_bytes())?;
        let mut req = self.client.request(method, url);
        if let Some(b) = body {
            req = req.header("Content-Type", "application/json").body(b.to_owned());
        }
        self.rt.block_on(async {
            let r = req.send().await?;
            let status = r.status().as_u16();
            let content_type = r
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_owned();
            let body = r.text().await?;
            Ok(Resp { status, content_type, body })
        })
    }
}
