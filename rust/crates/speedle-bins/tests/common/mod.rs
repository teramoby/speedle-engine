#![allow(dead_code)]
//! Shared helpers: a tiny scripted HTTP/1.1 server and a spctl runner.
use speedle_bins::spctl::{commands::Command, config::Config, parse_args};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[derive(Clone, Debug, Default)]
pub struct Recorded {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

pub fn reply(status: u16, body: &str) -> Reply {
    Reply {
        status,
        headers: vec![],
        body: body.into(),
    }
}

pub type Handler = Arc<dyn Fn(&Recorded) -> Reply + Send + Sync>;

pub struct Mock {
    pub url: String,
    pub log: Arc<Mutex<Vec<Recorded>>>,
}

impl Mock {
    pub fn requests(&self) -> Vec<Recorded> {
        self.log.lock().unwrap().clone()
    }
}

pub async fn serve(handler: impl Fn(&Recorded) -> Reply + Send + Sync + 'static) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(Vec::new()));
    let handler: Handler = Arc::new(handler);
    let log2 = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let handler = handler.clone();
            let log = log2.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let head_end;
                loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        head_end = p + 4;
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let mut lines = head.split("\r\n");
                let mut first = lines.next().unwrap().split(' ');
                let mut rec = Recorded {
                    method: first.next().unwrap().into(),
                    target: first.next().unwrap().into(),
                    ..Default::default()
                };
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        rec.headers.push((k.trim().into(), v.trim().into()));
                    }
                }
                let len: usize = rec
                    .header("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let mut body = buf[head_end..].to_vec();
                while body.len() < len {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                rec.body = body;
                let r = handler(&rec);
                log.lock().unwrap().push(rec);
                let mut out = format!("HTTP/1.1 {} X\r\n", r.status);
                for (k, v) in &r.headers {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str(&format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    r.body.len(),
                    r.body
                ));
                let _ = sock.write_all(out.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Mock {
        url: format!("http://127.0.0.1:{port}/policy-mgmt/v1/"),
        log,
    }
}

/// Parse `spctl` args (without the executable name) and execute against `endpoint`.
/// Returns (exit status, stdout text).
pub async fn spctl(endpoint: &str, home: &Path, args: &[&str]) -> (anyhow::Result<u8>, String) {
    spctl_stdin(endpoint, home, args, "").await
}

pub async fn spctl_stdin(
    endpoint: &str,
    home: &Path,
    args: &[&str],
    stdin: &str,
) -> (anyhow::Result<u8>, String) {
    let mut argv = vec!["spctl"];
    argv.extend_from_slice(args);
    let cli = parse_args(argv).unwrap_or_else(|e| panic!("parse failed: {e}"));
    let cfg = Config::resolve(cli.flags, &Default::default(), |name| {
        (name == "SPCTL_PMS_ENDPOINT" && !endpoint.is_empty()).then(|| endpoint.to_string())
    });
    let command: Command = cli.command.expect("command");
    let mut out = Vec::new();
    let r = command
        .execute(&cfg, home, stdin.as_bytes(), &mut out)
        .await;
    (r, String::from_utf8(out).unwrap())
}
