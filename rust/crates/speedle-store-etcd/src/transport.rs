//! Adapter for the fixed tonic channel inside etcd-client 0.14. Only an
//! authenticated in-process connection may reach the upstream mTLS identity.
use super::bad;
use crate::{EtcdConfig, TIMEOUT};
use etcd_client::{Client, ConnectOptions, GetOptions};
use rustls::{pki_types::ServerName, ClientConfig, ClientConnection};
use speedle_api::Result;
use std::{
    io::{self, Read, Write},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};

type Target = (String, ServerName<'static>);

pub(super) async fn connect(
    cfg: &EtcdConfig,
    endpoints: Vec<String>,
    opts: ConnectOptions,
    config: Arc<ClientConfig>,
    tasks: &mut JoinSet<()>,
) -> Result<Client> {
    let mut targets = vec![];
    for addr in endpoints {
        let host = if cfg.tls_server_name.is_empty() {
            addr.rsplit_once(':')
                .ok_or_else(|| bad("invalid endpoint"))?
                .0
                .trim_matches(['[', ']'])
        } else {
            &cfg.tls_server_name
        };
        let name = ServerName::try_from(host.to_owned()).map_err(bad)?;
        targets.push((addr, name));
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(bad)?;
    let client = Client::connect(
        [listener.local_addr().map_err(bad)?.to_string()],
        Some(opts),
    )
    .await
    .map_err(bad)?;
    let probe = client.clone();
    let prefix = cfg.key_prefix.clone();
    tasks.spawn(async move {
        let mut sessions = JoinSet::new();
        let mut offset = 0;
        let targets = Arc::new(targets);
        loop {
            tokio::select! {
                result = listener.accept(), if sessions.len() < 8 => {
                    let Ok((local, _)) = result else { break };
                    let probe = probe.clone();
                    let config = config.clone();
                    let targets = targets.clone();
                    let prefix = prefix.clone();
                    let start = offset;
                    offset = (offset + 1) % targets.len();
                    sessions.spawn(async move {
                        if let Err(e) = session(local, probe, &prefix, config, &targets, start).await {
                            tracing::warn!(error = %e, "etcd TLS transport closed");
                        }
                    });
                }
                _ = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
    });
    Ok(client)
}

// Never expose an unauthenticated loopback proxy. Challenge each accepted
// socket with a fresh random read issued through our own private gRPC channel.
// Buffer the preface and requests until that socket proves it carries the read.
// A connection from any other process cannot receive the challenge.
async fn authenticate(
    local: &mut TcpStream,
    mut client: Client,
    prefix: &str,
    config: &ClientConfig,
) -> io::Result<Vec<u8>> {
    let mut nonce = [0u8; 32];
    config
        .crypto_provider()
        .secure_random
        .fill(&mut nonce)
        .map_err(|_| io::Error::other("no system randomness"))?;
    let mut key = prefix.as_bytes().to_vec();
    key.extend_from_slice(&nonce);
    let probe = client.get(key, Some(GetOptions::new().with_keys_only()));
    let read = async {
        let mut pending = Vec::new();
        let mut buf = [0; 8192];
        while pending.len() < 1024 * 1024 {
            let n = local.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let start = pending.len().saturating_sub(nonce.len() - 1);
            pending.extend_from_slice(&buf[..n]);
            if pending[start..].windows(nonce.len()).any(|w| w == nonce) {
                return Ok(pending);
            }
        }
        Err(io::Error::other("invalid local channel"))
    };
    tokio::select! {
        _ = probe => Err(io::Error::other("unrecognized local channel")),
        result = read => result,
    }
}

async fn session(
    mut local: TcpStream,
    probe: Client,
    prefix: &str,
    config: Arc<ClientConfig>,
    targets: &[Target],
    start: usize,
) -> io::Result<()> {
    let pending = timeout(TIMEOUT, authenticate(&mut local, probe, prefix, &config)).await??;
    let mut last = io::Error::other("no reachable etcd server");
    for (addr, name) in targets.iter().cycle().skip(start).take(targets.len()) {
        let result = timeout(
            TIMEOUT / (targets.len() as u32),
            handshake(addr, name.clone(), config.clone()),
        )
        .await;
        match result {
            Ok(Ok((mut upstream, mut tls, initial))) => {
                local.write_all(&initial).await?;
                send(&mut upstream, &mut tls, &pending).await?;
                let mut plain = [0; 16384];
                let mut encrypted = [0; 16384];
                loop {
                    // Only race cancellation-safe reads. Finish processing each
                    // TLS record and flushing its output before selecting again.
                    tokio::select! {
                        result = local.read(&mut plain) => {
                            let n = result?;
                            if n == 0 {return Ok(())}
                            send(&mut upstream, &mut tls, &plain[..n]).await?;
                        }
                        result = upstream.read(&mut encrypted) => {
                            let n = result?;
                            let bytes = receive(&mut tls, &encrypted[..n])?;
                            flush(&mut upstream, &mut tls).await?;
                            local.write_all(&bytes).await?;
                            if !tls.wants_read(){return Ok(())}
                        }
                    }
                }
            }
            Ok(Err(e)) => last = e,
            Err(e) => last = e.into(),
        }
    }
    Err(last)
}

async fn handshake(
    addr: &str,
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
) -> io::Result<(TcpStream, ClientConnection, Vec<u8>)> {
    let mut socket = TcpStream::connect(addr).await?;
    socket.set_nodelay(true)?;
    let mut tls = ClientConnection::new(config, name).map_err(io::Error::other)?;
    flush(&mut socket, &mut tls).await?;
    let mut initial = Vec::new();
    while tls.is_handshaking() {
        let mut buf = [0; 16384];
        let n = socket.read(&mut buf).await?;
        // The server can coalesce its HTTP/2 settings and final handshake.
        initial.extend(receive(&mut tls, &buf[..n])?);
        flush(&mut socket, &mut tls).await?;
    }
    if tls.alpn_protocol() != Some(b"h2") {
        return Err(io::Error::other("etcd did not negotiate HTTP/2"));
    }
    Ok((socket, tls, initial))
}

async fn flush(socket: &mut TcpStream, tls: &mut ClientConnection) -> io::Result<()> {
    let mut encrypted = vec![];
    while tls.wants_write() {
        tls.write_tls(&mut encrypted)?;
    }
    socket.write_all(&encrypted).await
}

async fn send(socket: &mut TcpStream, tls: &mut ClientConnection, data: &[u8]) -> io::Result<()> {
    for chunk in data.chunks(16384) {
        tls.writer().write_all(chunk)?;
        flush(socket, tls).await?;
    }
    Ok(())
}

fn receive(tls: &mut ClientConnection, mut input: &[u8]) -> io::Result<Vec<u8>> {
    if input.is_empty() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let mut out = vec![];
    while !input.is_empty() {
        if tls.read_tls(&mut input)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let state = tls.process_new_packets().map_err(io::Error::other)?;
        let mut bytes = vec![0; state.plaintext_bytes_to_read()];
        tls.reader().read_exact(&mut bytes)?;
        out.extend(bytes);
    }
    Ok(out)
}
