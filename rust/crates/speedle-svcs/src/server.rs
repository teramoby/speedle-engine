use crate::{
    ads_grpc_service, ads_pb, ads_rest_router, pms_grpc_service, pms_pb, pms_rest_router,
    AdsService, PmsService,
};
use anyhow::{Context, Result};
use axum::Router;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use speedle_api::{
    gate::Gate,
    pms::{into_ads_store, PolicyStoreManager},
};
use speedle_eval::TokenAsserter;
use speedle_runtime::{
    cfg::StoreConfig,
    flags::{HttpServerConfig, Parameters},
    logging::{init_logging, Format, Level},
    store_registry::StoreRegistry,
};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tonic_reflection::server::Builder as Reflection;

pub fn register_stores(registry: &mut StoreRegistry) -> speedle_api::Result<()> {
    speedle_store_file::register_file_store(registry)?;
    speedle_store_etcd::register(registry)?;
    speedle_store_mongodb::register_mongo_store(registry)?;
    speedle_store_mysql::register(registry)
}
pub fn store_registry() -> speedle_api::Result<StoreRegistry> {
    let mut registry = StoreRegistry::new();
    register_stores(&mut registry)?;
    Ok(registry)
}
pub async fn new_store(config: &StoreConfig) -> speedle_api::Result<Arc<dyn PolicyStoreManager>> {
    store_registry()?.new_store(config).await
}

fn reflection(descriptor: &'static [u8]) -> Result<Router> {
    let builder = || Reflection::configure().register_encoded_file_descriptor_set(descriptor);
    Ok(Router::new()
        .route_service(
            "/grpc.reflection.v1.ServerReflection/{*rpc}",
            builder().build_v1()?,
        )
        .route_service(
            "/grpc.reflection.v1alpha.ServerReflection/{*rpc}",
            builder().build_v1alpha()?,
        ))
}
pub fn pms_grpc_router(service: impl Into<PmsService>) -> Result<Router> {
    Ok(reflection(pms_pb::FILE_DESCRIPTOR_SET)?.fallback_service(pms_grpc_service(service)))
}
pub fn ads_grpc_router(service: impl Into<AdsService>) -> Result<Router> {
    Ok(reflection(ads_pb::FILE_DESCRIPTOR_SET)?.fallback_service(ads_grpc_service(service)))
}

/// Pre-bound listeners override the flag addresses. Supplying a gRPC listener
/// enables gRPC even when the flag is empty.
pub struct ServerOptions {
    pub http_listener: Option<TcpListener>,
    pub grpc_listener: Option<TcpListener>,
    pub shutdown_timeout: Duration,
    pub store: Option<Arc<dyn PolicyStoreManager>>,
    pub gate: Option<Arc<dyn Gate>>,
}
impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            http_listener: None,
            grpc_listener: None,
            shutdown_timeout: Duration::from_secs(5),
            store: None,
            gate: None,
        }
    }
}
impl ServerOptions {
    async fn open_store(&mut self, params: &Parameters) -> Result<Arc<dyn PolicyStoreManager>> {
        anyhow::ensure!(
            !self.shutdown_timeout.is_zero(),
            "shutdown timeout must be positive"
        );
        if let Some(store) = self.store.take() {
            return Ok(store);
        }
        Ok(new_store(
            params
                .config
                .store_config
                .as_ref()
                .context("missing store configuration")?,
        )
        .await?)
    }
}

/// Run until the shutdown future completes or either listener fails. The
/// caller owns signal handling, e.g. pass a CancellationToken's cancelled().
pub async fn start_pms_server(
    params: &Parameters,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    start_pms_server_with_options(params, ServerOptions::default(), shutdown).await
}
/// Run the evaluator and its optional watcher for the lifetime of both
/// transports. The shutdown future can be shared with other application tasks.
pub async fn start_ads_server(
    params: &Parameters,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    start_ads_server_with_options(params, ServerOptions::default(), shutdown).await
}
pub async fn start_pms_server_with_options(
    params: &Parameters,
    mut opts: ServerOptions,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let service = PmsService::new(opts.open_store(params).await?);
    run(
        params,
        opts,
        pms_rest_router(service.clone()),
        || pms_grpc_router(service),
        shutdown,
    )
    .await
}
// pkg/ads.Run appends the asserted principals but does not merge webhook
// attributes into the caller's authorization attributes.
struct PrincipalsOnly(Arc<dyn TokenAsserter>);

#[async_trait::async_trait]
impl TokenAsserter for PrincipalsOnly {
    async fn assert_token(
        &self,
        ctx: &mut speedle_api::ads::RequestContext,
    ) -> speedle_api::Result<()> {
        let attrs = std::mem::take(&mut ctx.attributes);
        let result = self.0.assert_token(ctx).await;
        ctx.attributes = attrs;
        result
    }
}

pub async fn start_ads_server_with_options(
    params: &Parameters,
    mut opts: ServerOptions,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let mut options = params.config.evaluator_options()?;
    if let Some(hook) = options.token_asserter.take() {
        options.token_asserter = Some(Arc::new(PrincipalsOnly(hook)));
    }
    let store = opts.open_store(params).await?;
    let eval = speedle_eval::new_with_store_and_options(into_ads_store(store), options).await?;
    let result = async {
        let mut service = AdsService::from(eval.clone());
        if let Some(gate) = opts.gate.take() {
            service = service.with_gate(Some(gate));
        }
        if let Some(config) = &params.config.audit_log_config {
            service =
                service.with_audit(init_logging(config)?, config.formatter.parse::<Format>()?);
        }
        run(
            params,
            opts,
            ads_rest_router(service.clone()),
            || ads_grpc_router(service),
            shutdown,
        )
        .await
    }
    .await;
    let closed = eval.close().await;
    result?;
    Ok(closed?)
}

async fn bind(listener: Option<TcpListener>, addr: &str) -> Result<TcpListener> {
    match listener {
        Some(l) => Ok(l),
        None => TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to listen on endpoint {addr}")),
    }
}
async fn run(
    params: &Parameters,
    opts: ServerOptions,
    http: Router,
    grpc: impl FnOnce() -> Result<Router>,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let cfg = params.http_server_config()?;
    let log = params
        .config
        .log_config
        .as_ref()
        .map(init_logging)
        .transpose()?;
    // Bind both endpoints before accepting any traffic.
    let rest = bind(opts.http_listener, &cfg.endpoint).await?;
    let rpc = if opts.grpc_listener.is_some() || !params.grpc_endpoint.is_empty() {
        Some((
            bind(opts.grpc_listener, &params.grpc_endpoint).await?,
            grpc()?,
        ))
    } else {
        None
    };
    if let Some(log) = log {
        let mut fields = speedle_runtime::logging::Fields::new();
        fields.insert("http".into(), rest.local_addr()?.to_string().into());
        if let Some((l, _)) = &rpc {
            fields.insert("grpc".into(), l.local_addr()?.to_string().into());
        }
        log.log(Level::Info, "Speedle listening", fields)?;
    }
    let stop = CancellationToken::new();
    let mut connections = JoinSet::new();
    let http = Endpoint::new(http, &cfg, false);
    let rpc = rpc.map(|(listener, router)| (listener, Endpoint::new(router, &cfg, true)));
    let accept_grpc = || async {
        match &rpc {
            Some((listener, grpc)) => (listener.accept().await, grpc),
            None => std::future::pending().await,
        }
    };
    tokio::pin!(shutdown);
    let result = loop {
        let (socket, endpoint) = tokio::select! {
            _ = &mut shutdown => break Ok(()),
            accepted = rest.accept() => (accepted, &http),
            accepted = accept_grpc() => accepted,
            Some(done) = connections.join_next(), if !connections.is_empty() => {
                if let Err(e) = done {
                    tracing::warn!(%e, "connection task failed");
                }
                continue;
            }
        };
        match socket {
            Ok((socket, _)) => {
                if let Err(e) = socket.set_nodelay(true) {
                    tracing::debug!(%e,"TCP_NODELAY unavailable");
                }
                let endpoint = endpoint.clone();
                let stop = stop.clone();
                connections.spawn(async move {
                    if let Err(e) = endpoint.accept(socket, stop).await {
                        tracing::debug!(%e,"connection closed");
                    }
                });
            }
            Err(e) => break Err(e.into()),
        }
    };
    drop(rest);
    drop(rpc);
    stop.cancel();
    if timeout(opts.shutdown_timeout, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        connections.shutdown().await;
    }
    result
}
#[derive(Clone)]
pub(super) struct Endpoint {
    router: Router,
    tls: Option<TlsAcceptor>,
    builder: Arc<Builder<TokioExecutor>>,
    handshake_timeout: Duration,
}
impl Endpoint {
    pub(super) fn new(router: Router, cfg: &HttpServerConfig, grpc: bool) -> Self {
        let tls = cfg.tls.clone().map(|mut config| {
            if grpc {
                Arc::make_mut(&mut config).alpn_protocols = vec![b"h2".to_vec()];
            }
            TlsAcceptor::from(config)
        });
        let mut builder = Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(cfg.read_header_timeout)
            .max_buf_size(cfg.max_header_bytes);
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_header_list_size(cfg.max_header_bytes as u32);
        if grpc {
            builder = builder.http2_only();
        }
        Self {
            router,
            tls,
            builder: Arc::new(builder),
            handshake_timeout: cfg.read_header_timeout,
        }
    }
    pub(super) async fn accept<I: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        socket: I,
        stop: CancellationToken,
    ) -> Result<()> {
        if let Some(tls) = &self.tls {
            let stream = tokio::select! {
                _ = stop.cancelled() => return Ok(()),
                result = timeout(self.handshake_timeout, tls.accept(socket)) => result??,
            };
            self.serve(stream, stop).await
        } else {
            self.serve(socket, stop).await
        }
    }
    async fn serve<I: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        io: I,
        stop: CancellationToken,
    ) -> Result<()> {
        let service = TowerToHyperService::new(self.router.clone());
        let connection = self.builder.serve_connection(TokioIo::new(io), service);
        tokio::pin!(connection);
        let result = tokio::select! {
            r = &mut connection => r,
            _ = stop.cancelled() => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }
        };
        result.map_err(anyhow::Error::from_boxed)
    }
}
