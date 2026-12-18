use std::net::SocketAddr;
use std::sync::Arc;

use hudsucker::Proxy;
use hudsucker::hyper_util::client::legacy::connect::HttpConnector;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::ca::SealMuxCaAuthority;
use crate::error::{ProxyError, Result};
use crate::handler::{ProxyState, SealMuxProxyHandler};

/// Running local MITM egress proxy handle supporting graceful shutdown.
pub struct ProxyServerHandle {
    /// Bound socket address (`127.0.0.1:<port>`).
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<std::result::Result<(), hudsucker::Error>>,
}

impl ProxyServerHandle {
    /// Trigger graceful shutdown and wait for the proxy server task to exit.
    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        match self.task.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(ProxyError::Proxy(format!("proxy server error: {e}"))),
            Err(e) => Err(ProxyError::Proxy(format!("proxy task join error: {e}"))),
        }
    }
}

/// Start the `hudsucker` MITM egress proxy bound to `bind_addr`.
///
/// `extra_upstream_roots` is normally empty in production and used in integration tests so the
/// proxy trusts self-signed local mock TLS upstream servers.
pub async fn spawn_proxy_server(
    bind_addr: SocketAddr,
    ca: SealMuxCaAuthority,
    state: Arc<ProxyState>,
    extra_upstream_roots: Vec<CertificateDer<'static>>,
) -> Result<ProxyServerHandle> {
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in extra_upstream_roots {
        roots
            .add(cert)
            .map_err(|e| ProxyError::Tls(format!("invalid upstream root cert: {e}")))?;
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let rustls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::Tls(format!("rustls client protocol error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    // Every upstream DNS answer passes the SSRF guard before the connector dials it, so a
    // rebinding answer cannot reach loopback/private/metadata addresses after the policy check.
    let mut http_connector = HttpConnector::new_with_resolver(SsrfGuardedResolver {
        allow_loopback_for_tests: state.policy.allow_loopback_for_tests,
    });
    http_connector.enforce_http(false);

    let websocket_connector =
        hudsucker::tokio_tungstenite::Connector::Rustls(Arc::new(rustls_config.clone()));
    let https_connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(rustls_config)
        .https_or_http()
        .enable_http1()
        .wrap_connector(http_connector);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let handler = SealMuxProxyHandler::new(state);

    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(ca)
        .with_http_connector(https_connector)
        .with_http_handler(handler.clone())
        .with_websocket_handler(handler)
        .with_websocket_connector(websocket_connector)
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
        })
        .build()
        .map_err(|e| ProxyError::Proxy(format!("failed to build hudsucker proxy: {e}")))?;

    let task = tokio::spawn(proxy.start());

    Ok(ProxyServerHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

/// `hyper-util` resolver that only returns SSRF-safe addresses (see
/// [`sealmux_policy::resolve_ssrf_safe`]).
#[derive(Debug, Clone, Copy)]
pub struct SsrfGuardedResolver {
    /// Allow loopback answers (local test suites only).
    pub allow_loopback_for_tests: bool,
}

impl tower::Service<hyper_util::client::legacy::connect::dns::Name> for SsrfGuardedResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = sealmux_policy::PolicyError;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::result::Result<Self::Response, Self::Error>>
                + Send,
        >,
    >;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: hyper_util::client::legacy::connect::dns::Name) -> Self::Future {
        let host = name.as_str().to_string();
        let allow = self.allow_loopback_for_tests;
        Box::pin(async move {
            sealmux_policy::resolve_ssrf_safe(&host, 0, allow)
                .await
                .map(Vec::into_iter)
        })
    }
}
