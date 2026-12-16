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

    let mut http_connector = HttpConnector::new();
    http_connector.enforce_http(false);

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
        .with_http_handler(handler)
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
