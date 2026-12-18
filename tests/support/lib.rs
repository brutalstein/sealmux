use std::net::SocketAddr;
use std::sync::{Arc, Once};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperServerBuilder;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

static CRYPTO_INIT: Once = Once::new();

/// Install `rustls` ring crypto provider once per test process.
pub fn init_rustls_ring() {
    CRYPTO_INIT.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Handle to a running local HTTPS mock server.
pub struct MockTlsServer {
    pub addr: SocketAddr,
    pub cert_der: CertificateDer<'static>,
    #[allow(dead_code)]
    pub cert_pem: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl MockTlsServer {
    /// Spawn a local TLS server on `127.0.0.1:0` handling incoming HTTP requests with `handler`.
    pub async fn spawn<F, Fut>(handler: F) -> anyhow::Result<Self>
    where
        F: Fn(Request<Bytes>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Response<Bytes>> + Send + 'static,
    {
        let handler = Arc::new(handler);
        Self::spawn_raw(move |tls_stream| {
            let handler = Arc::clone(&handler);
            async move {
                let io = TokioIo::new(tls_stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let handler = Arc::clone(&handler);
                    async move {
                        let (parts, body) = req.into_parts();
                        let bytes = body
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let resp = handler(Request::from_parts(parts, bytes)).await;
                        Ok::<_, std::convert::Infallible>(resp.map(Full::new))
                    }
                });
                let _ = HyperServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            }
        })
        .await
    }

    /// Spawn a local TLS server on `127.0.0.1:0` that hands each decrypted connection to
    /// `handler` (chunk timing, WebSockets, broken responses).
    pub async fn spawn_raw<F, Fut>(handler: F) -> anyhow::Result<Self>
    where
        F: Fn(TlsStream<TcpStream>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        init_rustls_ring();

        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params =
            CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "127.0.0.1");
        let cert = params.self_signed(&key_pair)?;
        let cert_pem = cert.pem();
        let cert_der = cert.der().clone();
        let priv_key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], priv_key)?;
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let handler = Arc::new(handler);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { continue; };
                        let acceptor = acceptor.clone();
                        let handler = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let Ok(tls_stream) = acceptor.accept(tcp).await else { return; };
                            handler(tls_stream).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            cert_der,
            cert_pem,
            shutdown_tx: Some(shutdown_tx),
        })
    }
}

impl Drop for MockTlsServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}
