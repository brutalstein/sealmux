//! `sealmux-proxy`: Local HTTP/HTTPS MITM egress proxy (`hudsucker` + `rcgen` Root CA),
//! Domain-Lock placeholder injection, multi-encoding response DLP scrubbing, and `sealmux run`.

pub mod ca;
pub mod error;
pub mod handler;
pub mod runner;
pub mod server;

pub use ca::{CaMaterial, SealMuxCaAuthority, ensure_root_ca};
pub use error::{ProxyError, Result};
pub use handler::{
    BodyCollectError, MAX_BODY_BYTES, ProxyState, SealMuxProxyHandler, collect_body_limited,
};
pub use runner::{RunEnvMapping, run_wrapped_command};
pub use server::{ProxyServerHandle, spawn_proxy_server};
