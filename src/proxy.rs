//! Lógica del reverse proxy L7: enrutado por SNI/Host y cabeceras X-Forwarded-*.

use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use log::info;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::HttpPeer;
use pingora::protocols::ALPN;
use pingora::proxy::{ProxyHttp, Session};
use pingora::{Error, HTTPStatus, Result};
use pingora_limits::rate::Rate;

use crate::routes::{Resolved, Resolver};
use crate::sni::ConnectionSni;

pub struct SniProxy {
    resolver: Resolver,
}

/// Ventana deslizante compartida del rate limiter (1 segundo).
static RATE_LIMITER: LazyLock<Rate> = LazyLock::new(|| Rate::new(Duration::from_secs(1)));

impl SniProxy {
    pub fn new(resolver: Resolver) -> Self {
        Self { resolver }
    }
}

/// Estado por petición compartido entre fases del proxy.
pub struct RequestCtx {
    /// SNI de la conexión TLS, si la hay.
    sni: Option<String>,
    /// Upstream elegido, para el log de la petición.
    upstream: Option<String>,
}

/// SNI negociado en la conexión TLS de esta sesión, si existe.
fn session_sni(session: &Session) -> Option<String> {
    session
        .digest()
        .and_then(|d| d.ssl_digest.as_ref())
        .and_then(|ssl| ssl.extension.get::<ConnectionSni>())
        .map(|s| s.0.clone())
}

/// Hostname de la petición: URI absoluta (:authority en h2) o cabecera Host.
fn request_host(session: &Session) -> Option<String> {
    let req = session.req_header();
    if let Some(host) = req.uri.host() {
        return Some(host.to_string());
    }
    req.headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

#[async_trait]
impl ProxyHttp for SniProxy {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        RequestCtx {
            sni: None,
            upstream: None,
        }
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        // El SNI manda; si no hay TLS (listener HTTP plano) se enruta por Host.
        ctx.sni = session_sni(session);
        let host = ctx.sni.clone().or_else(|| request_host(session));

        // `h2` fuerza HTTP/2 hacia el upstream (h2c si no hay TLS) — gRPC lo requiere.
        let peer = match self.resolver.resolve_l7(host.as_deref()) {
            Resolved::Single { addr, tls, sni, h2 } => {
                if addr.is_empty() {
                    return Err(Error::explain(
                        HTTPStatus(502),
                        "ruta con pool sin health checks (añadido en caliente); requiere reinicio",
                    ));
                }
                ctx.upstream = Some(addr.clone());
                let mut peer = HttpPeer::new(&addr, tls, sni);
                if h2 {
                    peer.options.alpn = ALPN::H2;
                }
                peer
            }
            Resolved::Pool { lb, tls, sni, h2 } => {
                // Round-robin entre los backends que el health check da por sanos.
                let backend = lb.select(b"", 256).ok_or_else(|| {
                    Error::explain(HTTPStatus(502), "sin backends sanos en el pool")
                })?;
                ctx.upstream = Some(backend.addr.to_string());
                let mut peer = HttpPeer::new(backend, tls, sni);
                if h2 {
                    peer.options.alpn = ALPN::H2;
                }
                peer
            }
        };
        Ok(Box::new(peer))
    }

    /// Rate limiting por IP: ventana deslizante de 1 s; al superarla, 429.
    /// El límite se lee de la config vigente (hot reload).
    async fn request_filter(&self, session: &mut Session, _ctx: &mut Self::CTX) -> Result<bool> {
        let rate_limit_rps = self.resolver.rate_per_ip();
        if rate_limit_rps <= 0 {
            return Ok(false);
        }
        let Some(ip) = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(|a| a.ip().to_string())
        else {
            return Ok(false);
        };

        let current = RATE_LIMITER.observe(&ip, 1);
        if current > rate_limit_rps {
            let mut header = ResponseHeader::build(429, None)?;
            header.insert_header("X-Rate-Limit-Limit", rate_limit_rps.to_string())?;
            header.insert_header("Retry-After", "1")?;
            session.set_keepalive(None);
            session.write_response_header(Box::new(header), true).await?;
            return Ok(true);
        }
        Ok(false)
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        let client_ip = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(|a| a.ip().to_string());
        let proto = if session
            .digest()
            .is_some_and(|d| d.ssl_digest.is_some())
        {
            "https"
        } else {
            "http"
        };

        if let Some(ip) = client_ip {
            upstream_request.insert_header("X-Real-IP", &ip)?;
            upstream_request.insert_header("X-Forwarded-For", &ip)?;
        }
        upstream_request.insert_header("X-Forwarded-Proto", proto)?;
        Ok(())
    }

    async fn logging(
        &self,
        session: &mut Session,
        error: Option<&pingora::Error>,
        ctx: &mut Self::CTX,
    ) {
        let status = session
            .response_written()
            .map_or(0, |resp| resp.status.as_u16());
        info!(
            "{} sni={} upstream={} status={}{}",
            session.request_summary(),
            ctx.sni.as_deref().unwrap_or("-"),
            ctx.upstream.as_deref().unwrap_or("-"),
            status,
            error.map(|e| format!(" error={e}")).unwrap_or_default(),
        );
    }
}
