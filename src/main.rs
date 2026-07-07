//! Reverse proxy L7 HTTP/HTTPS con soporte SNI, construido sobre Pingora.
//!
//! - `:8080` — listener HTTP plano, enruta por cabecera Host.
//! - `:8443` — listener TLS con selección de certificado por SNI (h1 + h2),
//!   enruta por el SNI negociado.

mod l4;
mod proxy;
mod routes;
mod sni;

use std::path::Path;

use std::time::Duration;

use pingora::lb::{health_check::TcpHealthCheck, LoadBalancer};
use pingora::listeners::tls::TlsSettings;
use pingora::prelude::{background_service, Server};
use pingora::proxy::http_proxy_service;
use pingora::server::configuration::ServerConf;
use pingora::services::listening::Service;

use l4::{L4SniProxy, TcpForward};
use proxy::SniProxy;
use routes::Router;
use sni::SniCertStore;

const DEFAULT_HTTP_ADDR: &str = "0.0.0.0:8088";
const DEFAULT_HTTPS_ADDR: &str = "0.0.0.0:8443";
const DEFAULT_L4_ADDR: &str = "0.0.0.0:9443";
/// Forwards TCP puros `listen=upstream`, separados por comas.
/// Por defecto expone el Postgres local en :6432 (convención pgbouncer).
const DEFAULT_TCP_FORWARDS: &str = "0.0.0.0:6432=127.0.0.1:5432";
/// Backends del pool balanceado de `app.local`, separados por comas.
const DEFAULT_APP_POOL: &str = "127.0.0.1:8081,127.0.0.1:8082";
/// Peticiones por segundo permitidas por IP; 0 desactiva el rate limiting.
const DEFAULT_RATE_LIMIT_RPS: &str = "0";
/// Frecuencia de los health checks TCP del pool.
const HEALTH_CHECK_FREQUENCY: Duration = Duration::from_secs(1);
const DEFAULT_CERTS_DIR: &str = "certs";

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let http_addr = env_or("PROXY_HTTP_ADDR", DEFAULT_HTTP_ADDR);
    let https_addr = env_or("PROXY_HTTPS_ADDR", DEFAULT_HTTPS_ADDR);
    let certs_dir = env_or("PROXY_CERTS_DIR", DEFAULT_CERTS_DIR);
    let threads: usize = env_or("PROXY_THREADS", "1").parse()?;

    let conf = ServerConf {
        threads,
        ..ServerConf::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();

    // Pool balanceado (round-robin) para app.local con health checks TCP:
    // un backend caído sale de la rotación en ~1 s y vuelve al recuperarse.
    let pool_addrs = env_or("PROXY_APP_POOL", DEFAULT_APP_POOL);
    let mut pool: LoadBalancer<_> = LoadBalancer::try_from_iter(pool_addrs.split(','))?;
    pool.set_health_check(TcpHealthCheck::new());
    pool.health_check_frequency = Some(HEALTH_CHECK_FREQUENCY);
    let health_check = background_service("health check app.local", pool);
    let app_pool = health_check.task();
    server.add_service(health_check);
    log::info!("pool app.local balanceado entre [{pool_addrs}]");

    let rate_limit_rps: isize = env_or("PROXY_RATE_LIMIT_RPS", DEFAULT_RATE_LIMIT_RPS).parse()?;
    if rate_limit_rps > 0 {
        log::info!("rate limit activo: {rate_limit_rps} req/s por IP");
    }

    let mut service = http_proxy_service(
        &server.configuration,
        SniProxy::new(Router::demo(app_pool), rate_limit_rps),
    );

    // Listener HTTP plano, con h2c (HTTP/2 en claro) además de HTTP/1.1.
    if let Some(proxy) = service.app_logic_mut() {
        let mut opts = pingora::apps::HttpServerOptions::default();
        opts.h2c = true;
        proxy.server_options = Some(opts);
    }
    service.add_tcp(&http_addr);

    // Listener HTTPS: el certificado se resuelve por SNI en cada handshake.
    let cert_store = SniCertStore::load(Path::new(&certs_dir))?;
    let mut tls = TlsSettings::with_callbacks(Box::new(cert_store))?;
    tls.enable_h2();
    service.add_tls_with_settings(&https_addr, None, tls);

    server.add_service(service);

    // Proxy L4: TLS passthrough con enrutado por SNI (no termina TLS).
    let l4_addr = env_or("PROXY_L4_ADDR", DEFAULT_L4_ADDR);
    let mut l4_service = Service::new(
        "l4 sni passthrough".to_string(),
        L4SniProxy::new(Router::l4_demo()),
    );
    l4_service.add_tcp(&l4_addr);
    server.add_service(l4_service);

    // Forwards TCP puros (bases de datos y otros protocolos no-TLS-directo).
    let forwards = env_or("PROXY_TCP_FORWARDS", DEFAULT_TCP_FORWARDS);
    for spec in forwards.split(',').filter(|s| !s.trim().is_empty()) {
        let (listen, upstream) = spec
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("forward inválido '{spec}', formato listen=upstream"))?;
        let mut fwd = Service::new(
            format!("tcp forward {listen} -> {upstream}"),
            TcpForward::new(upstream.trim()),
        );
        fwd.add_tcp(listen.trim());
        server.add_service(fwd);
        log::info!("tcp forward {listen} -> {upstream}");
    }

    log::info!(
        "proxy escuchando en {http_addr} (http), {https_addr} (https+sni) y {l4_addr} (l4 passthrough), {threads} thread(s)"
    );
    server.run_forever();
}
