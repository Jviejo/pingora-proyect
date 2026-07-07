//! Reverse proxy L7/L4 HTTP con soporte SNI, construido sobre Pingora.
//!
//! - `:8088` — listener HTTP plano (h1 + h2c), enruta por cabecera Host.
//! - `:8443` — listener TLS con selección de certificado por SNI (h1 + h2),
//!   enruta por el SNI negociado.
//! - `:9443` — listener L4: TLS passthrough con enrutado por SNI.
//! - forwards TCP puros según configuración (Postgres, etc.).
//!
//! Los destinos (rutas L7/L4, pools, forwards, límites) viven en un YAML
//! con hot reload; los listeners y los nombres de pools se fijan al arranque.

mod config;
mod l4;
mod proxy;
mod routes;
mod sni;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use pingora::lb::{health_check::TcpHealthCheck, LoadBalancer};
use pingora::listeners::tls::TlsSettings;
use pingora::prelude::{background_service, Server};
use pingora::proxy::http_proxy_service;
use pingora::server::configuration::ServerConf;
use pingora::services::listening::Service;

use config::{CfgHandle, ConfigWatcher, ProxyConfig};
use l4::{L4SniProxy, TcpForward};
use proxy::SniProxy;
use routes::{pool_backends, Resolver};
use sni::SniCertStore;

const DEFAULT_HTTP_ADDR: &str = "0.0.0.0:8088";
const DEFAULT_HTTPS_ADDR: &str = "0.0.0.0:8443";
const DEFAULT_L4_ADDR: &str = "0.0.0.0:9443";
const DEFAULT_CERTS_DIR: &str = "certs";
const DEFAULT_CONFIG: &str = "proxy.yaml";
/// Frecuencia de los health checks TCP y de la re-lectura de miembros
/// de los pools desde la configuración.
const HEALTH_CHECK_FREQUENCY: Duration = Duration::from_secs(1);
const POOL_UPDATE_FREQUENCY: Duration = Duration::from_secs(2);

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let http_addr = env_or("PROXY_HTTP_ADDR", DEFAULT_HTTP_ADDR);
    let https_addr = env_or("PROXY_HTTPS_ADDR", DEFAULT_HTTPS_ADDR);
    let l4_addr = env_or("PROXY_L4_ADDR", DEFAULT_L4_ADDR);
    let certs_dir = env_or("PROXY_CERTS_DIR", DEFAULT_CERTS_DIR);
    let config_path = PathBuf::from(env_or("PROXY_CONFIG", DEFAULT_CONFIG));
    let threads: usize = env_or("PROXY_THREADS", "1").parse()?;

    // Configuración de destinos con hot reload.
    let initial = ProxyConfig::load(&config_path)?;
    let cfg: CfgHandle = Arc::new(ArcSwap::from_pointee(initial));
    log::info!("config de destinos: {}", config_path.display());

    let conf = ServerConf {
        threads,
        ..ServerConf::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();

    // Un LoadBalancer por pool definido al arranque. El discovery relee la
    // lista de backends del YAML cada POOL_UPDATE_FREQUENCY y el health
    // check TCP saca de rotación los backends caídos.
    let mut pools = HashMap::new();
    for name in cfg.load().pools.keys() {
        let mut lb: LoadBalancer<_> =
            LoadBalancer::from_backends(pool_backends(name, cfg.clone()));
        lb.set_health_check(TcpHealthCheck::new());
        lb.health_check_frequency = Some(HEALTH_CHECK_FREQUENCY);
        lb.update_frequency = Some(POOL_UPDATE_FREQUENCY);
        let bg = background_service(&format!("health check pool {name}"), lb);
        pools.insert(name.clone(), bg.task());
        server.add_service(bg);
        log::info!("pool '{name}' con health checks activos");
    }
    let resolver = Resolver::new(cfg.clone(), pools);

    // Watcher del fichero: recarga la config validada al detectar cambios.
    server.add_service(background_service(
        "config watcher",
        ConfigWatcher::new(config_path, cfg.clone()),
    ));

    let mut service = http_proxy_service(
        &server.configuration,
        SniProxy::new(resolver.clone()),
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
    let mut l4_service = Service::new(
        "l4 sni passthrough".to_string(),
        L4SniProxy::new(resolver.clone()),
    );
    l4_service.add_tcp(&l4_addr);
    server.add_service(l4_service);

    // Forwards TCP puros: listeners fijos al arranque, upstream en caliente.
    for listen in cfg.load().tcp_forwards.keys() {
        let mut fwd = Service::new(
            format!("tcp forward {listen}"),
            TcpForward::new(listen, resolver.clone()),
        );
        fwd.add_tcp(listen);
        server.add_service(fwd);
        log::info!("tcp forward escuchando en {listen}");
    }

    log::info!(
        "proxy escuchando en {http_addr} (http), {https_addr} (https+sni) y {l4_addr} (l4 passthrough), {threads} thread(s)"
    );
    server.run_forever();
}
