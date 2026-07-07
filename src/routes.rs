//! Tabla de enrutado L7: hostname (SNI / Host) -> upstream o pool balanceado.

use std::collections::HashMap;
use std::sync::Arc;

use pingora::lb::selection::RoundRobin;
use pingora::lb::LoadBalancer;

/// Destino al que se reenvía una petición.
#[derive(Debug, Clone)]
pub struct Upstream {
    /// Dirección `ip:puerto` del backend.
    pub addr: String,
    /// `true` si la conexión al backend va sobre TLS.
    pub tls: bool,
    /// SNI a presentar al backend cuando `tls == true`.
    pub sni: String,
    /// `true` si el backend habla HTTP/2 en claro (h2c) — necesario para gRPC.
    pub h2: bool,
}

impl Upstream {
    pub fn plain(addr: &str) -> Self {
        Self {
            addr: addr.to_string(),
            tls: false,
            sni: String::new(),
            h2: false,
        }
    }

    /// Backend HTTP/2 en claro (h2c), p. ej. un servidor gRPC.
    pub fn h2c(addr: &str) -> Self {
        Self {
            h2: true,
            ..Self::plain(addr)
        }
    }
}

/// Destino de una ruta: un upstream fijo o un pool balanceado (round-robin
/// con health checks activos, gestionados por un background service).
pub enum Target {
    Single(Upstream),
    Pool {
        lb: Arc<LoadBalancer<RoundRobin>>,
        /// Opciones de conexión compartidas por todos los backends del pool.
        tls: bool,
        sni: String,
        h2: bool,
    },
}

impl Target {
    pub fn pool(lb: Arc<LoadBalancer<RoundRobin>>) -> Self {
        Self::Pool {
            lb,
            tls: false,
            sni: String::new(),
            h2: false,
        }
    }
}

/// Router por hostname con ruta por defecto.
pub struct Router {
    routes: HashMap<String, Target>,
    default: Target,
}

impl Router {
    pub fn new(routes: HashMap<String, Target>, default: Target) -> Self {
        Self { routes, default }
    }

    /// Tabla de ejemplo. `app_pool` balancea `app.local` entre varios
    /// backends con health checks; el resto son upstreams fijos.
    pub fn demo(app_pool: Arc<LoadBalancer<RoundRobin>>) -> Self {
        let mut routes = HashMap::new();
        routes.insert("app.local".to_string(), Target::pool(app_pool));
        routes.insert(
            "api.local".to_string(),
            Target::Single(Upstream::plain("127.0.0.1:8082")),
        );
        routes.insert(
            "ws.local".to_string(),
            Target::Single(Upstream::plain("127.0.0.1:8084")),
        );
        routes.insert(
            "grpc.local".to_string(),
            Target::Single(Upstream::h2c("127.0.0.1:9091")),
        );
        Self::new(routes, Target::Single(Upstream::plain("127.0.0.1:8081")))
    }

    /// Tabla de ejemplo para el proxy L4 (TLS passthrough): los backends
    /// hablan TLS directamente con el cliente, el proxy no descifra nada.
    pub fn l4_demo() -> Self {
        let mut routes = HashMap::new();
        routes.insert(
            "app.local".to_string(),
            Target::Single(Upstream::plain("127.0.0.1:9601")),
        );
        routes.insert(
            "api.local".to_string(),
            Target::Single(Upstream::plain("127.0.0.1:9602")),
        );
        Self::new(routes, Target::Single(Upstream::plain("127.0.0.1:9601")))
    }

    /// Resuelve un hostname (sin puerto) a su destino; `None` o hostname
    /// desconocido caen en la ruta por defecto.
    pub fn resolve(&self, host: Option<&str>) -> &Target {
        host.map(strip_port)
            .and_then(|h| self.routes.get(&h.to_ascii_lowercase()))
            .unwrap_or(&self.default)
    }
}

/// Quita el puerto de un valor de cabecera Host (`app.local:8443` -> `app.local`).
fn strip_port(host: &str) -> &str {
    if let Some(end) = host.rfind(']') {
        // Literal IPv6: [::1]:8443
        return &host[..=end];
    }
    host.split(':').next().unwrap_or(host)
}
