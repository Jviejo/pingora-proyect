//! Resolución de destinos a partir de la configuración vigente (hot reload).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use async_trait::async_trait;
use pingora::lb::discovery::ServiceDiscovery;
use pingora::lb::selection::RoundRobin;
use pingora::lb::{Backend, Backends, LoadBalancer};
use pingora::Result;

use crate::config::CfgHandle;

/// Destino resuelto para una petición/conexión concreta.
pub enum Resolved {
    Single {
        addr: String,
        tls: bool,
        sni: String,
        h2: bool,
    },
    Pool {
        lb: Arc<LoadBalancer<RoundRobin>>,
        tls: bool,
        sni: String,
        h2: bool,
    },
}

/// Resuelve hostnames contra la configuración vigente. Los `LoadBalancer`
/// se crean al arranque (uno por pool) y su pertenencia se actualiza sola
/// vía discovery; el resto se lee de la config en cada resolución.
#[derive(Clone)]
pub struct Resolver {
    cfg: CfgHandle,
    pools: HashMap<String, Arc<LoadBalancer<RoundRobin>>>,
}

impl Resolver {
    pub fn new(cfg: CfgHandle, pools: HashMap<String, Arc<LoadBalancer<RoundRobin>>>) -> Self {
        Self { cfg, pools }
    }

    /// Ruta L7: hostname (SNI o Host, sin puerto) → destino.
    pub fn resolve_l7(&self, host: Option<&str>) -> Resolved {
        let cfg = self.cfg.load();
        let spec = host
            .map(strip_port)
            .and_then(|h| cfg.l7.routes.get(&h.to_ascii_lowercase()))
            .unwrap_or(&cfg.l7.default);

        if let Some(pool_name) = &spec.pool
            && let Some(lb) = self.pools.get(pool_name)
        {
            return Resolved::Pool {
                lb: lb.clone(),
                tls: spec.tls,
                sni: spec.sni.clone(),
                h2: spec.h2,
            };
        }
        Resolved::Single {
            // La validación garantiza addr o pool; un pool sin LB (añadido en
            // caliente) cae aquí con addr vacío y fallará con error claro.
            addr: spec.addr.clone().unwrap_or_default(),
            tls: spec.tls,
            sni: spec.sni.clone(),
            h2: spec.h2,
        }
    }

    /// Ruta L4 (passthrough): SNI → upstream.
    pub fn resolve_l4(&self, sni: Option<&str>) -> String {
        let cfg = self.cfg.load();
        sni.map(strip_port)
            .and_then(|h| cfg.l4.routes.get(&h.to_ascii_lowercase()))
            .unwrap_or(&cfg.l4.default)
            .clone()
    }

    /// Upstream vigente de un forward TCP, por su dirección de escucha.
    pub fn resolve_forward(&self, listen: &str) -> Option<String> {
        self.cfg.load().tcp_forwards.get(listen).cloned()
    }

    /// Límite de peticiones/segundo por IP vigente (0 = desactivado).
    pub fn rate_per_ip(&self) -> isize {
        self.cfg.load().limits.rate_per_ip
    }
}

/// Discovery de un pool respaldado por la configuración: cada
/// `update_frequency` el LoadBalancer relee la lista de backends del YAML.
pub struct ConfigPoolDiscovery {
    pool: String,
    cfg: CfgHandle,
}

impl ConfigPoolDiscovery {
    pub fn new(pool: &str, cfg: CfgHandle) -> Box<Self> {
        Box::new(Self {
            pool: pool.to_string(),
            cfg,
        })
    }
}

#[async_trait]
impl ServiceDiscovery for ConfigPoolDiscovery {
    async fn discover(&self) -> Result<(BTreeSet<Backend>, HashMap<u64, bool>)> {
        let cfg = self.cfg.load();
        let mut backends = BTreeSet::new();
        for addr in cfg.pools.get(&self.pool).into_iter().flatten() {
            backends.insert(Backend::new(addr)?);
        }
        Ok((backends, HashMap::new()))
    }
}

/// Crea el `Backends` de un pool a partir de la config.
pub fn pool_backends(pool: &str, cfg: CfgHandle) -> Backends {
    Backends::new(ConfigPoolDiscovery::new(pool, cfg))
}

/// Quita el puerto de un valor de cabecera Host (`app.local:8443` -> `app.local`).
fn strip_port(host: &str) -> &str {
    if let Some(end) = host.rfind(']') {
        // Literal IPv6: [::1]:8443
        return &host[..=end];
    }
    host.split(':').next().unwrap_or(host)
}
