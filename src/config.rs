//! Configuración de destinos en YAML con hot reload.
//!
//! El fichero (`proxy.yaml` por defecto) define rutas L7, rutas L4,
//! forwards TCP, pools balanceados y límites. Un background service vigila
//! el mtime y recarga la configuración validada sin reiniciar el proceso.
//!
//! Qué se aplica en caliente y qué no:
//! - rutas L7/L4, upstream de cada forward, miembros de pools y límites → sí
//! - puertos de escucha (listeners) y *nombres* de pools nuevos → requieren
//!   reinicio (graceful con SIGQUIT), porque los servicios de Pingora se
//!   registran al arranque.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use log::{error, info, warn};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use serde::Deserialize;

/// Frecuencia con la que el watcher comprueba el mtime del fichero.
pub const WATCH_INTERVAL: Duration = Duration::from_secs(2);

/// Handle compartido a la configuración vigente.
pub type CfgHandle = Arc<ArcSwap<ProxyConfig>>;

/// Destino de una ruta L7.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    /// Upstream fijo `ip:puerto` (excluyente con `pool`).
    #[serde(default)]
    pub addr: Option<String>,
    /// Nombre de un pool balanceado definido en `pools` (excluyente con `addr`).
    #[serde(default)]
    pub pool: Option<String>,
    /// Conexión TLS hacia el upstream.
    #[serde(default)]
    pub tls: bool,
    /// SNI a presentar al upstream cuando `tls: true`.
    #[serde(default)]
    pub sni: String,
    /// HTTP/2 hacia el upstream (h2c si no hay TLS) — necesario para gRPC.
    #[serde(default)]
    pub h2: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct L7Config {
    #[serde(default)]
    pub routes: HashMap<String, RouteSpec>,
    pub default: RouteSpec,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct L4Config {
    /// SNI → upstream para el passthrough TLS.
    #[serde(default)]
    pub routes: HashMap<String, String>,
    pub default: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Peticiones por segundo permitidas por IP; 0 desactiva el límite.
    #[serde(default)]
    pub rate_per_ip: isize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    #[serde(default)]
    pub limits: Limits,
    /// Pools balanceados: nombre → lista de backends `ip:puerto`.
    #[serde(default)]
    pub pools: HashMap<String, Vec<String>>,
    pub l7: L7Config,
    pub l4: L4Config,
    /// Forwards TCP puros: dirección de escucha → upstream.
    #[serde(default)]
    pub tcp_forwards: HashMap<String, String>,
}

impl ProxyConfig {
    /// Carga y valida el fichero.
    pub fn load(path: &PathBuf) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("no se pudo leer {}: {e}", path.display()))?;
        let cfg: ProxyConfig = serde_yaml::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> anyhow::Result<()> {
        let mut specs: Vec<(&str, &RouteSpec)> = vec![("l7.default", &self.l7.default)];
        specs.extend(self.l7.routes.iter().map(|(k, v)| (k.as_str(), v)));
        for (name, spec) in specs {
            match (&spec.addr, &spec.pool) {
                (Some(_), Some(_)) => {
                    anyhow::bail!("ruta '{name}': 'addr' y 'pool' son excluyentes")
                }
                (None, None) => {
                    anyhow::bail!("ruta '{name}': falta 'addr' o 'pool'")
                }
                (None, Some(p)) if !self.pools.contains_key(p) => {
                    anyhow::bail!("ruta '{name}': el pool '{p}' no está definido en 'pools'")
                }
                _ => {}
            }
        }
        for (name, backends) in &self.pools {
            if backends.is_empty() {
                anyhow::bail!("pool '{name}': sin backends");
            }
        }
        Ok(())
    }
}

/// Background service: recarga la configuración cuando cambia el mtime.
pub struct ConfigWatcher {
    path: PathBuf,
    cfg: CfgHandle,
    /// Pools que existían al arrancar (los únicos con health checks activos).
    startup_pools: Vec<String>,
}

impl ConfigWatcher {
    pub fn new(path: PathBuf, cfg: CfgHandle) -> Self {
        let startup_pools = cfg.load().pools.keys().cloned().collect();
        Self {
            path,
            cfg,
            startup_pools,
        }
    }

    fn mtime(&self) -> Option<SystemTime> {
        std::fs::metadata(&self.path).and_then(|m| m.modified()).ok()
    }

    fn reload(&self) {
        match ProxyConfig::load(&self.path) {
            Ok(new) => {
                for pool in new.pools.keys() {
                    if !self.startup_pools.contains(pool) {
                        warn!(
                            "config: el pool '{pool}' es nuevo; sus health checks \
                             requieren reinicio (las rutas que lo usan fallarán)"
                        );
                    }
                }
                self.cfg.store(Arc::new(new));
                info!("config: {} recargado", self.path.display());
            }
            Err(e) => error!(
                "config: recarga de {} rechazada, se mantiene la anterior: {e}",
                self.path.display()
            ),
        }
    }
}

#[async_trait]
impl BackgroundService for ConfigWatcher {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut last = self.mtime();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(WATCH_INTERVAL) => {}
            }
            let current = self.mtime();
            if current != last {
                last = current;
                self.reload();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
pools:
  app: ["127.0.0.1:8081", "127.0.0.1:8082"]
l7:
  routes:
    app.local: { pool: app }
    grpc.local: { addr: "127.0.0.1:9091", h2: true }
  default: { addr: "127.0.0.1:8081" }
l4:
  routes:
    app.local: "127.0.0.1:9601"
  default: "127.0.0.1:9601"
tcp_forwards:
  0.0.0.0:6432: "127.0.0.1:5432"
"#;

    #[test]
    fn parsea_config_valida() {
        let cfg: ProxyConfig = serde_yaml::from_str(VALID).unwrap();
        cfg.validate().unwrap();
        assert!(cfg.l7.routes["grpc.local"].h2);
        assert_eq!(cfg.pools["app"].len(), 2);
    }

    #[test]
    fn rechaza_pool_inexistente() {
        let cfg: ProxyConfig = serde_yaml::from_str(
            "l7:\n  default: { pool: nadie }\nl4:\n  default: \"127.0.0.1:1\"",
        )
        .unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rechaza_addr_y_pool_a_la_vez() {
        let cfg: ProxyConfig = serde_yaml::from_str(
            "pools:\n  a: [\"127.0.0.1:1\"]\nl7:\n  default: { addr: \"127.0.0.1:1\", pool: a }\nl4:\n  default: \"127.0.0.1:1\"",
        )
        .unwrap();
        assert!(cfg.validate().is_err());
    }
}
