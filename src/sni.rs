//! Selección dinámica de certificado por SNI durante el handshake TLS.

use std::any::Any;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use log::{debug, info, warn};
use pingora::listeners::TlsAccept;
use pingora::protocols::tls::TlsRef;
use pingora::tls::ext;
use pingora::tls::pkey::{PKey, Private};
use pingora::tls::ssl::NameType;
use pingora::tls::x509::X509;

/// SNI negociado en el handshake; se guarda en el `SslDigest` de la conexión
/// para que la capa HTTP pueda enrutar por él.
#[derive(Debug, Clone)]
pub struct ConnectionSni(pub String);

struct CertKey {
    cert: X509,
    key: PKey<Private>,
}

/// Almacén de certificados indexado por hostname.
///
/// Carga todos los pares `<dominio>.crt` / `<dominio>.key` de un directorio.
/// El par `default.crt` / `default.key` se usa cuando el cliente no envía SNI
/// o el SNI no coincide con ningún dominio conocido.
pub struct SniCertStore {
    certs: HashMap<String, CertKey>,
    default: CertKey,
}

impl SniCertStore {
    pub fn load(dir: &Path) -> anyhow::Result<Self> {
        let mut certs = HashMap::new();
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("crt") {
                continue;
            }
            let Some(domain) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let key_path = path.with_extension("key");
            if !key_path.exists() {
                warn!("certificado {} sin clave {}, ignorado", path.display(), key_path.display());
                continue;
            }
            let cert = X509::from_pem(&fs::read(&path)?)?;
            let key = PKey::private_key_from_pem(&fs::read(&key_path)?)?;
            info!("certificado cargado para '{domain}'");
            certs.insert(domain.to_ascii_lowercase(), CertKey { cert, key });
        }
        let default = certs.remove("default").ok_or_else(|| {
            anyhow::anyhow!(
                "falta {}/default.crt|.key — ejecuta scripts/gen-certs.sh",
                dir.display()
            )
        })?;
        Ok(Self { certs, default })
    }

    fn select(&self, sni: Option<&str>) -> &CertKey {
        sni.map(str::to_ascii_lowercase)
            .and_then(|s| self.certs.get(&s))
            .unwrap_or(&self.default)
    }
}

#[async_trait]
impl TlsAccept for SniCertStore {
    /// Se ejecuta en mitad del handshake: elige certificado y clave según el
    /// SNI que envió el cliente.
    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        let sni = ssl.servername(NameType::HOST_NAME).map(str::to_string);
        debug!("handshake TLS con SNI = {sni:?}");
        let pair = self.select(sni.as_deref());
        if let Err(e) = ext::ssl_use_certificate(ssl, &pair.cert) {
            warn!("no se pudo fijar el certificado: {e}");
        }
        if let Err(e) = ext::ssl_use_private_key(ssl, &pair.key) {
            warn!("no se pudo fijar la clave privada: {e}");
        }
    }

    /// Tras el handshake, expone el SNI a la capa HTTP vía `SslDigest`.
    async fn handshake_complete_callback(
        &self,
        ssl: &TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        ssl.servername(NameType::HOST_NAME)
            .map(|sni| Arc::new(ConnectionSni(sni.to_string())) as Arc<dyn Any + Send + Sync>)
    }
}
