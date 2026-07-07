//! Proxy L4 (TCP) con enrutado por SNI sin terminar TLS (passthrough).
//!
//! Lee el ClientHello del cliente, extrae el SNI de la extensión server_name
//! y tunela los bytes tal cual al backend elegido: el TLS se negocia
//! extremo a extremo entre cliente y backend. Si el tráfico no es TLS (o no
//! trae SNI) se reenvía a la ruta por defecto, comportándose como un proxy
//! TCP genérico.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use log::{debug, info, warn};
use pingora::apps::ServerApp;
use pingora::protocols::Stream;
use pingora::server::ShutdownWatch;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::routes::Resolver;

/// Tiempo máximo esperando el ClientHello antes de tratar el tráfico como TCP opaco.
const PREREAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Tamaño máximo aceptado del registro TLS del ClientHello.
const MAX_CLIENT_HELLO: usize = 16 * 1024;

pub struct L4SniProxy {
    resolver: Resolver,
}

impl L4SniProxy {
    pub fn new(resolver: Resolver) -> Self {
        Self { resolver }
    }
}

#[async_trait]
impl ServerApp for L4SniProxy {
    async fn process_new(
        self: &Arc<Self>,
        mut session: Stream,
        _shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        // Prelectura del ClientHello sin consumirlo para el backend: todo lo
        // leído se guarda en `buf` y se reenvía antes de abrir el túnel.
        let mut buf = Vec::with_capacity(4096);
        let sni = match tokio::time::timeout(
            PREREAD_TIMEOUT,
            read_client_hello_sni(&mut session, &mut buf),
        )
        .await
        {
            Ok(Ok(sni)) => sni,
            Ok(Err(e)) => {
                debug!("l4: conexión cerrada durante la prelectura: {e}");
                return None;
            }
            Err(_) => None, // timeout: tráfico no-TLS o cliente que espera al servidor
        };

        let addr = self.resolver.resolve_l4(sni.as_deref());
        let mut upstream = match TcpStream::connect(&addr).await {
            Ok(s) => s,
            Err(e) => {
                warn!("l4: no se pudo conectar a {addr}: {e}");
                return None;
            }
        };

        if !buf.is_empty()
            && let Err(e) = upstream.write_all(&buf).await
        {
            warn!("l4: error reenviando el ClientHello a {addr}: {e}");
            return None;
        }

        match tokio::io::copy_bidirectional(&mut session, &mut upstream).await {
            Ok((rx, tx)) => info!(
                "l4: sni={} upstream={addr} bytes_cliente={} bytes_backend={}",
                sni.as_deref().unwrap_or("-"),
                rx + buf.len() as u64,
                tx,
            ),
            Err(e) => debug!("l4: túnel cerrado con error: {e}"),
        }
        None
    }
}

/// Forward TCP puro, sin inspeccionar el tráfico.
///
/// Pensado para protocolos que no empiezan con TLS (Postgres, MySQL, Redis,
/// SMTP...): no hay prelectura ni espera, la conexión se tunela tal cual.
/// El upstream se relee de la configuración en cada conexión (hot reload);
/// la dirección de escucha es fija desde el arranque.
pub struct TcpForward {
    listen: String,
    resolver: Resolver,
}

impl TcpForward {
    pub fn new(listen: &str, resolver: Resolver) -> Self {
        Self {
            listen: listen.to_string(),
            resolver,
        }
    }
}

#[async_trait]
impl ServerApp for TcpForward {
    async fn process_new(
        self: &Arc<Self>,
        mut session: Stream,
        _shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        let Some(addr) = self.resolver.resolve_forward(&self.listen) else {
            warn!(
                "tcp-forward: {} eliminado de la config, conexión rechazada",
                self.listen
            );
            return None;
        };
        let mut upstream = match TcpStream::connect(&addr).await {
            Ok(s) => s,
            Err(e) => {
                warn!("tcp-forward: no se pudo conectar a {addr}: {e}");
                return None;
            }
        };
        match tokio::io::copy_bidirectional(&mut session, &mut upstream).await {
            Ok((rx, tx)) => info!(
                "tcp-forward: upstream={addr} bytes_cliente={rx} bytes_backend={tx}"
            ),
            Err(e) => debug!("tcp-forward: túnel cerrado con error: {e}"),
        }
        None
    }
}

/// Lee el registro TLS del ClientHello acumulándolo en `buf` y devuelve el
/// SNI si existe. Devuelve `Ok(None)` en cuanto detecta que no es TLS.
async fn read_client_hello_sni(
    stream: &mut Stream,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<String>> {
    // Cabecera del registro TLS: tipo(1) + versión(2) + longitud(2).
    while buf.len() < 5 {
        if read_some(stream, buf).await? == 0 {
            return Ok(None);
        }
        if !buf.is_empty() && buf[0] != 0x16 {
            return Ok(None); // no es un handshake TLS
        }
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if 5 + record_len > MAX_CLIENT_HELLO {
        return Ok(None);
    }
    while buf.len() < 5 + record_len {
        if read_some(stream, buf).await? == 0 {
            return Ok(None);
        }
    }
    Ok(parse_client_hello_sni(&buf[5..5 + record_len]))
}

async fn read_some(stream: &mut Stream, buf: &mut Vec<u8>) -> std::io::Result<usize> {
    let mut chunk = [0u8; 4096];
    let n = stream.read(&mut chunk).await?;
    buf.extend_from_slice(&chunk[..n]);
    Ok(n)
}

/// Extrae el server_name (RFC 6066) del cuerpo de un handshake ClientHello.
fn parse_client_hello_sni(hs: &[u8]) -> Option<String> {
    // Handshake: tipo(1)=0x01 + longitud(3) + cuerpo.
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let body = &hs[4..];
    // Cuerpo: versión(2) + random(32) + session_id + cipher_suites + compression + extensiones.
    let mut pos = 2 + 32;
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;
    let ciphers_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2 + ciphers_len;
    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_total = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2;
    let mut ext = body.get(pos..pos + ext_total)?;

    // Extensiones: tipo(2) + longitud(2) + datos. server_name es el tipo 0.
    while ext.len() >= 4 {
        let ext_type = u16::from_be_bytes([ext[0], ext[1]]);
        let ext_len = u16::from_be_bytes([ext[2], ext[3]]) as usize;
        let data = ext.get(4..4 + ext_len)?;
        if ext_type == 0 {
            // server_name_list: longitud(2) + tipo(1)=0 (host_name) + longitud(2) + nombre.
            let name_len = u16::from_be_bytes([*data.get(3)?, *data.get(4)?]) as usize;
            let name = data.get(5..5 + name_len)?;
            return String::from_utf8(name.to_vec()).ok();
        }
        ext = &ext[4 + ext_len..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ClientHello mínimo con SNI "app.local".
    fn hello_with_sni(name: &str) -> Vec<u8> {
        let n = name.as_bytes();
        let sni_ext: Vec<u8> = [
            &[0u8, 0][..],                                // tipo server_name
            &((n.len() + 5) as u16).to_be_bytes(),        // longitud extensión
            &((n.len() + 3) as u16).to_be_bytes(),        // longitud lista
            &[0][..],                                     // host_name
            &(n.len() as u16).to_be_bytes(),
            n,
        ]
        .concat();
        let mut body = vec![0x03, 0x03];                  // versión
        body.extend_from_slice(&[0u8; 32]);               // random
        body.push(0);                                     // session_id vacío
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);      // 1 cipher suite
        body.extend_from_slice(&[1, 0]);                  // compresión null
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);
        let mut hs = vec![0x01, 0, 0, body.len() as u8];  // ClientHello + longitud
        hs.extend_from_slice(&body);
        hs
    }

    #[test]
    fn extrae_sni() {
        assert_eq!(
            parse_client_hello_sni(&hello_with_sni("app.local")),
            Some("app.local".to_string())
        );
    }

    #[test]
    fn sin_extensiones_devuelve_none() {
        assert_eq!(parse_client_hello_sni(&[0x01, 0, 0, 2, 0x03, 0x03]), None);
    }

    #[test]
    fn no_handshake_devuelve_none() {
        assert_eq!(parse_client_hello_sni(&[0x02, 0, 0, 0]), None);
    }
}
