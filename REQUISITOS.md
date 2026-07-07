# Práctica: Reverse Proxy L7/L4 con Pingora — Lista de requisitos

Especificación para implementar desde cero un reverse proxy en Rust sobre
[Pingora](https://github.com/cloudflare/pingora) (Cloudflare) equivalente al
de este repositorio.

## 1. Conocimientos previos

- Rust intermedio: ownership, traits, `async/await`, `Arc`, manejo de errores con `Result`.
- HTTP/1.1 y HTTP/2: cabeceras, `Host`/`:authority`, upgrade, trailers, ALPN.
- TLS: handshake, certificados, SNI, diferencia entre terminar TLS y hacer passthrough.
- Conceptos de red: TCP, capas L4 vs L7, qué hace un reverse proxy.
- Línea de comandos: `curl`, `openssl`, procesos en background.

## 2. Entorno y herramientas

| Herramienta | Uso |
|---|---|
| Rust estable (edition 2021+) | compilar el proxy |
| OpenSSL + CMake (`brew install openssl@3 cmake`) | dependencias nativas de Pingora |
| Node.js | backends de prueba (HTTP, WebSocket, TLS) |
| `wrk` | pruebas de rendimiento |
| `protoc` | práctica de gRPC (tonic) |
| Docker | Postgres para el forward TCP |

Dependencias Rust: `pingora` (features `proxy`, `openssl`, `lb`),
`pingora-limits`, `tokio` (`net`, `io-util`, `time`), `async-trait`, `log`,
`env_logger`, `anyhow`.

## 3. Requisitos funcionales

### RF-1 · Proxy L7 HTTP (básico)
1. Listener TCP en un puerto configurable que acepte HTTP/1.1.
2. Implementar el trait `ProxyHttp`: en `upstream_peer`, elegir el backend
   según el hostname de la petición (cabecera `Host` en h1, `:authority` en h2),
   ignorando el puerto y sin distinguir mayúsculas.
3. Tabla de rutas hostname → upstream con **ruta por defecto** para hosts
   desconocidos.
4. Añadir hacia el upstream: `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`.
5. Log por petición: método, path, host, upstream elegido y status.

### RF-2 · HTTPS con selección de certificado por SNI
1. Listener TLS que soporte HTTP/1.1 y HTTP/2 vía ALPN.
2. Implementar el trait `TlsAccept`: en `certificate_callback`, leer el SNI
   del ClientHello y fijar el certificado/clave del dominio
   (`ssl_use_certificate` / `ssl_use_private_key`).
3. Certificado **default** para clientes sin SNI o con SNI desconocido.
4. Cargar los certificados de un directorio (`<dominio>.crt/.key`) al arrancar.
5. Propagar el SNI a la capa HTTP (extensión del `SslDigest` vía
   `handshake_complete_callback`) y **enrutar por SNI** con prioridad sobre `Host`.
6. Script que genere una CA de desarrollo y certificados por dominio firmados
   por ella (los clientes confían solo en la CA). Ojo: un cert con `CA:TRUE`
   no puede usarse como cert de servidor (rustls lo rechaza).

### RF-3 · WebSockets
1. Las peticiones con `Upgrade: websocket` deben atravesar el proxy: reenviar
   el handshake, devolver el `101` y mantener el túnel bidireccional hasta que
   una parte cierre. (Pingora lo trae de serie — el requisito es **demostrarlo**.)
2. Debe funcionar en ambos listeners: `ws://` (HTTP) y `wss://` (TLS+SNI).
3. Backend de eco WebSocket propio (sin librerías) para la prueba: handshake
   `Sec-WebSocket-Accept` + parseo básico de frames.

### RF-4 · Proxy L4: TLS passthrough con enrutado por SNI
1. Listener TCP crudo (trait `ServerApp`) que **no** termine TLS.
2. Prelectura del ClientHello: parsear el registro TLS y extraer el
   `server_name` (RFC 6066) directamente de los bytes. Con tests unitarios.
3. Enrutar por SNI y tunelar los bytes (`copy_bidirectional`), reenviando
   primero lo ya leído. El certificado que ve el cliente es el del backend.
4. Tráfico no-TLS o sin SNI → ruta por defecto (proxy TCP genérico).
5. Timeout de prelectura para clientes que no envían nada.

### RF-5 · Forwards TCP (bases de datos)
1. Túnel TCP puro hacia un upstream fijo, sin inspección ni espera.
2. Configurable por variable de entorno: lista `listen=upstream` separada por comas.
3. Demostrar acceso a un Postgres en Docker a través del proxy con `psql`
   (autenticación y consultas completas).
4. Explicar por qué Postgres no puede enrutarse por SNI (TLS estilo STARTTLS).

### RF-6 · gRPC
1. Soportar gRPC de extremo a extremo: cliente → proxy por TLS+ALPN h2
   (o h2c en el listener plano) → backend h2c.
2. Marcar rutas como h2c (`ALPN::H2` en las opciones del `HttpPeer`).
3. Activar h2c en el listener HTTP plano (`HttpServerOptions { h2c: true }`).
4. Demostrarlo con un servicio gRPC real (p. ej. greeter con tonic): llamada
   directa y llamada a través del proxy con SNI.

### RF-7 · Balanceo de carga con health checks
1. Pool de backends con `pingora-load-balancing`: selección round-robin.
2. Health check TCP periódico (~1 s) como background service.
3. Un backend caído sale de la rotación sin que el cliente vea errores;
   al recuperarse vuelve a entrar automáticamente.
4. Si no hay backends sanos, responder `502`.

### RF-8 · Rate limiting por IP
1. Límite de peticiones/segundo por IP cliente con `pingora-limits`
   (ventana deslizante), configurable por variable de entorno (0 = off).
2. Al superarlo: `429` con `Retry-After` y `X-Rate-Limit-Limit`, cerrando
   la conexión y **sin** tocar el backend.

### RF-9 · Configuración y operación
1. Puertos, ruta de certificados y fichero de destinos por variables de
   entorno con defaults razonables.
2. Número de threads configurable (Pingora usa 1 por defecto).
3. Nivel de log con `RUST_LOG`.

### RF-10 · Destinos en YAML con hot reload
1. Todos los destinos en un fichero YAML: rutas L7 (con `addr`/`pool`,
   `tls`, `sni`, `h2`), rutas L4, pools, forwards TCP y límites.
2. Validación al cargar: `addr`/`pool` excluyentes, pools referenciados
   existentes, pools no vacíos. Un YAML inválido en la recarga se **rechaza**
   manteniendo la configuración anterior (y se loguea el motivo).
3. Watcher en background (mtime) que aplica los cambios en segundos sin
   reiniciar ni cortar conexiones.
4. La pertenencia a los pools se actualiza vía `ServiceDiscovery` +
   `update_frequency` del LoadBalancer (los health checks se conservan).
5. Documentar qué se aplica en caliente (rutas, backends, límites, upstream
   de forwards) y qué requiere reinicio graceful (listeners, pools nuevos).

## 4. Requisitos no funcionales

- `cargo build --release` sin warnings; `cargo clippy` limpio; `cargo test` en verde.
- Código organizado por módulos: rutas, proxy L7, TLS/SNI, L4.
- Sin valores mágicos: constantes o variables de entorno.
- Claves privadas fuera de git (`certs/` en `.gitignore`).
- Pruebas de rendimiento con `wrk` documentadas: baseline vs proxy HTTP vs
  HTTPS keepalive vs handshakes sin keepalive, y escalado 1 vs N threads.

## 5. Pruebas de aceptación

Cada una debe pasar y quedar documentada:

```bash
# A1 — enrutado por Host y fallback
curl -H "Host: app.local" http://127.0.0.1:8088/          # backend de app
curl -H "Host: desconocido" http://127.0.0.1:8088/        # ruta default

# A2 — certificado por SNI (tres respuestas distintas)
openssl s_client -connect 127.0.0.1:8443 -servername app.local </dev/null | grep subject=
openssl s_client -connect 127.0.0.1:8443 -servername api.local </dev/null | grep subject=
openssl s_client -connect 127.0.0.1:8443 -noservername   </dev/null | grep subject=

# A3 — HTTPS extremo a extremo con la CA de desarrollo y HTTP/2
curl --resolve app.local:8443:127.0.0.1 --cacert certs/ca.crt https://app.local:8443/ -w "%{http_version}\n"

# A4 — WebSocket: 101 + eco por ws:// y wss://

# A5 — L4 passthrough: el certificado lo sirve el backend, no el proxy
openssl s_client -connect 127.0.0.1:9443 -servername api.local </dev/null | grep subject=

# A6 — Postgres a través del proxy
psql -h 127.0.0.1 -p 6432 -U <usuario> -d <base_de_datos> -c "select 1;"

# A7 — gRPC a través del proxy (TLS+SNI) responde correctamente

# A8 — balanceo: respuestas alternadas; matar un backend → cero errores;
#      revivirlo → vuelve a la rotación

# A9 — rate limit 5 rps: ráfaga de 20 → cinco 200 y quince 429 con Retry-After
```

## 6. Entregables

1. Repositorio con el código, `README.md` (arquitectura, configuración, uso)
   y scripts de apoyo (certificados, backends de prueba).
2. `BENCHMARKS.md` con los resultados de rendimiento y cómo reproducirlos.
3. Demostración en vivo de las pruebas de aceptación.

## 7. Extensiones opcionales (nota extra)

- Caché HTTP con `pingora-cache`.
- mTLS: exigir certificado de cliente en el listener.
- Canary: enviar un % del tráfico a otra versión del backend.
- Métricas Prometheus con el servicio integrado de Pingora.
- Recarga en caliente de rutas/certificados con un background service.
- Sticky sessions con hashing consistente (ketama).
