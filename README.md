# Reverse Proxy L7 HTTP con SNI — Pingora

Reverse proxy L7 construido con [Pingora](https://github.com/cloudflare/pingora) (0.8) de Cloudflare:

- **Listener HTTP** (`:8088`) — enruta por cabecera `Host`.
- **Listener HTTPS** (`:8443`) — TLS con **selección dinámica de certificado por SNI** y enrutado por el SNI negociado. HTTP/1.1 y HTTP/2 (ALPN).
- **WebSockets** (`ws://` y `wss://`) — el upgrade HTTP/1.1 se reenvía y la conexión queda como túnel bidireccional hasta que una de las partes cierra.
- **Listener L4** (`:9443`) — proxy TCP con **TLS passthrough**: lee el SNI del ClientHello sin descifrar nada y tunela los bytes al backend, que es quien termina TLS. Tráfico no-TLS va a la ruta por defecto (proxy TCP genérico).
- **Forwards TCP** (`:6432` → Postgres por defecto) — túneles TCP puros para protocolos que no empiezan con TLS: Postgres, MySQL, Redis, SMTP...
- **gRPC** — h2 de extremo a extremo: el cliente entra por `:8443` (TLS+ALPN) o por `:8088` (h2c), y las rutas con `Upstream::h2c()` hablan HTTP/2 en claro con el backend (trailers incluidos). Ruta de demo: `grpc.local` → `127.0.0.1:9091`.
- **Balanceo con health checks** — las rutas con `pool:` reparten en round-robin entre varios backends; un health check TCP cada segundo saca de la rotación los backends caídos y los devuelve al recuperarse, sin errores visibles para el cliente.
- **Rate limiting por IP** — ventana deslizante de 1 s (`pingora-limits`); al superar `limits.rate_per_ip` responde `429` con `Retry-After` sin tocar el backend. `0` lo desactiva.
- **Configuración YAML con hot reload** — todos los destinos (rutas L7/L4, pools, forwards, límites) viven en `proxy.yaml` y se recargan en ~2 s sin reiniciar; una configuración inválida se rechaza y se mantiene la anterior.
- Añade `X-Real-IP`, `X-Forwarded-For` y `X-Forwarded-Proto` hacia el upstream.
- Log por petición con método, host, SNI, upstream y status.

## Estructura

| Fichero | Responsabilidad |
|---|---|
| `src/main.rs` | Bootstrap del servidor y listeners |
| `src/config.rs` | Esquema del YAML, validación y watcher de hot reload |
| `src/routes.rs` | `Resolver`: destinos desde la config vigente + discovery de pools |
| `src/sni.rs` | `TlsAccept`: certificado por SNI + propagación del SNI al `SslDigest` |
| `src/proxy.rs` | `ProxyHttp`: elección de upstream, cabeceras, logging |
| `src/l4.rs` | `ServerApp`: proxy L4, parseo del SNI del ClientHello y túnel TCP |
| `scripts/gen-certs.sh` | Certificados autofirmados de desarrollo |

## Requisitos

- Rust (edition 2024)
- OpenSSL y CMake (macOS: `brew install openssl@3 cmake`)

## Uso

```bash
# 1. Certificados de desarrollo (app.local, api.local y default)
./scripts/gen-certs.sh

# 2. Backends de prueba
python3 -m http.server 8081 &   # app.local
python3 -m http.server 8082 &   # api.local

# 3. Proxy
RUST_LOG=info cargo run
```

### Probar

```bash
# HTTP — enrutado por Host
curl -H "Host: app.local" http://127.0.0.1:8088/
curl -H "Host: api.local" http://127.0.0.1:8088/

# HTTPS — enrutado por SNI, certificado correcto por dominio
curl --resolve app.local:8443:127.0.0.1 --cacert certs/app.local.crt https://app.local:8443/
curl --resolve api.local:8443:127.0.0.1 --cacert certs/api.local.crt https://api.local:8443/

# Ver qué certificado se sirve según el SNI
openssl s_client -connect 127.0.0.1:8443 -servername api.local </dev/null | grep subject=
openssl s_client -connect 127.0.0.1:8443 -noservername   </dev/null | grep subject=   # → default
```

## Configuración

**Destinos** — en `proxy.yaml` (o `PROXY_CONFIG`), **con hot reload**: los
cambios se aplican en ~2 s sin reiniciar y sin cortar conexiones. Si la
recarga no valida, se mantiene la configuración anterior y se loguea el error.

```yaml
limits:
  rate_per_ip: 0            # req/s por IP; 0 = desactivado

pools:                      # balanceo round-robin + health check TCP (1 s)
  app: [127.0.0.1:8081, 127.0.0.1:8082]

l7:                         # rutas de :8088 (Host) y :8443 (SNI)
  routes:
    app.local:  { pool: app }
    api.local:  { addr: 127.0.0.1:8082 }
    grpc.local: { addr: 127.0.0.1:9091, h2: true }   # h2c hacia el backend
    seguro.local: { addr: 10.0.0.5:443, tls: true, sni: backend.example.com }
  default: { addr: 127.0.0.1:8081 }

l4:                         # TLS passthrough por SNI (:9443)
  routes:
    app.local: 127.0.0.1:9601
  default: 127.0.0.1:9601

tcp_forwards:               # túneles TCP puros
  0.0.0.0:6432: 127.0.0.1:5432
```

| En caliente | Requiere reinicio (graceful, SIGQUIT) |
|---|---|
| rutas `l7` y `l4`, backends de `pools`, upstream de `tcp_forwards`, `limits` | puertos de escucha, pools *nuevos* (sus health checks se registran al arranque), certificados |

**Proceso** — variables de entorno:

| Variable | Default | Descripción |
|---|---|---|
| `PROXY_CONFIG` | `proxy.yaml` | Fichero de destinos (hot reload) |
| `PROXY_HTTP_ADDR` | `0.0.0.0:8088` | Listener HTTP plano |
| `PROXY_HTTPS_ADDR` | `0.0.0.0:8443` | Listener HTTPS |
| `PROXY_L4_ADDR` | `0.0.0.0:9443` | Listener L4 (TLS passthrough por SNI) |
| `PROXY_CERTS_DIR` | `certs` | Directorio de certificados (`<dominio>.crt/.key` + `default.crt/.key`) |
| `PROXY_THREADS` | `1` | Threads de trabajo |
| `RUST_LOG` | `info` | Nivel de log |

## WebSockets

El soporte viene de serie en `pingora-proxy`: cuando la petición trae
`Upgrade: websocket`, el proxy reenvía el handshake al upstream y, tras el
`101 Switching Protocols`, deja de interpretar HTTP y hace de túnel
bidireccional. No requiere código propio; las rutas y el SNI aplican igual
que a cualquier otra petición.

Ruta de demo: `ws.local` → `127.0.0.1:8084`. Probar:

```bash
node scripts/ws-echo-backend.js 8084 &
RUST_LOG=info cargo run --release
# ws://  → conectar a 127.0.0.1:8088 con Host: ws.local
# wss:// → conectar a 127.0.0.1:8443 con SNI ws.local (sirve el cert CN=ws.local)
```

Nota: los WebSockets van sobre HTTP/1.1. El listener TLS anuncia también h2
por ALPN, pero los navegadores abren los WebSockets en una conexión HTTP/1.1
separada salvo que el servidor anuncie RFC 8441 (extended CONNECT), que
Pingora no anuncia — no hay que hacer nada especial.

## Proxy L4 (TLS passthrough)

A diferencia del listener L7 de `:8443`, el L4 de `:9443` **no termina TLS**:

1. Lee el registro TLS del ClientHello y extrae el `server_name` (RFC 6066)
   parseándolo directamente de los bytes (`src/l4.rs`).
2. Resuelve el upstream en la tabla `l4` de `proxy.yaml` (`app.local` →
   `:9601`, `api.local` → `:9602`).
3. Reenvía el ClientHello ya leído y abre un túnel bidireccional
   (`copy_bidirectional`). El handshake TLS ocurre extremo a extremo:
   el certificado lo sirve el backend y el proxy nunca ve el tráfico en claro.

Si los primeros bytes no son TLS (o no llega nada en 10 s), la conexión se
reenvía a la ruta por defecto como TCP opaco.

```bash
# backends TLS de prueba (cada uno con su certificado)
node scripts/tls-backend.js 9601 certs/app.local.crt certs/app.local.key app &
node scripts/tls-backend.js 9602 certs/api.local.crt certs/api.local.key api &

curl --resolve app.local:9443:127.0.0.1 --cacert certs/app.local.crt https://app.local:9443/
curl --resolve api.local:9443:127.0.0.1 --cacert certs/api.local.crt https://api.local:9443/
# el certificado que ve el cliente es el del backend, no el del proxy:
openssl s_client -connect 127.0.0.1:9443 -servername api.local </dev/null | grep subject=
```

## Bases de datos a través del proxy (forwards TCP)

Postgres (y MySQL, Redis...) no empiezan la conexión con TLS — Postgres
negocia TLS con un `SSLRequest` posterior, estilo STARTTLS — así que el
enrutado por SNI no aplica. Para estos protocolos el proxy ofrece forwards
TCP puros configurables:

```yaml
# proxy.yaml — por defecto ya expone :6432 -> 127.0.0.1:5432
tcp_forwards:
  0.0.0.0:6432: 127.0.0.1:5432
  0.0.0.0:6379: 127.0.0.1:6380
```

El upstream de cada forward se puede cambiar en caliente; añadir un puerto
de escucha nuevo requiere reinicio.

Ejemplo con un Postgres en Docker (puerto 5432):

```bash
PGPASSWORD=<password> psql -h 127.0.0.1 -p 6432 -U <usuario> -d <base_de_datos>
```

El cliente se conecta al proxy en `:6432` y este tunela los bytes al
contenedor. La autenticación, el TLS de Postgres (`sslmode=require` funciona
igual, se negocia extremo a extremo) y todo el protocolo pasan intactos.

Nota: enrutar *varios* Postgres por nombre en un mismo puerto no es posible
con SNI en PG 16 (el TLS es negociado, el proxy no ve ClientHello al abrir
la conexión). Desde PG 17 con `sslnegotiation=direct` el cliente sí abre con
TLS directo y el listener L4 de `:9443` podría enrutarlo por SNI.

## Cómo funciona el SNI

1. **Handshake**: `SniCertStore::certificate_callback` lee el `server_name` de la ClientHello y fija certificado/clave con `ext::ssl_use_certificate` / `ext::ssl_use_private_key`. Sin SNI o con SNI desconocido se usa el par `default`.
2. **Post-handshake**: `handshake_complete_callback` guarda el SNI en la extensión del `SslDigest` de la conexión.
3. **Enrutado**: en `upstream_peer`, `SniProxy` recupera ese SNI del digest de la sesión y lo usa para resolver el upstream; en conexiones HTTP planas cae a la cabecera `Host`.
