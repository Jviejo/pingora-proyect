# Pruebas de rendimiento

Fecha: 2026-07-06 · Binario release · Apple M1 Max (10 núcleos, 64 GB)

## Montaje

Todo en la misma máquina (wrk, proxy y backend compiten por CPU — los números
son conservadores y sirven sobre todo para comparar entre escenarios):

- **Backend**: Node.js en cluster con 4 workers, respuesta fija de 19 bytes (`:8081`).
- **Proxy**: `PROXY_THREADS=4 RUST_LOG=warn ./target/release/pingora-proyect`.
- **Carga**: `wrk -t4 -c100 -d10s` (keepalive salvo indicación).

## Resultados

| # | Escenario | Req/s | p50 | p99 |
|---|-----------|------:|----:|----:|
| 1 | Directo al backend (baseline) | 147.226 | 0,58 ms | 1,69 ms |
| 2 | Proxy HTTP `:8088` (Host) | 66.482 | 1,42 ms | 3,47 ms |
| 3 | Proxy HTTPS `:8443` (TLS terminado, keepalive) | 62.949 | 1,48 ms | 3,92 ms |
| 4 | Proxy HTTPS sin keepalive (handshake TLS por petición) | 6.443 | 9,23 ms | 49,18 ms |
| 5 | Proxy HTTP con carga baja (c=16) | 56.819 | 0,25 ms | 1,84 ms |
| 6 | Proxy HTTP con `PROXY_THREADS=1` | 35.132 | 2,84 ms (media) | — |

Sin errores ni respuestas no-2xx en ninguna prueba.

## Lectura de los resultados

- **Coste del salto L7**: el proxy añade ~0,85 ms de p50 bajo carga alta
  (2 saltos TCP + parseo HTTP + enrutado). Con carga baja la latencia añadida
  cae a ~0,25 ms p50.
- **TLS casi gratis con keepalive**: HTTPS rinde un 95 % del HTTP plano
  (63k vs 66k req/s) porque el handshake se amortiza entre peticiones.
- **El handshake es lo caro, no el SNI**: sin keepalive el techo son ~6,4k
  handshakes/s con RSA-2048 (el callback SNI es un lookup en HashMap,
  despreciable frente al coste criptográfico). Con certificados ECDSA P-256
  el ritmo de handshakes subiría notablemente.
- **Escalado por threads**: 1→4 threads casi duplica el throughput (35k→66k).
  No escala 4× porque generador de carga, proxy y backend comparten los
  mismos 10 núcleos.

## Reproducir

```bash
cargo build --release
./scripts/gen-certs.sh
node scripts/bench-backend.js 8081 4 &
PROXY_THREADS=4 RUST_LOG=warn ./target/release/pingora-proyect &

wrk -t4 -c100 -d10s --latency http://127.0.0.1:8081/                       # baseline
wrk -t4 -c100 -d10s --latency -H "Host: app.local" http://127.0.0.1:8088/  # proxy http
wrk -t4 -c100 -d10s --latency -H "Host: app.local" https://127.0.0.1:8443/ # proxy https
wrk -t4 -c100 -d10s -H "Host: app.local" -H "Connection: close" \
    https://127.0.0.1:8443/                                                 # handshakes
```
