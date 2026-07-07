// Backend rápido para pruebas de carga: cluster de N workers, respuesta fija.
const cluster = require('node:cluster');
const http = require('node:http');

const PORT = parseInt(process.argv[2] || '8081', 10);
const WORKERS = parseInt(process.argv[3] || '4', 10);

if (cluster.isPrimary) {
  for (let i = 0; i < WORKERS; i++) cluster.fork();
  console.log(`backend en :${PORT} con ${WORKERS} workers`);
} else {
  const body = 'hello from backend\n';
  http
    .createServer((req, res) => {
      res.writeHead(200, {
        'content-type': 'text/plain',
        'content-length': Buffer.byteLength(body),
      });
      res.end(body);
    })
    .listen(PORT);
}
