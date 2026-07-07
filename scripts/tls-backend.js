// Backend HTTPS para probar el passthrough L4.
// Uso: node tls-backend.js <puerto> <cert> <key> <nombre>
const https = require('node:https');
const fs = require('node:fs');

const [port, cert, key, name] = process.argv.slice(2);
https
  .createServer({ cert: fs.readFileSync(cert), key: fs.readFileSync(key) }, (req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end(`tls backend: ${name}\n`);
  })
  .listen(parseInt(port, 10), () => console.log(`backend TLS '${name}' en :${port}`));
