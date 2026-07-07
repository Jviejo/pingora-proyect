// Backend de eco WebSocket sin dependencias, para probar el proxy.
// Uso: node scripts/ws-echo-backend.js [puerto]
const http = require('node:http');
const crypto = require('node:crypto');

const PORT = parseInt(process.argv[2] || '8084', 10);
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('ws echo backend\n');
});

server.on('upgrade', (req, socket) => {
  const key = req.headers['sec-websocket-key'];
  if (!key) {
    socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
    return;
  }
  const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );
  console.log(`upgrade OK desde ${req.socket.remoteAddress} (X-Forwarded-For: ${req.headers['x-forwarded-for'] || '-'})`);

  socket.on('data', (buf) => {
    // Parseo mínimo: un frame de texto enmascarado por lectura (suficiente para pruebas).
    const opcode = buf[0] & 0x0f;
    if (opcode === 0x8) {
      socket.end(Buffer.from([0x88, 0x00])); // close
      return;
    }
    let len = buf[1] & 0x7f;
    let off = 2;
    if (len === 126) {
      len = buf.readUInt16BE(2);
      off = 4;
    }
    const mask = buf.subarray(off, off + 4);
    off += 4;
    const payload = buf.subarray(off, off + len);
    for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];

    const echo = Buffer.from(`echo: ${payload.toString()}`);
    const header =
      echo.length < 126
        ? Buffer.from([0x81, echo.length])
        : Buffer.from([0x81, 126, echo.length >> 8, echo.length & 0xff]);
    socket.write(Buffer.concat([header, echo]));
  });
  socket.on('error', () => {});
});

server.listen(PORT, () => console.log(`ws echo backend en :${PORT}`));
