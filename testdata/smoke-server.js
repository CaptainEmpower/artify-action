// A stub exchange endpoint for test.yml's smoke job: refuses the first request
// with a 429 (Retry-After: 1), then answers with a token. It writes one line
// per request to the log named by argv[3]: the attempt number, whether a
// Bearer credential came with it, and whether the body was JSON.
// Usage: node testdata/smoke-server.js <port> <log>
'use strict';
const http = require('node:http');
const fs = require('node:fs');

const [port, log] = [Number(process.argv[2]), process.argv[3]];
let seen = 0;
http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    seen += 1;
    let json = true;
    try { JSON.parse(body); } catch { json = false; }
    const bearer = /^Bearer \S+$/.test(req.headers.authorization || '');
    fs.appendFileSync(log, `${seen} bearer=${bearer} json=${json} ${req.method} ${req.url}\n`);
    if (seen === 1) {
      res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '1' });
      res.end(JSON.stringify({ success: false, error: { code: 'RATE_LIMIT_EXCEEDED', retryAfter: 1 } }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ token: 'smoke-token', scopes: ['packages:read'], expires_at: 'soon' }));
  });
}).listen(port, '127.0.0.1');
