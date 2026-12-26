// A stub registry for test.yml's smoke jobs. Usage:
//   node testdata/smoke-server.js <port> <log>
//
// POST (the token exchange): refuses the first request with a 429
// (Retry-After: 1), then answers with a token. It logs one line per request:
// the attempt number, whether a Bearer credential came with it, and whether the
// body was JSON.
//
// PUT /t/<tenant>/attestations/<ecosystem>/<package>/<version>: the attestation
// store. The first PUT is refused with a 429. After that a package whose name
// ends in `unpublished` is a 404, a document with a `mismatch` field is a 422,
// and the rest are stored and indexed: 201, or 200 for bytes already
// held. It logs one JSON object per request.
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const { createHash } = require('node:crypto');

const [port, log] = [Number(process.argv[2]), process.argv[3]];
const append = (line) => fs.appendFileSync(log, `${line}\n`);
const answer = (res, status, body, headers = {}) => {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
};

let exchanges = 0;
function exchange(req, res, body) {
  exchanges += 1;
  let json = true;
  try { JSON.parse(body); } catch { json = false; }
  const bearer = /^Bearer \S+$/.test(req.headers.authorization || '');
  append(`${exchanges} bearer=${bearer} json=${json} ${req.method} ${req.url}`);
  if (exchanges === 1) {
    answer(res, 429, { success: false, error: { code: 'RATE_LIMIT_EXCEEDED', retryAfter: 1 } }, { 'retry-after': '1' });
    return;
  }
  answer(res, 200, { token: 'smoke-token', scopes: ['packages:read'], expires_at: 'soon' });
}

let attaches = 0;
const held = new Set();
function attach(req, res, body) {
  attaches += 1;
  const doc = JSON.parse(body);
  const status = (() => {
    if (attaches === 1) return 429;
    if (/unpublished\/[^/]+$/.test(req.url)) return 404;
    if (doc.mismatch) return 422;
    const key = `${req.url} ${createHash('sha256').update(body).digest('hex')}`;
    if (held.has(key)) return 200;
    held.add(key);
    return 201;
  })();
  append(JSON.stringify({
    url: req.url,
    status,
    token: req.headers.authorization === 'Bearer smoke-token',
    subject: doc.metadata?.component?.name ?? null,
    statements: doc.statements?.length ?? 0,
    components: (doc.components ?? []).map((c) => c.purl).sort(),
  }));
  const refusals = {
    404: { error: 'not_found', message: 'package not found' },
    422: { error: 'subject_mismatch', message: 'does not match the resolved subject digest' },
    429: { success: false, error: { code: 'RATE_LIMIT_EXCEEDED', retryAfter: 1 } },
  };
  answer(res, status, refusals[status] ?? { indexed: true }, status === 429 ? { 'retry-after': '1' } : {});
}

http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => (req.method === 'PUT' ? attach : exchange)(req, res, body));
}).listen(port, '127.0.0.1');
