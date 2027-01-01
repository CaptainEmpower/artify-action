// A stub registry for test.yml's smoke jobs. Usage:
//   node testdata/smoke-server.js <port> <log>
//
// POST (the token exchange): refuses the first request with a 429
// (Retry-After: 1), then answers with a token. It logs one line per request:
// the attempt number, whether a Bearer credential came with it, whether the body
// was JSON, and the body.
//
// PUT /t/<tenant>/attestations/<ecosystem>/<package>/<version>: the attestation
// store. The first PUT is refused with a 429. After that a package whose name
// ends in `unpublished` is a 404, a document with a `mismatch` field is a 422,
// and the rest are stored and indexed: 201, or 200 for bytes already
// held. It logs one JSON object per request.
//
// GET: the registry's entry for @acme/ui, and a store in which version 1.2.0
// already has the VEX document of testdata/attest/vex, signed by a workflow of
// this repository, so sign-vex has nothing to sign for it. Version 1.1.0, and
// acme-py on pypi, have what was PUT. /cargo is a registry that serves the
// acme_two crate the job packaged, and no other. Not logged.
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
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
  append(`${exchanges} bearer=${bearer} json=${json} ${req.method} ${req.url} ${body}`);
  if (exchanges === 1) {
    answer(res, 429, { success: false, error: { code: 'RATE_LIMIT_EXCEEDED', retryAfter: 1 } }, { 'retry-after': '1' });
    return;
  }
  answer(res, 200, { token: 'smoke-token', scopes: ['packages:read'], expires_at: 'soon' });
}

let attaches = 0;
const held = new Set();
const rows = {};
function attach(req, res, body) {
  // sign-vex asks this way whether an attachment would be taken. Not logged.
  if (body === '') return answer(res, 400, { error: 'invalid_document' });
  attaches += 1;
  const doc = JSON.parse(body);
  const status = (() => {
    if (attaches === 1) return 429;
    if (/unpublished\/[^/]+$/.test(req.url)) return 404;
    if (doc.mismatch) return 422;
    const key = `${req.url} ${createHash('sha256').update(body).digest('hex')}`;
    if (held.has(key)) return 200;
    held.add(key);
    (rows[req.url] ??= []).push({ indexed: true, verification: 'unverified', attestationDigest: key.split(' ')[1] });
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

// A cargo registry with one crate in it: the one the job packaged beside the log.
function crates(req, res) {
  // cargo sends its token as it is.
  if (req.headers.authorization !== 'smoke-token') return answer(res, 401, { error: 'unauthorized' });
  const crate = path.join(path.dirname(log), 'packaged/package/acme_two-0.2.0.crate');
  if (req.url === '/cargo/ac/me/acme_two') {
    return answer(res, 200, { vers: '0.2.0', yanked: false, cksum: createHash('sha256').update(fs.readFileSync(crate)).digest('hex') });
  }
  if (req.url === '/cargo/dl/acme_two/0.2.0/download') return res.end(fs.readFileSync(crate));
  return answer(res, 404, { error: 'not_found' });
}

const dist = { integrity: `sha512-${Buffer.alloc(64, 1).toString('base64')}` };
const VERSION = '/t/acme/attestations/npm/%40acme%2Fui/1.2.0';
const PYTHON = '/t/acme/attestations/pypi/acme-py/1.0.0b1';
function lookUp(req, res) {
  if (req.url.startsWith('/cargo/')) return crates(req, res);
  if (req.headers.authorization !== 'Bearer smoke-token') return answer(res, 401, { error: 'unauthorized' });
  if (req.url === '/t/acme/@acme%2Fui') {
    return answer(res, 200, { versions: { '1.1.0': { dist }, '1.2.0': { dist } } });
  }
  if (req.url === VERSION) {
    return answer(res, 200, { attestations: [{
      indexed: true, verification: 'verified', predicateType: 'https://openvex.dev/ns/v0.2.0', attestationDigest: 'held',
      subjectDigest: '01'.repeat(64),
      verifiedIdentity: `https://github.com/${process.env.GITHUB_REPOSITORY}/.github/workflows/vex.yml@refs/heads/main`,
    }] });
  }
  if ([VERSION.replace('1.2.0', '1.1.0'), PYTHON].includes(req.url)) return answer(res, 200, { attestations: rows[req.url] ?? [] });
  if (req.url === `${VERSION}/held`) {
    const predicate = JSON.parse(fs.readFileSync(path.join(__dirname, 'attest/vex/ms.openvex.json'), 'utf8'));
    const payload = Buffer.from(JSON.stringify({ predicate })).toString('base64');
    return answer(res, 200, { dsseEnvelope: { payloadType: 'application/vnd.in-toto+json', payload } });
  }
  return answer(res, 404, { error: 'not_found' });
}

const handlers = { PUT: attach, GET: lookUp };
http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => (handlers[req.method] ?? exchange)(req, res, body));
}).listen(port, '127.0.0.1');
