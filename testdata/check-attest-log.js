// Checks what the stub store received in test.yml's attest-smoke job.
// Usage: node testdata/check-attest-log.js <log>
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');

const puts = fs.readFileSync(process.argv[2], 'utf8').split('\n').filter((l) => l.startsWith('{')).map((l) => JSON.parse(l));
assert.ok(puts.every((p) => p.token), 'a request came without the exported token');

const names = (p) => p.components.map((c) => c.replace(/^pkg:\w+\//, '').replace(/@.*/, '')).join(' ');
const ui = '/t/acme/attestations/npm/%40acme%2Fui/1.2.0';
// No dev dependency (left-pad, fnv, iniconfig) is listed; the repeated attach is byte for byte the same, so a 200.
// The VEX document goes to the crate it names and not to acme_two; alone, to the npm version it names.
assert.deepEqual(puts.map((p) => [p.status, p.url, p.statements ? 'VEX' : p.subject, names(p)]), [
  [429, ui, '@acme/ui', 'ms'],
  [201, ui, '@acme/ui', 'ms'],
  [200, ui, '@acme/ui', 'ms'],
  [201, '/t/acme/attestations/cargo/acme-one/0.1.0', 'acme-one', 'acme_two itoa ryu'],
  [201, '/t/acme/attestations/cargo/acme-one/0.1.0', 'VEX', ''],
  [201, '/t/acme/attestations/cargo/acme_two/0.2.0', 'acme_two', 'ryu'],
  // From the published crate. It names no commit's time, so it is not the document above again.
  [201, '/t/acme/attestations/cargo/acme_two/0.2.0', 'acme_two', 'ryu'],
  [201, '/t/acme/attestations/pypi/acme-py/1.0.0b1', 'acme-py', 'six'],
  [201, '/t/acme/attestations/pypi/acme-poetry/1.0.0', 'acme-poetry', 'six'],
  [201, ui, 'VEX', ''],
  [201, '/t/acme/attestations/npm/%40acme%2Fui/1.1.0', 'ui', 'ms'],
  [404, '/t/acme/attestations/npm/%40acme%2Funpublished/1.2.0', '@acme/unpublished', 'ms'],
  [422, ui, null, ''],
]);
console.log('the store received what it should');
