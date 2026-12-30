// Second half of the attest action: send each document sbom.js planned to
// Artify's attestation store, and report what happened. Only this and sign.js's
// `prepare` use the token, and neither runs a program.
'use strict';

const fs = require('node:fs');
const { createHash } = require('node:crypto');
const { request } = require('./request.js');

const DEFAULT_URL = 'https://attestations.artify.monster';

const NO_TOKEN = 'artify-attest: no token. Pass the token output of the artify-action step as `token`, ' +
  'or let that step export ARTIFY_TOKEN (export: true).';

// Where the token may go: https, or this machine. Without a trailing slash.
function secureUrl(url, input) {
  const origin = new URL(url);
  const local = ['127.0.0.1', 'localhost'].includes(origin.hostname);
  if (origin.protocol !== 'https:' && !(origin.protocol === 'http:' && local)) {
    throw new Error(`${input} must start with https:// (got '${url}')`);
  }
  return origin.toString().replace(/\/+$/, '');
}

function storeUrl(base, { tenant, ecosystem, name, version }) {
  const origin = secureUrl(base || DEFAULT_URL, 'attestations-url');
  // Encoded once, as one segment: `@acme/ui` is `%40acme%2Fui`.
  const segments = ['t', tenant, 'attestations', ecosystem, name, version].map(encodeURIComponent);
  return `${origin}/${segments.join('/')}`;
}

function serverMessage(body) {
  const text = body.toString('utf8');
  try {
    const { error, message } = JSON.parse(text);
    const code = typeof error === 'string' ? error : error?.code;
    return [code, message ?? error?.message].filter(Boolean).join(': ') || text.slice(0, 500);
  } catch {
    return text.slice(0, 500);
  }
}

const HINTS = {
  401: 'The token is not valid here or has expired; ask for a longer one with ttl-seconds.',
  403: 'The token needs packages:write or attestations:write for this package and tenant.',
  404: 'The registry has no such version for this tenant, or it is yanked. Put this step after the publish step.',
  422: 'A signed document must name the published bytes: attest the exact file that was published.',
};

// Whether a 200 or 201 is the store's own answer for a stored, indexed
// attestation, and not, say, a proxy's page. An unindexed SBOM is not scanned.
const isIndexed = (body) => stored(body).indexed === true;

function stored(body) {
  try {
    return JSON.parse(body.toString('utf8')) ?? {};
  } catch {
    return {};
  }
}

async function attach({ url, token, body, signed }, io) {
  const { status, body: answer, attempts } = await request(url, {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body,
    // Never carry the token to wherever a redirect points.
    redirect: 'manual',
  }, 'artify-attest: attach', io);
  if (status === 200 || status === 201) {
    if (!isIndexed(answer)) {
      throw new Error(`the store answered ${status} but did not confirm the document is indexed: ${serverMessage(answer)}`);
    }
    const outcome = status === 201 ? 'attached' : 'already attached';
    if (!signed) return outcome;
    // The store keeps a bundle it could not verify, and names no signer for it.
    const { verification, verificationReason, verifiedIdentity } = stored(answer);
    if (verification !== 'verified' || !verifiedIdentity) {
      throw new Error(`it is stored, but Artify did not verify its signature (${verificationReason || verification || 'it gave no reason'})`);
    }
    return `${outcome}, signed by ${verifiedIdentity}`;
  }
  const tries = attempts > 1 ? ` after ${attempts} attempts` : '';
  const text = [`the store answered ${status}${tries}: ${serverMessage(answer)}`, HINTS[status]].filter(Boolean).join('. ');
  throw Object.assign(new Error(text), { status });
}

// Ask the store what it now holds for the version, and return why each document
// just sent is not there as it should be. Throws when the store does not say.
async function readBack({ url, token, sent }, io) {
  const { status, body } = await request(url, { headers: { authorization: `Bearer ${token}` }, redirect: 'manual' }, 'artify-attest: read back', io);
  if (status !== 200) {
    const hint = status === 403 ? '. The token needs packages:read as well, to read back' : '';
    throw new Error(`the store answered ${status}: ${serverMessage(body)}${hint}`);
  }
  const rows = stored(body).attestations;
  if (!Array.isArray(rows)) throw new Error('the store sent no list');
  return sent.map(({ digest, signed }) => {
    const row = rows.find((r) => String(r.attestationDigest).replace(/^sha256:/, '') === digest);
    if (!row) return 'the store does not list it';
    if (row.indexed !== true) return 'the store lists it, but not as indexed';
    if (signed && row.verification !== 'verified') return `the store lists it, but not as verified (${row.verificationReason || row.verification})`;
    return null;
  });
}

// Attach every planned document, however many fail. Returns { done, problems }.
async function attachAll({ subjects, problems }, { base, tenant, ecosystem, token, confirm = false }, io) {
  const done = [];
  const failed = [...problems];
  for (const { name, version, written, documents } of subjects) {
    let url = storeUrl(base, { tenant, ecosystem, name, version });
    // A Python version may have been published as it is written, not in its normal form.
    let other = written && storeUrl(base, { tenant, ecosystem, name, version: written });
    const sent = [];
    for (const { kind, file, sign, signed, held } of documents) {
      try {
        if (held) {
          done.push(`${kind} of ${name}@${version} already attached and signed`);
          continue;
        }
        if (sign) throw new Error('it was not signed');
        const body = fs.readFileSync(file);
        const outcome = await attach({ url, token, body, signed }, io).catch((err) => {
          if (err.status !== 404 || !other) throw err;
          [url, other] = [other, undefined];
          return attach({ url, token, body, signed }, io);
        });
        sent.push({ what: `${kind} of ${name}@${version}`, outcome, signed, digest: createHash('sha256').update(body).digest('hex') });
      } catch (err) {
        failed.push(`${kind} of ${name}@${version} not attached: ${err.message}`);
      }
    }
    let faults = [];
    if (confirm && sent.length > 0) {
      try {
        faults = await readBack({ url, token, sent }, io);
      } catch (err) {
        faults = sent.map(() => err.message);
      }
    }
    sent.forEach(({ what, outcome }, i) => {
      if (faults[i]) failed.push(`${what} ${outcome}, but not confirmed: ${faults[i]}`);
      else done.push(`${what} ${outcome}${confirm ? ', and read back' : ''}`);
    });
  }
  return { done, problems: failed };
}

// The github-script entry point.
async function run({ core }) {
  const e = process.env;
  const token = e.ATTEST_TOKEN || e.ARTIFY_TOKEN;
  core.setOutput('attached', 'false');
  if (!token) {
    core.setFailed(NO_TOKEN);
    return;
  }
  core.setSecret(token);
  let result;
  try {
    result = await attachAll(JSON.parse(fs.readFileSync(e.ATTEST_PLAN, 'utf8')), {
      base: e.ATTEST_URL, tenant: e.ATTEST_TENANT, ecosystem: e.ATTEST_ECOSYSTEM, token,
      confirm: e.ATTEST_READ_BACK === 'true',
    }, { log: (line) => core.warning(line) });
  } catch (err) {
    core.setFailed(`artify-attest: ${err.message}`);
    return;
  }
  for (const line of result.done) core.notice(`artify-attest: ${line}`);
  if (result.problems.length === 0) {
    core.setOutput('attached', 'true');
    return;
  }
  const report = e.ATTEST_ON_FAILURE === 'fail' ? core.error : core.warning;
  for (const line of result.problems) report(`artify-attest: ${line}`);
  const summary = 'artify-attest: the package is published, but not all of its evidence is attached. ' +
    'Attaching again later is safe; publishing again is not needed.';
  if (e.ATTEST_ON_FAILURE === 'fail') core.setFailed(summary);
  else core.warning(summary);
}

module.exports = { run, attachAll, storeUrl, serverMessage, secureUrl, HINTS, NO_TOKEN };
