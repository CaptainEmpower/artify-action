// `published-from-checkout: true`: of the crates in `packages`, keep those whose
// published version was packaged from the commit that is checked out. The SBOM
// comes from this checkout's Cargo.lock, so for any other version it could be
// wrong. A workflow can then name every crate it may publish, and run again
// after a failed attach, without working out which versions are whose.
//
// Has the token; runs no program: the plan says which commit is checked out.
'use strict';

const fs = require('node:fs');
const { createHash } = require('node:crypto');
const { gunzipSync } = require('node:zlib');
const { request } = require('./request.js');
const { NO_TOKEN, HINTS, serverMessage } = require('./attach.js');
const { indexPath, registryUrl } = require('./sign.js');

const MAX_CRATE = 512 * 1024 * 1024; // unpacked

// One file's bytes from a tar archive, or undefined. cargo writes this name in
// the plain header: only longer ones need an extension.
function fileIn(tar, wanted) {
  const field = (at, length) => tar.subarray(at, at + length).toString('utf8').replace(/\0.*$/s, '');
  for (let at = 0; at + 512 <= tar.length && tar[at] !== 0;) {
    const size = Number.parseInt(field(at + 124, 12).trim() || '0', 8);
    if (!Number.isSafeInteger(size) || size < 0) throw new Error('the crate is not a tar archive');
    const prefix = field(at + 257, 5) === 'ustar' ? field(at + 345, 155) : '';
    if ((prefix ? `${prefix}/` : '') + field(at, 100) === wanted) return tar.subarray(at + 512, at + 512 + size);
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return undefined;
}

async function read(url, token, what, io, absent = []) {
  const { status, body } = await request(url, { headers: { authorization: token }, redirect: 'manual' }, `artify-attest: ${what}`, io);
  if (absent.includes(status)) return Buffer.alloc(0);
  if (status !== 200) throw new Error([`${what} answered ${status}: ${serverMessage(body)}`, status === 401 ? HINTS[401] : undefined].filter(Boolean).join('. '));
  return body;
}

// Where the published version comes from: { commit }, undefined when cargo
// recorded none, or { absent: why } when nothing can be attached to it.
async function originOf({ base, token, name, version }, io) {
  const index = await read(`${base}/${indexPath(name)}`, token, `the registry's entry for ${name}`, io, [404]);
  const entry = index.toString('utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line)).find((e) => e.vers === version);
  if (!entry) return { absent: 'is not in the registry' };
  if (entry.yanked) return { absent: 'is yanked' };
  const crate = await read(`${base}/dl/${encodeURIComponent(name)}/${encodeURIComponent(version)}/download`, token, 'its download', io);
  if (createHash('sha256').update(crate).digest('hex') !== entry.cksum) throw new Error('its download is not the file the registry lists');
  const info = fileIn(gunzipSync(crate, { maxOutputLength: MAX_CRATE }), `${name}-${version}/.cargo_vcs_info.json`);
  return { commit: info && JSON.parse(info.toString('utf8')).git?.sha1 };
}

async function keepFromCheckout(plan, { base, token }, { log = () => {}, ...io } = {}) {
  const kept = [];
  for (const subject of plan.subjects) {
    const { name, version } = subject;
    try {
      const { commit, absent } = await originOf({ base, token, name, version }, { log, ...io });
      // The workflow may hold a crate back on purpose, so this is not a failure.
      if (absent) log(`artify-attest: ${name}@${version} ${absent}; skipped`);
      else if (commit === plan.commit) kept.push(subject);
      else io.info?.(`artify-attest: ${name}@${version} was published from ${commit ?? 'an unknown commit'}, not ${plan.commit}; skipped`);
    } catch (err) {
      plan.problems.push(`nothing attached to ${name}@${version}: cannot tell which commit it was published from: ${err.message}`);
    }
  }
  plan.subjects = kept;
}

// The github-script entry point.
async function run({ core }) {
  const e = process.env;
  const token = e.ATTEST_TOKEN || e.ARTIFY_TOKEN;
  if (!token) {
    core.setFailed(NO_TOKEN);
    return;
  }
  core.setSecret(token);
  try {
    const plan = JSON.parse(fs.readFileSync(e.ATTEST_PLAN, 'utf8'));
    const base = registryUrl(e.ATTEST_REGISTRY_URL, { tenant: e.ATTEST_TENANT, ecosystem: 'cargo' });
    await keepFromCheckout(plan, { base, token }, { log: (line) => core.warning(line), info: (line) => core.info(line) });
    fs.writeFileSync(e.ATTEST_PLAN, JSON.stringify(plan));
  } catch (err) {
    core.setFailed(`artify-attest: ${err.message}`);
  }
}

module.exports = { run, keepFromCheckout, fileIn };
