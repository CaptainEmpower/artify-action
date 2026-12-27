// Signs OpenVEX documents through public Sigstore (`sign-vex: true`), between
// planning and attaching. Two steps, so that the token and cosign never meet:
//
//   prepare  has the token, runs no program. Looks up what each document is
//            about and writes one in-toto statement per document.
//   sign     has the job's OIDC identity and not the token. Runs cosign.
//
// A signature is public for good, so it is made last and as seldom as possible:
// not before every version the document names is known to take it, once however
// many versions those are, and not again for a version that already has it.
//
// Both rewrite the plan file. attach.js sends no document that still says
// `sign`, so one that could not be signed is reported, never sent unsigned.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');
const { execFileSync } = require('node:child_process');
const { request } = require('./request.js');
const { fetchTool: pinnedTool } = require('./tools.js');
const { cleanEnv } = require('./sbom.js');
const { storeUrl, serverMessage, secureUrl, HINTS, NO_TOKEN } = require('./attach.js');

const STATEMENT = 'https://in-toto.io/Statement/v1';
const PREDICATE = 'https://openvex.dev/ns';
const PAYLOAD = 'application/vnd.in-toto+json';

// The log cosign writes to. Artify checks bundles against log keys it has
// pinned; cosign's own default can move to a newer log whose key it lacks.
const SIGNING_CONFIG = path.join(__dirname, 'signing-config.json');

async function get(url, authorization, what, io) {
  const { status, body } = await request(url, { headers: { authorization }, redirect: 'manual' }, `artify-attest: ${what}`, io);
  if (status !== 200) {
    const hint = status === 403 ? 'The token needs packages:read as well, to sign' : status === 401 ? HINTS[401] : undefined;
    throw new Error([`${what} answered ${status}: ${serverMessage(body)}`, hint].filter(Boolean).join('. '));
  }
  return body;
}

// ------------------------------------------------------ what the registry serves

// Where cargo's index keeps a crate, by the length of its name.
function indexPath(crate) {
  const name = crate.toLowerCase();
  if (name.length < 3) return `${name.length}/${name}`;
  return name.length === 3 ? `3/${name[0]}/${name}` : `${name.slice(0, 2)}/${name.slice(2, 4)}/${name}`;
}

const REGISTRIES = {
  // The digest is the one the store files the version under: for npm its SHA-512.
  async npm({ base, token, name, version }, io) {
    const body = await get(`${base}/${name.replace('/', '%2F')}`, `Bearer ${token}`, `the registry's entry for ${name}`, io);
    const [, hash] = /^sha512-([A-Za-z0-9+/]{86}==)$/.exec(JSON.parse(body.toString('utf8')).versions?.[version]?.dist?.integrity) ?? [];
    return hash && { sha512: Buffer.from(hash, 'base64').toString('hex') };
  },
  // Cargo's index takes the bare token. It still lists a yanked version, but
  // the store attaches nothing to one.
  async cargo({ base, token, name, version }, io) {
    const body = await get(`${base}/${indexPath(name)}`, token, `the registry's entry for ${name}`, io);
    const entry = body.toString('utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line)).find((e) => e.vers === version);
    if (entry?.yanked) throw new Error(`${name}@${version} is yanked, so nothing can be attached to it`);
    return /^[0-9a-f]{64}$/.test(entry?.cksum) && { sha256: entry.cksum };
  },
};

function registryUrl(url, { tenant, ecosystem }) {
  return secureUrl(url || `https://${ecosystem}.artify.monster/t/${tenant}`, 'registry-url');
}

// ------------------------------------------------------------------- the store

function predicateOf(bundle) {
  try {
    const { payload, payloadType } = JSON.parse(bundle.toString('utf8')).dsseEnvelope;
    return payloadType === PAYLOAD ? JSON.parse(Buffer.from(payload, 'base64').toString('utf8')).predicate : undefined;
  } catch {
    return undefined;
  }
}

// Whether the version already has this document, signed by a workflow of this repository.
async function alreadySigned({ url, token, repository, predicate }, io) {
  const own = `https://github.com/${repository}/`.toLowerCase();
  const { attestations } = JSON.parse((await get(url, `Bearer ${token}`, 'the store\'s list', io)).toString('utf8'));
  for (const row of attestations) {
    if (!row.indexed || row.verification !== 'verified' || !row.predicateType?.startsWith(PREDICATE)) continue;
    if (!row.verifiedIdentity?.toLowerCase().startsWith(own)) continue;
    const stored = await get(`${url}/${encodeURIComponent(row.attestationDigest)}`, `Bearer ${token}`, 'a stored document', io);
    if (isDeepStrictEqual(predicateOf(stored), predicate)) return true;
  }
  return false;
}

// --------------------------------------------------------------------- prepare

const purl = (ecosystem, { name, version }) => `pkg:${ecosystem}/${name.replace('@', '%40')}@${version.replaceAll('+', '%2B')}`;

// Each file to sign, with every place in the plan it is to be sent to.
function toSign(plan) {
  const files = new Map();
  for (const subject of plan.subjects) {
    for (const document of subject.documents.filter((d) => d.sign)) {
      files.set(document.file, [...(files.get(document.file) ?? []), { subject, document }]);
    }
  }
  return files;
}

async function prepare(plan, { work, tenant, ecosystem, token, base, registry, repository }, io) {
  const from = registryUrl(registry, { tenant, ecosystem });
  for (const [i, [file, uses]] of [...toSign(plan)].entries()) {
    const { kind } = uses[0].document;
    try {
      const predicate = JSON.parse(fs.readFileSync(file, 'utf8'));
      const missing = [];
      for (const use of uses) {
        const { name, version } = use.subject;
        const digest = await REGISTRIES[ecosystem]({ base: from, token, name, version }, io);
        if (!digest) throw new Error(`the registry has no digest for ${name}@${version}. Was it published?`);
        const url = storeUrl(base, { tenant, ecosystem, name, version });
        use.held = await alreadySigned({ url, token, repository, predicate }, io);
        if (!use.held) missing.push({ name: purl(ecosystem, use.subject), digest });
      }
      const statement = path.join(work, `statement-${i}.json`);
      if (missing.length > 0) {
        fs.writeFileSync(statement, JSON.stringify({ _type: STATEMENT, subject: missing, predicateType: predicate['@context'], predicate }));
      }
      for (const { document, held } of uses) Object.assign(document, held ? { sign: undefined, held } : { statement });
    } catch (err) {
      drop(plan, file, `${kind} not signed, so not attached: ${err.message}`);
    }
  }
}

function drop(plan, file, problem) {
  for (const subject of plan.subjects) subject.documents = subject.documents.filter((d) => !(d.sign && d.file === file));
  plan.problems.push(problem);
}

// ------------------------------------------------------------------------ sign

// What cosign sees: what any generator sees, and the job's OIDC identity.
function cosignEnv(home, env = process.env) {
  const out = cleanEnv(home, env);
  for (const name of ['ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN']) if (env[name]) out[name] = env[name];
  return out;
}

async function sign(plan, { work, env = process.env, fetchTool = pinnedTool }, io) {
  const files = [...toSign(plan)];
  if (files.length === 0) return;
  const home = fs.mkdtempSync(path.join(work, 'cosign-'));
  let cosign;
  let broken;
  try {
    if (!env.ACTIONS_ID_TOKEN_REQUEST_URL) throw new Error("the job needs 'permissions: id-token: write'");
    cosign = await fetchTool('cosign', home, cleanEnv(home, env), io);
  } catch (err) {
    broken = err;
  }
  for (const [file, uses] of files) {
    const { kind, statement } = uses[0].document;
    try {
      if (broken) throw broken;
      const bundle = `${statement}.sigstore`;
      try {
        execFileSync(cosign, ['attest-blob', '--yes', '--statement', statement, '--bundle', bundle, '--signing-config', SIGNING_CONFIG], {
          cwd: home, env: cosignEnv(home, env), stdio: ['ignore', 'ignore', 'pipe'], timeout: 5 * 60_000,
        });
      } catch (err) {
        throw new Error(`cosign failed: ${String(err.stderr || err.message).trim().slice(-1500)}`);
      }
      if (!fs.existsSync(bundle)) throw new Error('cosign wrote no bundle');
      for (const { document } of uses) Object.assign(document, { sign: undefined, signed: true, file: bundle });
    } catch (err) {
      drop(plan, file, `${kind} not signed, so not attached: ${err.message}`);
    }
  }
}

// ---------------------------------------------- the github-script entry points

async function rewritePlan(core, fn) {
  const file = process.env.ATTEST_PLAN;
  try {
    const plan = JSON.parse(fs.readFileSync(file, 'utf8'));
    await fn(plan, path.dirname(file), { log: (line) => core.warning(line) });
    fs.writeFileSync(file, JSON.stringify(plan));
  } catch (err) {
    core.setFailed(`artify-attest: ${err.message}`);
  }
}

async function runPrepare({ core }) {
  const e = process.env;
  const token = e.ATTEST_TOKEN || e.ARTIFY_TOKEN;
  if (!token) {
    core.setFailed(NO_TOKEN);
    return;
  }
  core.setSecret(token);
  await rewritePlan(core, (plan, work, io) => prepare(plan, {
    work, token, tenant: e.ATTEST_TENANT, ecosystem: e.ATTEST_ECOSYSTEM, base: e.ATTEST_URL,
    registry: e.ATTEST_REGISTRY_URL, repository: e.GITHUB_REPOSITORY,
  }, io));
}

async function runSign({ core }) {
  await rewritePlan(core, (plan, work, io) => sign(plan, { work }, io));
}

module.exports = { prepare, sign, runPrepare, runSign, indexPath, SIGNING_CONFIG };
