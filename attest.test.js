// Tests the attest action: what it plans, what its generators can see, and how
// it attaches. No network and no real waiting: the generators are small
// scripts, cargo is a stub, and the store answers from a script. The real
// generators and hashes run in test.yml's `attest smoke` job.
// Run: node attest.test.js (just test runs it too).
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const http = require('node:http');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { gzipSync } = require('node:zlib');
const { createPublicKey, generateKeyPairSync, verify, X509Certificate } = require('node:crypto');
const { run: planRun, plan, generatePublished, cargoEnv, pnpmImporters, ConfigError } = require('./attest/sbom.js');
const { run: attachRun, attachAll, storeUrl } = require('./attest/attach.js');
const { fetchTool, TOOLS } = require('./attest/tools.js');
const { pypiSubject } = require('./attest/pypi.js');
const { normalizeVersion } = require('./attest/pypi-names.js');
const { installed } = require('./attest/python-locks.js');
const { satisfies, poetrySatisfies } = require('./attest/pypi-ranges.js');
const { downloadAll } = require('./attest/published.js');
const { unpack } = require('./attest/crate.js');
const { signStatement } = require('./attest/sigchain.js');
const { assertPublic, prepare, sign, runPrepare, indexPath, jobClaims, signerRepository, SIGNING_CONFIG } = require('./attest/sign.js');

const SECRET = 'publish-token-1f9c';
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const sandbox = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'attest-test-')));
const write = (root, files) => {
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), typeof content === 'string' || Buffer.isBuffer(content) ? content : JSON.stringify(content));
  }
  return root;
};
const INPUTS = {
  ecosystem: 'npm', tenant: 'acme', workingDirectory: '.', packages: '', sbom: 'true',
  sbomFile: '', provenanceBundle: '', onFailure: 'warn', visibility: 'public',
};

// A generator that records its environment, arguments and directory, then
// prints `bom` (or writes it where cargo-cyclonedx would).
function fakeTool(dir, { bom, fail, cargoCrates }) {
  const seen = path.join(dir, 'seen.json');
  const script = path.join(dir, 'generator.js');
  fs.writeFileSync(script, `#!${process.execPath}
    const fs = require('fs');
    const files = fs.existsSync('package.json') ? { manifest: JSON.parse(fs.readFileSync('package.json')), entries: fs.readdirSync('.'), ...(fs.existsSync('pnpm-lock.yaml') && { lockfile: fs.readFileSync('pnpm-lock.yaml', 'utf8') }) } : {};
    const cargoHome = process.env.CARGO_HOME && fs.readdirSync(process.env.CARGO_HOME);
    fs.writeFileSync(${JSON.stringify(seen)}, JSON.stringify({ env: process.env, args: process.argv.slice(2), cargoHome, ...files }));
    if (${JSON.stringify(fail ?? '')}) { console.error(${JSON.stringify(fail ?? '')}); process.exit(1); }
    const crates = ${JSON.stringify(cargoCrates ?? null)};
    const name = process.argv[process.argv.indexOf('--override-filename') + 1];
    if (crates) for (const c of crates) fs.writeFileSync(c.dir + '/' + name + '.json', JSON.stringify(c.bom));
    else console.log(${JSON.stringify(JSON.stringify(bom ?? null))});`);
  fs.chmodSync(script, 0o755);
  // Stands in for smol-toml: a fixture says in a comment what it parses to, or has just a name and version.
  const toml = path.join(dir, 'toml.cjs');
  fs.writeFileSync(toml, `exports.parse = (text) => {
    if (JSON.stringify(process.env).includes('${SECRET}')) throw new Error('the parser saw the token');
    const said = text.split('#JSON ')[1];
    const field = (key) => (new RegExp('^' + key + ' = ["\\'](.*?)["\\']', 'm').exec(text) ?? [])[1];
    return said ? JSON.parse(said) : { project: { name: field('name'), version: field('version') } };
  };`);
  return { fetchTool: async (name) => (name === 'smol-toml' ? toml : script), seen: () => JSON.parse(fs.readFileSync(seen, 'utf8')) };
}

const component = (name, version) => ({ 'bom-ref': `${name}@${version}`, name: name.split('/').pop(), version, purl: `pkg:npm/${name.replace('@', '%40')}@${version}`, scope: 'required' });
const bomOf = (subject, components) => ({
  bomFormat: 'CycloneDX', specVersion: '1.5', serialNumber: 'urn:uuid:random',
  metadata: { timestamp: 'now', component: subject }, components, dependencies: [{ ref: subject['bom-ref'] }],
});
const UI = { name: '@acme/ui', version: '1.2.0', dependencies: { ms: '2.1.3' } };
const UI_BOM = bomOf({ ...component('@acme/ui', '1.2.0'), name: 'copy' }, [component('ms', '2.1.3')]);
const UI_LOCK = { lockfileVersion: 3, packages: { '': { name: '@acme/ui', version: '1.2.0' } } };

const coreStub = () => {
  const out = { outputs: {}, warnings: [], errors: [], failed: null };
  out.core = {
    setOutput: (k, v) => { out.outputs[k] = v; }, setSecret() {}, notice() {}, info() {},
    warning: (m) => out.warnings.push(m), error: (m) => out.errors.push(m), setFailed: (m) => { out.failed = m; },
  };
  return out;
};

async function planned(root, inputs, tool = {}) {
  const temp = sandbox();
  const generator = fakeTool(temp, tool);
  const result = await plan({ ...INPUTS, ...inputs }, { temp, workspace: root, commit: tool.commit, fetchTool: generator.fetchTool, warn: tool.warn, log: tool.log });
  return { ...result, seen: generator.seen, document: (i = 0) => JSON.parse(fs.readFileSync(result.subjects[i].documents[0].file, 'utf8')) };
}

async function withEnv(vars, fn) {
  const before = { ...process.env };
  Object.assign(process.env, vars);
  try {
    return await fn();
  } finally {
    for (const k of Object.keys(process.env)) if (!(k in before)) delete process.env[k];
    Object.assign(process.env, before);
  }
}

// Every name the root action, npm, cargo or GitHub puts a credential under,
// and one nobody has thought of.
const CREDENTIALS = Object.fromEntries([
  'ARTIFY_TOKEN', 'ATTEST_TOKEN', 'NPM_TOKEN', 'NODE_AUTH_TOKEN', 'CARGO_REGISTRY_TOKEN',
  'CARGO_REGISTRIES_ARTIFY_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'INPUT_GITHUB-TOKEN', 'SOMETHING_ELSE',
  'npm_config_//npm.artify.monster/:_authToken',
].map((name) => [name, SECRET]));

function assertNoToken(seen) {
  assert.ok(!JSON.stringify(seen).includes(SECRET), `the generator saw the token: ${JSON.stringify(seen)}`);
}

const claim = (over = {}) => ({
  vulnerability: { name: 'GHSA-1' }, status: 'not_affected',
  justification: 'vulnerable_code_not_present', impact_statement: 'why',
  products: [{ '@id': 'pkg:npm/%40acme/ui@1.2.0', subcomponents: [{ '@id': 'pkg:npm/ms@2.1.3' }] }], ...over,
});
const vexDoc = (statements = [claim()], over = {}) => ({
  '@context': 'https://openvex.dev/ns/v0.2.0', '@id': 'https://x/vex', author: 'acme', timestamp: '2026-01-01T00:00:00Z', version: 1, statements, ...over,
});
const about = (id, part = 'pkg:npm/ms@2.1.3') => ({ '@id': id, subcomponents: [{ '@id': part }] });
const VEX_ONLY = { sbom: 'false', vexFiles: 'vex' };

// A certificate for a key, as far as Node reads one. Nobody signed it.
function certificateFor(publicKey) {
  const der = (tag, ...parts) => {
    const body = Buffer.concat(parts);
    const length = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 255];
    return Buffer.concat([Buffer.from([tag, ...length]), body]);
  };
  const algorithm = der(0x30, der(0x06, Buffer.from('2a8648ce3d040302', 'hex')));
  const validity = der(0x30, der(0x17, Buffer.from('260101000000Z')), der(0x17, Buffer.from('360101000000Z')));
  const body = der(0x30, der(0xa0, der(0x02, Buffer.from([2]))), der(0x02, Buffer.from([1])), algorithm, der(0x30), validity, der(0x30), publicKey.export({ type: 'spki', format: 'der' }));
  return `-----BEGIN CERTIFICATE-----\n${der(0x30, body, algorithm, der(0x03, Buffer.from([0, 0]))).toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
}

// A store that answers each request with the next scripted response.
function store(responses) {
  const calls = [];
  const slept = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    const r = responses[Math.min(calls.length, responses.length) - 1];
    if (r instanceof Error) throw r;
    const body = r.body ?? (r.status < 300 ? { indexed: true } : {});
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status: r.status, headers: r.headers });
  };
  return { calls, slept, io: { fetch, sleep: async (ms) => { slept.push(ms); }, random: () => 0 } };
}

const TARGET = { base: '', tenant: 'acme', ecosystem: 'npm', token: SECRET };
function onePlan(kind = 'SBOM') {
  const file = path.join(write(sandbox(), { 'doc.json': { a: 1 } }), 'doc.json');
  return { subjects: [{ name: '@acme/ui', version: '1.2.0', documents: [{ kind, file }] }], problems: [] };
}

// A registry and store that know @acme/ui 1.0.0 and 1.1.0 and acme-one 0.1.0,
// and a cosign that puts the statement in a bundle and records what it saw.
const SIGNER = 'https://github.com/Acme/app/.github/workflows/vex.yml@refs/heads/main';
const bundleOf = (statement) => ({ dsseEnvelope: { payloadType: 'application/vnd.in-toto+json', payload: Buffer.from(JSON.stringify(statement)).toString('base64') } });
function signing({ entries = {}, rows = {}, bundles = {}, put = {}, probe = 400, cosignFails, noBundle } = {}) {
  const work = sandbox();
  const log = path.join(work, 'cosign.log');
  const calls = [];
  const npmHash = (c) => `sha512-${Buffer.alloc(64, c).toString('base64')}`;
  const served = {
    '/npm/@acme%2Fui': { versions: { '1.0.0': { dist: { integrity: npmHash(1) } }, '1.1.0': { dist: { integrity: npmHash(2) } }, '1.2.0': { dist: { shasum: 'x' } } } },
    '/cargo/ac/me/Acme_One': `{"vers":"0.1.0","cksum":"${'c'.repeat(64)}","yanked":false}`,
    '/cargo/ac/me/acme-one': `{"vers":"0.1.0","cksum":"${'a'.repeat(64)}","yanked":false}\n{"vers":"0.2.0","cksum":"${'b'.repeat(64)}","yanked":true}\n`,
    ...entries,
  };
  const fetch = async (url, init) => {
    const { pathname } = new URL(url);
    calls.push({ method: init.method ?? 'GET', path: pathname, authorization: init.headers?.authorization, body: init.body });
    const reply = (body, status = 200) => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
    if (init.redirect !== 'manual') throw new Error('would carry the token along a redirect');
    if (init.method === 'PUT' && init.body === '') return reply({ error: 'said_the_store' }, probe);
    if (init.method === 'PUT') return reply({ indexed: true, verification: 'verified', verifiedIdentity: SIGNER, ...put }, 201);
    if (pathname in served) return reply(served[pathname]);
    if (pathname in bundles) return reply(bundles[pathname]);
    return pathname.startsWith('/t/') ? reply({ attestations: rows[pathname] ?? [] }) : reply({ error: 'not_found' }, 404);
  };
  const io = { fetch, sleep: async () => {}, random: () => 0 };
  const program = path.join(work, 'fake-cosign.js');
  fs.writeFileSync(program, `#!${process.execPath}
    const fs = require('fs');
    const args = process.argv.slice(2);
    fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ args, env: process.env }) + '\\n');
    if (${JSON.stringify(Boolean(cosignFails))}) { console.error('fulcio said no'); process.exit(1); }
    if (${JSON.stringify(Boolean(noBundle))}) process.exit(0);
    const statement = fs.readFileSync(args[args.indexOf('--statement') + 1]);
    fs.writeFileSync(args[args.indexOf('--bundle') + 1], JSON.stringify({ dsseEnvelope: { payloadType: 'application/vnd.in-toto+json', payload: statement.toString('base64') } }));`);
  fs.chmodSync(program, 0o755);
  const env = { ...CREDENTIALS, PATH: process.env.PATH, ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc', ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'oidc-token' };
  const target = { tenant: 'acme', token: SECRET, base: 'https://store' };
  return {
    calls,
    runs: () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n').map(JSON.parse) : []),
    async all(root, inputs = {}, { ecosystem = 'npm', identity = env, claims, commit } = {}) {
      const p = await planned(root, { ...VEX_ONLY, signVex: 'true', ecosystem, ...inputs }, { commit });
      const plan = { subjects: p.subjects, problems: p.problems, instance: p.instance };
      await prepare(plan, { ...target, ecosystem, work, registry: `https://registry/${ecosystem}/`, signer: 'acme/app', claims }, io);
      const requests = calls.length;
      await sign(plan, { work, env: identity, fetchTool: async () => program }, io);
      assert.equal(calls.length, requests, 'the signing step made a request');
      return attachAll(plan, { ...target, ecosystem }, io);
    },
    puts: () => calls.filter((c) => c.method === 'PUT' && c.body !== '').map((c) => [c.path, JSON.parse(c.body)]),
  };
}
const statementIn = (bundle) => JSON.parse(Buffer.from(bundle.dsseEnvelope.payload, 'base64').toString());
const twoVersions = () => vexDoc([claim({ products: [about('pkg:npm/%40acme/ui@1.0.0'), about('pkg:npm/%40acme/ui@1.1.0')] })]);
const listOf = (version) => `/t/acme/attestations/npm/%40acme%2Fui/${version}`;

function fakeCargo(root, crates) {
  const bin = path.join(root, 'bin');
  const packages = crates.map((c) => ({
    name: c.name, version: c.version, publish: c.publish ?? null, dependencies: c.dependencies ?? [],
    manifest_path: path.join(root, 'ws', c.dir, 'Cargo.toml'),
  }));
  write(root, { 'bin/cargo': `#!${process.execPath}
    require('fs').appendFileSync(${JSON.stringify(path.join(root, 'cargo.log'))}, JSON.stringify({ command: process.argv[2], env: process.env }) + '\\n');
    if (process.argv[2] === 'metadata') console.log(${JSON.stringify(JSON.stringify({ packages, workspace_root: path.join(root, 'ws') }))});` });
  fs.chmodSync(path.join(bin, 'cargo'), 0o755);
  for (const c of crates) write(root, { [`ws/${c.dir}/Cargo.toml`]: '' });
  write(root, { 'ws/Cargo.toml': '', 'ws/Cargo.lock': '' });
  const cargoCrates = crates.map((c) => ({
    dir: path.join(root, 'ws', c.dir),
    bom: {
      bomFormat: 'CycloneDX', specVersion: '1.6', metadata: { component: { name: c.bomName ?? c.name, version: c.version, 'bom-ref': `path+file://${root}/ws/${c.dir}#${c.version}` } },
      components: [{ name: 'itoa', purl: 'pkg:cargo/itoa@1.0.0' }],
    },
  }));
  return { ws: path.join(root, 'ws'), cargoCrates, env: { PATH: `${bin}${path.delimiter}${process.env.PATH}` } };
}
const ONE = { name: 'acme-one', version: '0.1.0', dir: 'one' };
const TWO = { name: 'acme_two', version: '0.2.0', dir: 'two' };

// What GitHub's OIDC token says about a job of acme/app that calls a shared workflow.
const CLAIMS = {
  repository: 'acme/app', repository_id: '1', repository_owner_id: '2', ref: 'refs/heads/main', sha: 'f'.repeat(40),
  workflow_ref: 'acme/app/.github/workflows/release.yml@refs/heads/main', job_workflow_ref: 'acme/shared/.github/workflows/build.yml@refs/tags/v1',
  event_name: 'push', runner_environment: 'self-hosted', run_id: '7', run_attempt: '2',
};
// Makes `dir` a checkout, and returns its commit.
function commitOf(dir) {
  const git = (...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args], { cwd: dir, encoding: 'utf8' }).trim();
  git('init', '-q');
  git('commit', '-q', '--allow-empty', '-m', 'x');
  return git('rev-parse', 'HEAD');
}
// Two crates published by this job, from planning to attaching. `served`: the
// bytes the registry has instead of the job's own, or null for no such crate.
async function provenance({ files = { 'pkg/tmp-crate/acme-one-0.1.0.crate': 'one', 'pkg/tmp-crate/acme_two-0.2.0.crate': 'two' }, served = {}, ...options } = {}) {
  const root = sandbox();
  const { ws, env } = fakeCargo(root, [ONE, TWO]);
  for (const [name, bytes] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(ws, name)), { recursive: true });
    fs.writeFileSync(path.join(ws, name), bytes);
  }
  const entry = (vers, bytes) => ({ vers, cksum: sha256(bytes), yanked: false });
  const { one = 'one', two = 'two' } = served;
  const s = signing({
    entries: { '/cargo/ac/me/acme-one': JSON.stringify(entry('0.1.0', one)), ...(two !== null && { '/cargo/ac/me/acme_two': JSON.stringify(entry('0.2.0', two)) }) },
    ...options,
  });
  const claims = 'claims' in options ? options.claims : CLAIMS;
  const inputs = { vexFiles: '', signVex: 'false', packages: 'acme-one acme_two', signProvenanceFiles: options.input ?? 'pkg' };
  const head = commitOf(ws);
  const r = await withEnv(env, () => s.all(ws, inputs, { ecosystem: 'cargo', claims, commit: options.commit ?? head }));
  return { s, r };
}

const cases = {
  async 'an npm SBOM is planned under the full scoped name, the same bytes for the same commit'() {
    const root = write(sandbox(), { 'package.json': UI, 'package-lock.json': UI_LOCK });
    const r = await planned(root, {}, { bom: UI_BOM });
    assert.deepEqual(r.problems, []);
    assert.equal(r.subjects[0].name, '@acme/ui');
    assert.equal(r.document().metadata.component.name, '@acme/ui');
    assert.ok(!('serialNumber' in r.document()) && !('timestamp' in r.document().metadata));
  },

  async 'the generator sees no credential, and not the home directory'() {
    const root = write(sandbox(), {
      'package.json': { ...UI, packageManager: 'npm@1.0.0', scripts: { x: 'y' } },
      'package-lock.json': UI_LOCK, '.npmrc': `//npm.artify.monster/:_authToken=${SECRET}`,
    });
    const r = await withEnv(CREDENTIALS, () => planned(root, {}, { bom: UI_BOM }));
    assert.deepEqual(r.problems, []);
    const seen = r.seen();
    assertNoToken(seen);
    assert.notEqual(seen.env.HOME, os.homedir());
    assert.deepEqual(seen.entries.sort(), ['package-lock.json', 'package.json']);
    assert.ok(!('packageManager' in seen.manifest));
  },

  async 'a workspace of an npm repository becomes the subject of its own SBOM'() {
    const root = write(sandbox(), {
      'package.json': { private: true, workspaces: ['packages/*'] },
      'package-lock.json': { packages: { '': {}, 'node_modules/@acme/ui': { link: true, resolved: 'packages/ui' } } },
      'packages/ui/package.json': UI,
    });
    const bom = bomOf(component('root', '0.0.0'), [component('ms', '2.1.3'), component('@acme/ui', '1.2.0')]);
    const r = await planned(root, { workingDirectory: 'packages/ui' }, { bom });
    assert.deepEqual(r.problems, []);
    assert.ok(r.seen().args.includes('--workspace=packages/ui'));
    assert.equal(r.seen().manifest.version, '0.0.0');
    assert.equal(r.document().metadata.component.name, '@acme/ui');
    assert.deepEqual(r.document().components.map((c) => c.name), ['ms']);
    assert.deepEqual(r.document().dependencies, []);
  },

  async 'a pnpm workspace package is selected by its directory'() {
    const root = write(sandbox(), {
      'package.json': { private: true }, 'packages/ui/package.json': UI,
      'pnpm-lock.yaml': "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  packages/ui:\n    dependencies:\n      ms:\n        version: 2.1.3\n\npackages:\n",
    });
    const r = await planned(root, { workingDirectory: 'packages/ui' }, { bom: UI_BOM });
    assert.deepEqual(r.problems, []);
    assert.deepEqual(r.seen().args.slice(0, 2), ['--filter', './packages/ui']);
    assert.ok(r.seen().args.includes('--prod') && r.seen().args.includes('1.6'));
  },

  async "a pnpm lockfile that starts with pnpm's own versions is read for the workspace after them"() {
    const own = "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n    packageManagerDependencies:\n      pnpm:\n        specifier: 12.10.0\n        version: 12.10.0\n\npackages:\n\n  pnpm@12.10.0: {}\n\n";
    const workspace = "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  packages/ui:\n    dependencies:\n      ms:\n        version: 2.1.3\n\npackages:\n";
    for (const eol of ['\n', '\r\n']) {
      const root = write(sandbox(), {
        'package.json': { private: true }, 'packages/ui/package.json': UI,
        'pnpm-lock.yaml': `${own}---\n${workspace}`.replaceAll('\n', eol),
      });
      const r = await planned(root, { workingDirectory: 'packages/ui' }, { bom: UI_BOM });
      assert.deepEqual(r.problems, []);
      assert.deepEqual(r.seen().args.slice(0, 2), ['--filter', './packages/ui']);
      assert.equal(r.seen().lockfile, workspace.replaceAll('\n', eol));
    }
  },

  'pnpm importers are read with their quotes and empty bodies'() {
    assert.deepEqual(pnpmImporters("importers:\n\n  .:\n    dependencies:\n      a:\n        version: 1\n\n  'apps/@x': {}\n\npackages:\n\n  b@1: {}\n"), ['.', 'apps/@x']);
    assert.deepEqual(pnpmImporters('dependencies:\n  a: 1\n'), ['.']);
  },

  async 'what cannot be generated is a problem that says why, and never an empty plan'() {
    const table = [
      [{ 'package.json': UI }, {}, /no npm or pnpm lockfile/],
      [{ 'package.json': UI, 'yarn.lock': '' }, {}, /not yarn's.*sbom-file/],
      [{ 'package.json': UI, 'package-lock.json': UI_LOCK, 'pnpm-lock.yaml': '' }, {}, /does not say which one/],
      [{ 'package.json': UI, 'package-lock.json': UI_LOCK }, { fail: 'npm error broken' }, /npm error broken/],
      [{ 'package.json': UI, 'package-lock.json': UI_LOCK }, { bom: { ...UI_BOM, components: [] } }, /lists no component/],
    ];
    for (const [files, tool, reason] of table) {
      const r = await planned(write(sandbox(), files), {}, tool);
      assert.equal(r.problems.length, 1);
      assert.match(r.problems[0], reason);
      assert.deepEqual(r.subjects[0].documents, []);
    }
  },

  async 'a failed SBOM does not stop the provenance'() {
    const root = write(sandbox(), { 'package.json': UI, 'bundle.json': {} });
    const r = await planned(root, { provenanceBundle: 'bundle.json' });
    assert.equal(r.problems.length, 1);
    assert.deepEqual(r.subjects[0].documents.map((d) => d.kind), ['provenance']);
  },

  async 'an SBOM of your own is attached as it is, and a missing one is a problem'() {
    const root = write(sandbox(), { 'package.json': UI, 'my.json': { spdxVersion: 'SPDX-2.3' } });
    const r = await planned(root, { sbomFile: 'my.json' });
    assert.deepEqual(r.subjects[0].documents, [{ kind: 'SBOM', file: path.join(root, 'my.json') }]);
    assert.match((await planned(root, { sbomFile: 'gone.json' })).problems[0], /gone\.json does not exist/);
  },

  async 'a mistake in the inputs fails the step'() {
    const root = write(sandbox(), { 'package.json': UI });
    const table = [
      [{ ecosystem: 'maven' }, /does not support ecosystem 'maven'/],
      [{ ecosystem: 'pypi' }, /no pyproject\.toml/],
      [{ ecosystem: 'pypi', packages: 'a' }, /for pypi use one step per package/],
      [{ ecosystem: 'pypi', vexFiles: 'v' }, /vex-files is for npm and cargo/],
      [{ ecosystem: 'pypi', signProvenanceFiles: 'd' }, /sign-provenance-files is for npm and cargo/],
      [{ ecosystem: 'agent' }, /artify-cli attestation attach/],
      [{ tenant: 'a/b' }, /tenant must be/],
      [{ sbom: 'no' }, /sbom must be/],
      [{ onFailure: 'ignore' }, /on-failure must be/],
      [{ sbom: 'false' }, /nothing to attach/],
      [{ signVex: 'yes', vexFiles: 'v' }, /sign-vex must be/],
      [{ signVex: 'true' }, /vex-files is empty/],
      [{ readBack: 'yes' }, /read-back must be/],
      [{ sbomFiles: 's', sbom: 'false', packages: 'a', vexFiles: 'v' }, /remove sbom: false, packages, vex-files/],
      [{ sbomFiles: 's', sbomFile: 'x', provenanceBundle: 'b' }, /remove sbom-file, provenance-bundle/],
      [{ packages: 'a' }, /packages is for cargo/],
      [{ workingDirectory: 'gone' }, /does not exist/],
      [{ ecosystem: 'cargo' }, /no Cargo\.toml/],
    ];
    for (const [inputs, reason] of table) {
      await assert.rejects(planned(root, inputs), (err) => err instanceof ConfigError && reason.test(err.message));
    }
  },

  async 'a release attaches only the VEX documents that name it, beside its SBOM'() {
    const root = write(sandbox(), {
      'package.json': UI, 'package-lock.json': UI_LOCK,
      'vex/a.openvex.json': vexDoc(),
      'vex/b.openvex.json': vexDoc([claim({ products: [about('pkg:npm/%40acme/ui@1.1.0'), about('pkg:npm/ui@1.2.0'), about('pkg:cargo/ui@1.2.0')] })]),
      'vex/notes.json': 'not one of them',
    });
    const r = await planned(root, { vexFiles: 'vex' }, { bom: UI_BOM });
    assert.deepEqual(r.problems, []);
    assert.deepEqual(r.subjects[0].documents.map((d) => d.kind), ['SBOM', 'VEX vex/a.openvex.json']);
    assert.equal(r.subjects[0].documents[1].file, path.join(root, 'vex/a.openvex.json'), 'not the file as it was written');

    // The same name and version in the other registry is another package.
    const twin = { name: 'ui', version: '1.2.0' };
    write(root, { 'package.json': twin, 'own.json': { ...UI_BOM, metadata: {} } });
    const other = await planned(root, { vexFiles: 'vex/b.openvex.json', sbomFile: 'own.json' });
    assert.equal(other.subjects[0].documents.length, 2);
    write(root, { 'c.json': vexDoc([claim({ products: [about('pkg:cargo/ui@1.2.0'), about('pkg:cargo/ui@1.1.0')] })]) });
    const warnings = [];
    const crate = await planned(root, { vexFiles: 'c.json', sbomFile: 'own.json' }, { warn: (l) => warnings.push(l) });
    assert.equal(crate.subjects[0].documents.length, 1);
    write(root, { 'c.json': vexDoc([claim({ products: [about('pkg:cargo/ui@1.1.0')] })]) });
    await planned(root, { vexFiles: 'c.json', sbomFile: 'own.json' }, { warn: (l) => warnings.push(l) });
    assert.deepEqual(warnings, []);
    write(root, { 'package.json': UI });

    write(root, { 'empty/x': '' });
    const none = await planned(root, { vexFiles: 'empty\n' }, { bom: UI_BOM });
    assert.deepEqual([none.problems, none.subjects[0].documents.length], [[], 1]);
  },

  async 'a claim about an older version is not carried over: it warns while the component is still there'() {
    const old = claim({ products: [about('pkg:npm/@acme/ui@1.1.0')] });
    const warned = async (statements, bom = UI_BOM) => {
      const root = write(sandbox(), { 'package.json': UI, 'package-lock.json': UI_LOCK, 'v.json': vexDoc(statements) });
      const lines = [];
      const r = await planned(root, { vexFiles: 'v.json' }, { bom, warn: (l) => lines.push(l) });
      assert.deepEqual(r.problems, []);
      return { lines, documents: r.subjects[0].documents.length };
    };
    const { lines, documents } = await warned([old]);
    assert.equal(documents, 1);
    assert.equal(lines.length, 1);
    assert.match(lines[0], /@acme\/ui@1\.2\.0 still contains .*GHSA-1 in pkg:npm\/ms@2\.1\.3.*holds for 1\.2\.0/);
    assert.deepEqual((await warned([old, claim()])).lines, [], 'warned about a claim that was reviewed');
    assert.equal((await warned([old, claim({ vulnerability: { name: 'GHSA-2' } })])).lines.length, 1, 'another claim hid it');
    assert.deepEqual((await warned([claim({ products: [about('pkg:npm/@acme/ui@1.1.0', 'pkg:npm/ms@2.0.0')] })])).lines, [], 'the component is gone');
    assert.deepEqual((await warned([claim({ products: [about('pkg:npm/@acme/other@1.1.0')] })])).lines, []);
    assert.deepEqual((await warned([old, claim({ vulnerability: { name: 'ghsa-1' } })])).lines, [], 'the store ignores case');
    assert.deepEqual((await warned([{ ...old, status: 'affected', justification: undefined, impact_statement: undefined, action_statement: 'x' }])).lines, []);
  },

  async 'the look-again warning reads an SBOM of your own in any format, and reaches the job'() {
    const spdx2 = { spdxVersion: 'SPDX-2.3', packages: [{ externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:npm/ms@2.1.3' }] }] };
    const spdx3 = { '@graph': [{ software_packageUrl: 'pkg:npm/ms@2.1.3?x=y' }] };
    const nested = { components: [{ purl: 'pkg:npm/a@1.0.0', components: [{ purl: 'pkg:npm/ms@2.1.3' }] }] };
    const crate = { components: [{ purl: 'pkg:cargo/serde_json@1.0.0' }, { purl: 'pkg:npm/%zz' }] };
    for (const [bom, part] of [[spdx2], [spdx3], [nested], [crate, 'pkg:cargo/Serde-Json@1.0.0']]) {
      const root = write(sandbox(), { 'package.json': UI, 'bom.json': bom, 'v.json': vexDoc([claim({ products: [about('pkg:npm/@acme/ui@1.1.0', part)] })]) });
      const out = coreStub();
      await withEnv({
        RUNNER_TEMP: sandbox(), GITHUB_WORKSPACE: root, ATTEST_ECOSYSTEM: 'npm', ATTEST_TENANT: 'acme', ATTEST_SBOM_FILE: 'bom.json', ATTEST_VEX_FILES: 'v.json',
      }, () => planRun({ core: out.core }));
      assert.equal(out.failed, null);
      assert.match(out.warnings.join(), /still contains/, JSON.stringify(bom));
    }
  },

  async 'VEX alone goes to every version it names in this ecosystem, without a package in the checkout'() {
    const root = write(sandbox(), {
      'vex/a.openvex.json': vexDoc([
        claim({ products: [about('pkg:npm/%40acme/ui@1.0.0'), about('pkg:npm/@acme/ui@1.1.0-rc.1%2Bb'), about('pkg:cargo/acme-one@0.1.0')] }),
        claim({ vulnerability: { name: 'GHSA-2' }, products: [about('pkg:npm/%40acme/ui@1.0.0')] }),
      ]),
      'vex/b.openvex.json': vexDoc([claim({ products: [about('pkg:npm/@acme/ui@1.0.0')] })]),
    });
    const names = (r) => r.subjects.map((s) => [s.name, s.version, s.documents.length]);
    const r = await planned(root, VEX_ONLY);
    assert.deepEqual([names(r), r.problems], [[['@acme/ui', '1.0.0', 2], ['@acme/ui', '1.1.0-rc.1+b', 1]], []]);
    assert.deepEqual(names(await planned(root, { ...VEX_ONLY, vexFiles: 'vex\nvex/b.openvex.json' })), names(r), 'a file listed twice');
    const lines = [];
    const cargo = await planned(root, { ...VEX_ONLY, ecosystem: 'cargo' }, { log: (l) => lines.push(l) });
    assert.match(lines.join('\n'), /every published version it names\n.*vex\/b\.openvex\.json names no cargo package; skipped/);
    assert.deepEqual(names(cargo), [['acme-one', '0.1.0', 1]]);
    assert.match((await planned(root, { ...VEX_ONLY, ecosystem: 'cargo', vexFiles: 'vex/b.openvex.json' })).problems[0], /names a version of an? cargo package/);
    await assert.rejects(planned(root, { ...VEX_ONLY, ecosystem: 'cargo', packages: 'acme-one' }), /remove packages/);
  },

  async 'a crate is found in a VEX document under either spelling'() {
    const cargo = fakeCargo(sandbox(), [ONE, TWO]);
    write(cargo.ws, { 'v.json': vexDoc([claim({ products: [about('pkg:cargo/Acme-Two@0.2.0')] })]) });
    const r = await withEnv(cargo.env, () => planned(cargo.ws, { ecosystem: 'cargo', packages: 'acme-one acme_two', vexFiles: 'v.json' }, cargo));
    assert.deepEqual(r.subjects.map((s) => s.documents.length), [1, 2]);
  },

  async 'a VEX document the store would show wrongly is refused, and then none is attached'() {
    const product = (p) => vexDoc([claim({ products: [p] })]);
    const table = [
      ['{', /not a JSON document/],
      [vexDoc([claim()], { '@context': 'https://openvex.dev/ns' }), /not OpenVEX 0\.2\.0/],
      [vexDoc([claim()], { author: '' }), /has no author/],
      [vexDoc([claim()], { '@id': undefined }), /has no @id/],
      [vexDoc([claim()], { timestamp: undefined }), /has no timestamp/],
      [vexDoc([]), /has no statements/],
      [vexDoc([claim({ vulnerability: { name: 'GHSA-1 ' } })]), /not an id/],
      [vexDoc([claim({ vulnerability: { name: 'https://osv.dev/GHSA-1' } })]), /not an id/],
      [vexDoc([null]), /statement 1 has no vulnerability/],
      [vexDoc([claim(), claim({ status: 'fine' })]), /statement 2 has an unknown status 'fine'/],
      [vexDoc([claim({ justification: 'trust me' })]), /justification OpenVEX knows/],
      [vexDoc([claim({ impact_statement: ' ' })]), /impact_statement/],
      [vexDoc([claim({ status: 'under_investigation' })]), /still has the justification/],
      [vexDoc([claim({ status: 'fixed', justification: undefined })]), /still has the justification or impact/],
      [vexDoc([claim({ status: 'affected', justification: undefined, impact_statement: undefined })]), /action_statement/],
      [vexDoc([claim({ products: [] })]), /names no product/],
      [product({ '@id': 'pkg:npm/%40acme/ui@1.2.0' }), /cover everything/],
      [product({ '@id': 'pkg:npm/%40acme/ui@1.2.0', subcomponents: [] }), /cover everything/],
      [product('pkg:npm/%40acme/ui@1.2.0'), /product '@id'/],
      [product(about('pkg:npm/%40acme/ui')), /product '@id'/],
      [product(about('pkg:npm/%40acme/ui@1.2.0?x=y')), /product '@id'/],
      [product(about('pkg:npm/%40acme/ui@1.2.0\n')), /product '@id'/],
      [product(about('pkg:npm/%40acme/ui@1.2.0', 'pkg:npm/ms')), /subcomponent '@id'/],
      [product(about('pkg:npm/..@1.2.0')), /product '@id'/],
      ...['npm/%zz@1.0.0', 'npm/ms@2.x', 'npm/ms@^2.1.0', 'npm/ms@latest', 'npm/ms@v2.1.3', 'npm/ms@2.1.3?a=b', 'cargo/x@1.0.0/itoa', 'cargo/x@1', 'deb/x@1/y', 'deb/%zz@1']
        .map((part) => [product(about('pkg:npm/%40acme/ui@1.2.0', `pkg:${part}`)), /subcomponent '@id'/]),
      [product({ ...about('pkg:npm/%40acme/ui@1.2.0'), identifiers: { purl: 'pkg:npm/%40acme/ui' } }), /another name/],
      [product({ '@id': 'pkg:npm/%40acme/ui@1.2.0', subcomponents: [{ '@id': 'pkg:npm/ms@2.1.3', identifiers: { purl: 'pkg:npm/lodash' } }] }), /another name/],
    ];
    for (const [bad, reason] of table) {
      const root = write(sandbox(), { 'package.json': UI, 'package-lock.json': UI_LOCK, 'vex/a.openvex.json': vexDoc(), 'vex/b.openvex.json': bad });
      const alone = await planned(root, VEX_ONLY);
      assert.deepEqual(alone.subjects, []);
      assert.match(alone.problems.join(), reason);
      assert.match(alone.problems.join(), /vex\/b\.openvex\.json/);
    }
    const root = write(sandbox(), { 'package.json': UI, 'package-lock.json': UI_LOCK });
    const r = await planned(root, { vexFiles: 'gone' }, { bom: UI_BOM });
    assert.match(r.problems[0], /vex-files gone does not exist/);
    assert.equal(r.subjects[0].documents.length, 1, 'the SBOM went too');
    for (const justification of ['component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path',
      'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist']) {
      const same = { '@id': 'pkg:npm/JSONStream@1.0.0', identifiers: { purl: 'pkg:npm/JSONStream@1.0.0', cpe23: 'x' } };
      write(root, { 'v.json': vexDoc([claim({ justification, products: [{ '@id': 'pkg:npm/ui@1.2.0', subcomponents: [same, { '@id': 'pkg:deb/debian/zlib@1.3?arch=amd64' }] }] })]) });
      assert.deepEqual((await planned(root, { ...VEX_ONLY, vexFiles: 'v.json' })).problems, [], justification);
    }
    for (const status of ['affected', 'fixed', 'under_investigation']) {
      write(root, { 'v.json': vexDoc([claim({ status, justification: undefined, impact_statement: undefined, action_statement: 'upgrade' })]) });
      assert.deepEqual((await planned(root, { ...VEX_ONLY, vexFiles: 'v.json' })).problems, [], status);
    }
  },

  async 'every named crate of a cargo workspace gets its own SBOM, without the checkout path'() {
    const root = sandbox();
    const cargo = fakeCargo(root, [ONE, TWO]);
    const r = await withEnv({ ...cargo.env, ...CREDENTIALS }, () =>
      planned(cargo.ws, { ecosystem: 'cargo', packages: 'acme-one,\nacme_two' }, cargo));
    assert.deepEqual(r.problems, []);
    assert.deepEqual(r.subjects.map((s) => s.name), ['acme-one', 'acme_two']);
    assert.equal(r.document(1).metadata.component['bom-ref'], 'path+file:///two#0.2.0');
    assertNoToken(r.seen());
    assert.equal(r.seen().env.CARGO_NET_OFFLINE, 'true');
    assert.deepEqual(fs.readdirSync(path.join(cargo.ws, 'one')), ['Cargo.toml'], 'left a file in the checkout');
    const log = fs.readFileSync(path.join(root, 'cargo.log'), 'utf8').trim().split('\n').map(JSON.parse);
    assert.deepEqual([...new Set(log.filter((l) => l.env.ARTIFY_TOKEN).map((l) => l.command))], ['fetch']);
  },

  async 'a cargo workspace with several publishable crates asks which, and one is enough'() {
    const root = sandbox();
    const cargo = fakeCargo(root, [ONE, TWO]);
    await withEnv(cargo.env, () => assert.rejects(planned(cargo.ws, { ecosystem: 'cargo' }, cargo), /acme-one, acme_two.*packages/));
    await withEnv(cargo.env, () => assert.rejects(planned(cargo.ws, { ecosystem: 'cargo', packages: 'nope' }, cargo), /names nope/));
    const inCrate = await withEnv(cargo.env, () => planned(cargo.ws, { ecosystem: 'cargo', workingDirectory: 'two' }, cargo));
    assert.deepEqual(inCrate.subjects.map((s) => s.name), ['acme_two']);
    const single = fakeCargo(sandbox(), [ONE, { ...TWO, publish: [] }]);
    const r = await withEnv(single.env, () => planned(single.ws, { ecosystem: 'cargo' }, single));
    assert.deepEqual(r.subjects.map((s) => s.name), ['acme-one']);
  },

  'the generator\'s CARGO_HOME has the registries but no credentials'() {
    const root = write(sandbox(), {
      'cargo/credentials.toml': `[registries.artify]\ntoken = "${SECRET}"`,
      'cargo/config.toml': `[registries.artify]\nindex = "sparse+https://x/"\ntoken = "${SECRET}"\n[registries]\nb = { index = "y", token = '${SECRET}' }`,
      'cargo/registry/cache/a': '', 'home/x': '',
    });
    const env = cargoEnv(path.join(root, 'home'), { CARGO_HOME: path.join(root, 'cargo'), CARGO_REGISTRIES_ARTIFY_INDEX: 'i', CARGO_REGISTRIES_ARTIFY_TOKEN: SECRET });
    assert.deepEqual(fs.readdirSync(env.CARGO_HOME).sort(), ['config.toml', 'git', 'registry']);
    // Crates downloaded after this point are seen too, on a runner that had none.
    write(root, { 'cargo/git/db/later': '' });
    assert.ok(fs.existsSync(path.join(env.CARGO_HOME, 'git/db/later')));
    const config = fs.readFileSync(path.join(env.CARGO_HOME, 'config.toml'), 'utf8');
    assert.ok(!config.includes(SECRET) && config.includes('index = "sparse+https://x/"') && config.includes('index = "y"'));
    assert.equal(env.CARGO_REGISTRIES_ARTIFY_INDEX, 'i');
    assertNoToken(env);
  },

  async 'a tool that does not match its hash is never run'() {
    const s = store([{ status: 200, body: 'not npm' }]);
    await assert.rejects(fetchTool('npm', sandbox(), {}, s.io), /does not match its pinned hash/);
    for (const targets of Object.values(TOOLS)) {
      for (const t of Object.values(targets)) assert.match(t.integrity, /^sha(256-[\w+/]{43}=|512-[\w+/]{86}==)$/);
    }
  },

  'package names are encoded as one path segment'() {
    const url = (name, base = '') => storeUrl(base, { tenant: 'acme', ecosystem: 'npm', name, version: '1.0.0+b' });
    assert.equal(url('@acme/ui'), 'https://attestations.artify.monster/t/acme/attestations/npm/%40acme%2Fui/1.0.0%2Bb');
    assert.equal(url('ui', 'http://127.0.0.1:1/'), 'http://127.0.0.1:1/t/acme/attestations/npm/ui/1.0.0%2Bb');
    assert.throws(() => url('ui', 'http://attestations.example'), /https/);
  },

  async 'an attach PUTs the exact bytes with the token'() {
    const s = store([{ status: 201 }]);
    const r = await attachAll(onePlan(), TARGET, s.io);
    assert.deepEqual(r, { done: ['SBOM of @acme/ui@1.2.0 attached'], problems: [] });
    const [{ init }] = s.calls;
    assert.equal(init.method, 'PUT');
    assert.equal(init.headers.authorization, `Bearer ${SECRET}`);
    assert.equal(init.redirect, 'manual');
    assert.equal(init.body.toString(), '{"a":1}');
    assert.deepEqual((await attachAll(onePlan(), TARGET, store([{ status: 200 }]).io)).done, ['SBOM of @acme/ui@1.2.0 already attached']);
  },

  async 'a 429, a 503 and no answer are retried as an exchange is; others are not'() {
    const limited = { status: 429, body: { error: { code: 'RATE_LIMIT_EXCEEDED', retryAfter: 46 } } };
    const s = store([limited, { status: 503, headers: { 'retry-after': '3' } }, new Error('reset'), { status: 201 }]);
    assert.deepEqual((await attachAll(onePlan(), TARGET, s.io)).problems, []);
    assert.deepEqual(s.slept, [46_000, 3_000, 10_000]);

    const still = store([limited]);
    assert.match((await attachAll(onePlan(), TARGET, still.io)).problems[0], /answered 429 after 4 attempts: RATE_LIMIT_EXCEEDED/);
    assert.equal(still.calls.length, 4);
    const silent = store([new Error('reset')]);
    assert.match((await attachAll(onePlan(), TARGET, silent.io)).problems[0], /no answer after 4 attempt/);

    for (const status of [302, 400, 401, 403, 404, 409, 413, 415, 422]) {
      const once = store([{ status }]);
      assert.equal((await attachAll(onePlan(), TARGET, once.io)).problems.length, 1);
      assert.equal(once.calls.length, 1, `retried a ${status}`);
    }
  },

  async 'any server error is retried, and a lasting one is a problem'() {
    for (const status of [500, 502, 504, 520, 522, 524]) {
      const s = store([{ status }, { status: 201 }]);
      const { done, problems } = await attachAll(onePlan(), TARGET, s.io);
      assert.deepEqual([done, problems, s.calls.length], [['SBOM of @acme/ui@1.2.0 attached'], [], 2], `${status}`);
    }
    const lasting = store([{ status: 500 }]);
    const { done, problems } = await attachAll(onePlan(), TARGET, lasting.io);
    assert.deepEqual([done, lasting.calls.length], [[], 4]);
    assert.match(problems[0], /the store answered 500 after 4 attempts/);
  },

  async 'a 200 or 201 counts only when the store says the document is indexed'() {
    for (const status of [200, 201]) {
      for (const body of ['<html>sign in</html>', 'null', {}, { indexed: false }, { indexed: 'true' }]) {
        const { done, problems } = await attachAll(onePlan(), TARGET, store([{ status, body }]).io);
        assert.deepEqual(done, [], `${status} ${JSON.stringify(body)}`);
        assert.match(problems[0], /did not confirm the document is indexed/);
      }
    }
  },

  async 'a 404 and a 422 say what to do, in the store\'s words too, and the rest is still attached'() {
    const p = onePlan('provenance');
    p.subjects[0].documents.push({ ...p.subjects[0].documents[0], kind: 'SBOM' });
    const s = store([{ status: 422, body: { error: 'subject_mismatch', message: 'digest x is not y' } }, { status: 201 }]);
    const r = await attachAll(p, TARGET, s.io);
    assert.match(r.problems[0], /^provenance of @acme\/ui@1\.2\.0 not attached.*422: subject_mismatch: digest x is not y.*exact file/);
    assert.deepEqual(r.done, ['SBOM of @acme/ui@1.2.0 attached']);
    const missing = await attachAll(onePlan(), TARGET, store([{ status: 404, body: { error: 'not_found', message: 'none' } }]).io);
    assert.match(missing.problems[0], /404: not_found: none.*after the publish step/);
  },

  async 'a generated SBOM about another crate is not attached'() {
    const cargo = fakeCargo(sandbox(), [{ ...ONE, bomName: 'other' }]);
    const r = await withEnv(cargo.env, () => planned(cargo.ws, { ecosystem: 'cargo', packages: 'acme-one' }, cargo));
    assert.match(r.problems[0], /SBOM of acme-one@0\.1\.0 says it is about other@0\.1\.0/);
    assert.deepEqual(r.subjects[0].documents, []);
  },

  async 'a Python project is planned under the name and version the store knows, from uv.lock'() {
    const above = sandbox();
    const root = write(path.join(above, 'ws'), {
      'uv.lock': '', 'pkgs/a/pyproject.toml': '# x\n[project]  # y\nversion = \'1.0.0-beta1\'\nname = "Acme.-Py_x" # z\ndependencies = [\n  # why\n  "six",\n]\n[tool.x]\nname = "no"\n',
    });
    const bom = bomOf({ name: 'acme-py-x', version: '1.0.0b1' }, [{ name: 'six', version: '1.17.0', purl: 'pkg:pypi/six@1.17.0' }]);
    const go = (over = bom) => withEnv(CREDENTIALS, () => planned(root, { ecosystem: 'pypi', workingDirectory: 'pkgs/a' }, { bom: over }));
    const r = await go();
    assert.deepEqual(r.problems, []);
    assert.deepEqual([r.subjects[0].name, r.subjects[0].version, r.subjects[0].written], ['acme-py-x', '1.0.0b1', '1.0.0-beta1']);
    assert.ok(!('serialNumber' in r.document()) && !('timestamp' in r.document().metadata));
    const seen = r.seen();
    assertNoToken(seen);
    assert.equal(seen.env.UV_OFFLINE, '1');
    for (const arg of ['--frozen', '--no-config', '--no-default-groups']) assert.ok(seen.args.includes(arg), arg);
    assert.equal(seen.args[seen.args.indexOf('--package') + 1], 'acme-py-x');

    // A lockfile that is behind the manifest describes something else.
    assert.match((await go(bomOf({ name: 'acme-py-x', version: '0.9' }, bom.components))).problems[0], /uv\.lock is about acme-py-x@0\.9, but pyproject\.toml says acme-py-x@1\.0\.0b1/);
    assert.match((await go(bomOf({ name: 'other', version: '1.0.0b1' }, bom.components))).problems[0], /uv\.lock is about other/);
    // uv leaves out what no supported Python needs, so none can be right.
    assert.deepEqual((await go({ ...bom, components: [] })).problems, []);
    fs.rmSync(path.join(root, 'uv.lock'));
    assert.match((await go()).problems[0], /no lockfile in .*lockfile.*sbom-file/);
    // One above the workspace is another project's.
    write(above, { 'uv.lock': '' });
    assert.match((await go()).problems[0], /no lockfile in/);
  },

  async 'a password or signed query in uv.lock does not reach the SBOM'() {
    const root = write(sandbox(), { 'uv.lock': '', 'pyproject.toml': '[project]\nname = "a"\nversion = "1"\n' });
    const kept = 'pkg:pypi/k@1?repository_url=https://pypi.example/simple/';
    const purls = [
      // The first two are as uv 0.11.32 writes them.
      'pkg:pypi/r@1?download_url=https://user:pw%2526x&SECRET%40h.example/r-1.whl%3FExpires%3D9&Signature%3DSECRET&Key-Pair-Id%3DSECRET',
      `pkg:pypi/v@1?vcs_url=https://SECRET%40h.example/r.git%3Fsubdirectory%3Dx&rev%3Dmain%23${'3481c0a0'.repeat(5)}`,
      'pkg:pypi/g@1?download_url=https://SECRET%40h.example/g.whl%23SECRET&repository_url=https://u:SECRET@h.example/simple',
      kept, 'pkg:pypi/p@1',
    ];
    const r = await planned(root, { ecosystem: 'pypi' }, { bom: bomOf({ name: 'a', version: '1' }, purls.map((purl, i) => ({ name: `n${i}`, version: '1', purl }))) });
    assert.deepEqual(r.problems, []);
    assert.doesNotMatch(JSON.stringify(r.document()), /SECRET/);
    assert.deepEqual(r.document().components.map((c) => decodeURIComponent(c.purl)), [
      'pkg:pypi/r@1?download_url=https://h.example/r-1.whl',
      `pkg:pypi/v@1?vcs_url=https://h.example/r.git#${'3481c0a0'.repeat(5)}`,
      'pkg:pypi/g@1?download_url=https://h.example/g.whl&repository_url=https://h.example/simple',
      kept, 'pkg:pypi/p@1',
    ]);
  },

  'a long comment or many blank lines in pyproject.toml do not hang the step'() {
    const root = write(sandbox(), { 'pyproject.toml': `[project]\nname = "a"\nversion = "1"\n${'\n'.repeat(1e5)}dependencies = [\n  # ${'#'.repeat(5000)}\n]\n` });
    const start = Date.now();
    assert.equal(pypiSubject(root).name, 'a');
    assert.ok(Date.now() - start < 2000);
  },

  async 'a version published as it is written is found when the normal form is not'() {
    const root = write(sandbox(), { 'bom.json': bomOf({ name: 'a', version: '1.0-beta1' }, []) });
    const { subjects } = await planned(root, { ecosystem: 'pypi', sbomFiles: 'bom.json' });
    const go = async (answers, target = {}) => {
      const s = store(answers);
      return { ...(await attachAll({ subjects, problems: [] }, { ...TARGET, ecosystem: 'pypi', ...target }, s.io)), urls: s.calls.map((c) => c.url.split('/').at(-1)) };
    };
    const ok = { status: 201, body: { indexed: true } };
    const missing = { status: 404, body: { error: 'not_found' } };
    assert.deepEqual((await go([ok])).urls, ['1.0b1']);
    const second = await go([missing, ok]);
    assert.deepEqual([second.urls, second.problems], [['1.0b1', '1.0-beta1'], []]);
    // The read-back asks where the document went.
    const digest = require('node:crypto').createHash('sha256').update(fs.readFileSync(path.join(root, 'bom.json'))).digest('hex');
    const back = await go([missing, ok, { status: 200, body: { attestations: [{ indexed: true, attestationDigest: digest }] } }], { confirm: true });
    assert.deepEqual([back.urls, back.problems], [['1.0b1', '1.0-beta1', '1.0-beta1'], []]);
    assert.match((await go([missing, missing])).problems[0], /answered 404/);
    assert.equal((await go([{ status: 403, body: {} }])).urls.length, 1);
  },

  async 'every Python lockfile gives what a plain install needs'() {
    const manifest = { project: { name: 'acme', version: '1.0', dependencies: ['Requests[socks]>=2', "colorama; sys_platform == 'win32'"] } };
    const pyproject = (m = manifest) => `[project]\nname = "acme"\nversion = "1.0"\n#JSON ${JSON.stringify(m)}`;
    const toml = (data) => `#JSON ${JSON.stringify(data)}`;
    const go = async (files, { lockfile = '', ecosystem = 'pypi', m } = {}) => {
      const warnings = [];
      const root = write(sandbox(), { 'pyproject.toml': pyproject(m), ...files });
      const r = await withEnv(CREDENTIALS, () => planned(root, { ecosystem, lockfile }, { warn: (w) => warnings.push(w) }));
      const bom = r.problems.length === 0 ? r.document() : {};
      return { problem: r.problems[0], purls: bom.components?.map((c) => c.purl ?? c['bom-ref']), bom, warnings };
    };
    const all = ['pkg:pypi/pysocks@1.7.1', 'pkg:pypi/requests@2.32.3', 'pkg:pypi/six@1.17.0?repository_url=https%3A%2F%2Fpypi.example%2Fsimple'];
    const secret = `https://u:${SECRET}@pypi.example/simple`;
    const main = { optional: false, groups: ['main'] };
    const poetry = (over = {}) => ({ package: [
      { name: 'requests', version: '2.32.3', ...main, dependencies: { PySocks: { version: '*', optional: true }, nose: { version: '*', optional: true }, six: '*' }, extras: { socks: ['PySocks (>=1.5.6)'], other: ['nose'] }, ...over },
      { name: 'PySocks', version: '1.7.1', ...main, ...over },
      { name: 'six', version: '1.17.0', ...main, source: { type: 'legacy', url: secret, reference: 'x' }, ...over },
      { name: 'nose', version: '1', optional: true, groups: ['main'], ...over },
      { name: 'pytest', version: '8.0', optional: false, groups: ['dev'], ...over },
    ] });
    const pin = { requests: '2.32.3', PySocks: '1.7.1' };
    const table = {
      'poetry.lock': toml(poetry()),
      // Poetry 1 names no groups.
      'poetry.lock ': toml(poetry({ groups: undefined })),
      'pdm.lock': toml({ package: [
        ...Object.entries(pin).map(([name, version]) => ({ name, version, groups: ['default', 'dev'] })),
        { name: 'requests', version: '2.32.3', extras: ['socks'], groups: ['default'] },
        { name: 'six', version: '1.17.0', groups: ['default'] }, { name: 'pytest', version: '8.0', groups: ['dev'] },
      ] }),
      'Pipfile.lock': JSON.stringify({
        _meta: { sources: [{ name: 'pypi', url: 'https://pypi.org/simple' }, { name: 'x', url: secret }] },
        default: { requests: { version: '==2.32.3', index: 'pypi' }, pysocks: { version: '==1.7.1' }, six: { version: '==1.17.0', index: 'x' } },
        develop: { pytest: { version: '==8.0' } },
      }),
      'pylock.toml': toml({ 'lock-version': '1.0', 'default-groups': ['default'], packages: [
        { name: 'requests', version: '2.32.3', marker: '"default" in dependency_groups', index: 'https://pypi.org/simple' },
        { name: 'pysocks', version: '1.7.1', marker: 'python_version >= "3.10"' }, { name: 'six', version: '1.17.0', index: secret },
        { name: 'pytest', version: '8.0', marker: '"dev" in dependency_groups' }, { name: 'nose', version: '1', marker: '"x" in extras' },
      ] }),
    };
    for (const [file, text] of Object.entries(table)) {
      const r = await go({ [file.trim()]: text });
      assert.equal(r.problem, undefined, file);
      assert.deepEqual(r.purls, file === 'pdm.lock' ? [...all.slice(0, 2), 'pkg:pypi/six@1.17.0'] : all, file);
      assert.doesNotMatch(JSON.stringify(r.bom), new RegExp(SECRET));
      // Only a pylock.toml can be for one platform, and lacks colorama without saying why.
      assert.equal(r.bom.compositions?.[0].aggregate, file === 'pylock.toml' ? 'unknown' : undefined);
      assert.equal(r.warnings.length, 1);
      assert.match(r.warnings[0], file === 'pylock.toml' ? /may not list every package: it lacks colorama/ : /does not list colorama/);
      assert.equal(r.bom.metadata.component.purl, 'pkg:pypi/acme@1.0');
    }

    // Poetry 1's own table, and an extra that only another package asks for.
    const old = { tool: { poetry: { name: 'acme', version: '1.0', dependencies: { python: '^3.10', http: '^1', nose: { version: '1', optional: true } } } } };
    const chained = poetry({ groups: undefined });
    chained.package.push({ name: 'http', version: '1.0', dependencies: { requests: { version: '*', extras: ['socks'] } } });
    assert.deepEqual((await go({ 'poetry.lock': toml(chained) }, { m: old })).purls, ['pkg:pypi/http@1.0', ...all]);
    old.tool.poetry.dependencies = { requests: { version: '^2', extras: ['socks'] } };
    assert.deepEqual((await go({ 'poetry.lock': table['poetry.lock '] }, { m: old })).purls, all);

    // An extra that names others of its own package, in another spelling.
    const nested = poetry({ groups: undefined });
    nested.package[0].extras = { socks: ['PySocks'], 'all-of-it': ['requests[socks]', 'requests[all-of-it]'] };
    old.tool.poetry.dependencies = { requests: { version: '^2', extras: ['All_of.it'] } };
    assert.deepEqual((await go({ 'poetry.lock': toml(nested) }, { m: old })).purls, all);
    // Poetry 2: needed by an extra and by the development group, so not `optional`.
    const both = poetry();
    both.package.push({ name: 'click', version: '8', optional: false, groups: ['main', 'dev'], markers: { main: 'extra == "x"' } },
      { name: 'tqdm', version: '4', optional: false, groups: ['main'], markers: 'extra == "x" and os_name == "nt"' });
    assert.deepEqual((await go({ 'poetry.lock': toml(both) })).purls, all);
    // Pipenv takes what names no index from the first source.
    const corp = { _meta: { sources: [{ name: 'corp', url: secret }] }, default: { requests: { version: '==2.32.3', index: 'corp' }, idna: { version: '==3.7' } } };
    assert.ok((await go({ 'Pipfile.lock': JSON.stringify(corp) })).purls.every((u) => u.includes('pypi.example')));

    // A source other than an index is listed, without a package URL.
    const git = await go({ 'poetry.lock': toml({ package: [{ name: 'requests', version: '2.32.3', ...main, source: { type: 'git', url: secret } }] }) });
    assert.deepEqual(git.purls, ['requests@2.32.3']);

    // Asserted, not guessed: which lockfile counts, and that a requirements file is one.
    assert.match((await go({ 'poetry.lock': table['poetry.lock'], 'uv.lock': '' })).problem, /has uv\.lock and poetry\.lock; say which/);
    assert.deepEqual((await go({ 'poetry.lock': table['poetry.lock'], 'uv.lock': '' }, { lockfile: 'poetry.lock' })).purls, all);
    assert.match((await go({ 'requirements.txt': 'requests==1' })).problem, /no lockfile in/);
    assert.match((await go({ 'yarn.lock': '' }, { lockfile: 'yarn.lock' })).problem, /none that this action reads/);
    assert.match((await go({}, { lockfile: 'gone.txt' })).problem, /does not exist/);
    await assert.rejects(go({}, { lockfile: 'x', ecosystem: 'npm' }), /lockfile says what to generate/);

    // uv is not told which uv.lock to read, so another one cannot be named.
    assert.match((await go({ 'uv.lock': '', 'b/uv.lock': '' }, { lockfile: 'b/uv.lock' })).problem, /is not the uv\.lock of the project/);
    assert.match((await go({ 'b/uv.lock': '' }, { lockfile: 'b/uv.lock' })).problem, /is not the uv\.lock of the project/);

    // No message quotes a file: it can hold a password.
    const broken = await go({ 'Pipfile.lock': `{"a": "${SECRET}" <<<` });
    assert.match(broken.problem, /not valid JSON/);
    assert.doesNotMatch(broken.problem, new RegExp(SECRET));

    // A range that no longer allows what is locked.
    const range = (d, tool) => ({ project: { ...manifest.project, dependencies: ['requests', 'six', d] }, tool });
    for (const file of ['poetry.lock', 'pdm.lock', 'Pipfile.lock', 'pylock.toml']) {
      assert.match((await go({ [file]: table[file] }, { m: range('Six (>=2,<3)') })).problem, /versions that pyproject\.toml does not allow: six 1\.17\.0 \(pyproject\.toml: \(>=2,<3\)\)/, file);
      assert.equal((await go({ [file]: table[file] }, { m: range('six>=1.16,!=1.16.1') })).problem, undefined, file);
    }
    assert.match((await go({ 'poetry.lock': table['poetry.lock'] }, { m: range("six>=2; os_name == 'nt'") })).warnings[0], /unless no platform/);
    assert.equal((await go({ 'pdm.lock': table['pdm.lock'] }, { m: range('six>=2', { pdm: { resolution: { overrides: { six: '1.17.0' } } } }) })).problem, undefined);
    old.tool.poetry.dependencies = { requests: '^2', six: '^2' };
    assert.match((await go({ 'poetry.lock': table['poetry.lock'] }, { m: old })).problem, /six 1\.17\.0 \(pyproject\.toml: \^2\)/);

    // What uv is told to replace, leave out, or take from elsewhere.
    const uv = (tool, dependencies = ['six>=2', 'idna']) => ({ project: { ...manifest.project, dependencies }, tool: { uv: tool } });
    const uvGo = async (m, root) => {
      const ws = write(sandbox(), { 'uv.lock': '', 'pyproject.toml': `[project]\nname = "root"\nversion = "1"\n#JSON ${JSON.stringify(root ?? {})}`, 'app/pyproject.toml': pyproject(m) });
      const warnings = [];
      const listed = bomOf({ name: 'acme', version: '1.0' }, [{ name: 'six', version: '1.17.0' }]);
      const result = await planned(ws, { ecosystem: 'pypi', workingDirectory: 'app' }, { bom: listed, warn: (w) => warnings.push(w) });
      return { problem: result.problems[0], warnings };
    };
    assert.match((await uvGo(uv({}, ['six>=2']))).problem, /does not allow: six/);
    assert.match((await uvGo(uv({}, ['six', 'idna']))).problem, /does not list idna/);
    const told = { 'override-dependencies': ['six==1.17.0'], 'exclude-dependencies': ['idna'] };
    assert.equal((await uvGo(uv(told))).problem, undefined);
    assert.equal((await uvGo(uv({}), uv(told))).problem, undefined, 'the root of a workspace says it for its members');
    for (const from of [{ path: 'lib' }, { workspace: true }, [{ git: 'x', marker: 'y' }]]) assert.equal((await uvGo(uv({ sources: { Six: from } }, ['six>=2']))).problem, undefined);
    assert.match((await uvGo(uv({ sources: { six: { index: 'x' } } }, ['six>=2']))).problem, /does not allow/);
    assert.match((await uvGo(uv({}, ['six', "colorama; sys_platform == 'win32'"]))).warnings[0], /does not list colorama, which pyproject\.toml requires for some platforms/);
    old.tool.poetry.dependencies = { Python: '^3.10', six: '^1' };
    assert.equal((await go({ 'poetry.lock': table['poetry.lock'] }, { m: old })).problem, undefined);

    // Found or named, a link does not lead out of the workspace.
    const outside = write(sandbox(), { 'pdm.lock': table['pdm.lock'] });
    const linked = write(sandbox(), { 'pyproject.toml': pyproject() });
    fs.symlinkSync(path.join(outside, 'pdm.lock'), path.join(linked, 'pdm.lock'));
    for (const lockfile of ['', 'pdm.lock']) assert.match((await planned(linked, { ecosystem: 'pypi', lockfile })).problems[0], /outside the workspace/);

    // Behind the manifest.
    const more = { project: { ...manifest.project, dependencies: ['requests', 'Flask_X>=1', "tomli; python_version < '3.11'"] } };
    assert.match((await go({ 'poetry.lock': table['poetry.lock'] }, { m: more })).problem, /poetry\.lock does not list flask-x, which pyproject\.toml requires/);
    assert.match((await go({ 'pdm.lock': table['pdm.lock'] }, { m: { project: { name: 'acme', version: '2.0' } } })).problem, /is about acme@2\.0, not acme@1\.0/);
  },

  async 'a requirements file has to pin every line'() {
    const go = async (files) => {
      const warnings = [];
      const root = write(sandbox(), { 'pyproject.toml': '[project]\nname = "acme"\nversion = "1.0"\n', ...files });
      const r = await planned(root, { ecosystem: 'pypi', lockfile: 'req/r.txt' }, { warn: (w) => warnings.push(w) });
      return { problem: r.problems[0], warnings, bom: r.problems.length === 0 ? r.document() : {} };
    };
    const names = (r) => r.bom.components.map((c) => c['bom-ref'].replace('pkg:pypi/', ''));
    const hash = `--hash=sha256:${'a'.repeat(64)}`;
    const whole = await go({
      'req/r.txt': `# top\n--index-url https://u:${SECRET}@pypi.example/simple\n-r more.txt\n-e .\nSix==1.17.0 \\\n    ${hash} \\\n    ${hash}\n    # via x\n`,
      'req/more.txt': `-r r.txt\nzope.interface[x]===7.0 ; python_version >= "3.8" ${hash}  # why\n`,
    });
    assert.equal(whole.problem, undefined);
    assert.deepEqual(names(whole), ['six', 'zope-interface'].map((n, i) => `${n}@${['1.17.0', '7.0'][i]}?repository_url=https%3A%2F%2Fpypi.example%2Fsimple`));
    assert.deepEqual([whole.warnings, whole.bom.compositions], [[], undefined]);

    const loose = await go({ 'req/r.txt': 'six==1.17.0\nmine @ https://x.example/mine.whl\n' });
    assert.deepEqual(names(loose), ['mine@source', 'six@1.17.0']);
    assert.equal(loose.bom.compositions[0].aggregate, 'unknown');
    assert.match(loose.warnings[0], /no hashes/);

    // As pip joins lines: a comment that ends in a backslash goes no further.
    assert.deepEqual(names(await go({ 'req/r.txt': '\ufeffsix==1.17.0\r\n# C:\\tmp\\\r\nidna==3.7 # x \\\r\nmore==1\r\n' })), ['idna@3.7', 'more@1', 'six@1.17.0']);
    assert.deepEqual(names(await go({ 'req/r.txt': `--pre --index-url "https://pypi.example/simple" --trusted-host x\nsix==1 ${hash}\n` })), ['six@1?repository_url=https%3A%2F%2Fpypi.example%2Fsimple']);
    assert.deepEqual(names(await go({ 'req/r.txt': '-i https://a.example/s\n--extra-index-url https://b.example/s\nsix==1\n' })), ['six@1']);
    for (const url of ['https://${HOST}/simple', 'nowhere']) assert.match((await go({ 'req/r.txt': `-i ${url}\nsix==1\n` })).problem, /line 1 of req\/r\.txt has an index URL that cannot be read/);
    assert.equal((await go({ 'req/r.txt': '-i https://${USER}:${PASS}@a.example/s\nsix==1\n' })).problem, undefined);
    for (const line of [`https://u:${SECRET}@x.example/a.whl`, `-e git+https://u:${SECRET}@x.example/a`, `-r https://u:${SECRET}@x.example/a.txt`]) {
      const { problem } = await go({ 'req/r.txt': `six==1\n${line}\n` });
      assert.match(problem, /line 2 of req\/r\.txt/);
      assert.doesNotMatch(problem, new RegExp(SECRET));
    }
    // pip freeze, after `pip install -e .`, and as PowerShell saves it.
    const frozen = await go({ 'req/r.txt': `-e git+https://u:${SECRET}@x.example/app@02e43bf7#egg=acme\n-e git+https://x.example/b@1#subdirectory=x&egg=Other_One\n-e ..\nsix==1\n` });
    assert.deepEqual(names(frozen), ['other-one@source', 'six@1']);
    assert.doesNotMatch(JSON.stringify(frozen.bom), new RegExp(SECRET));
    for (const swap of [false, true]) {
      const bytes = Buffer.from('\ufeffsix==1\r\n', 'utf16le');
      assert.deepEqual(names(await go({ 'req/r.txt': swap ? bytes.swap16() : bytes })), ['six@1']);
    }
    const start = Date.now();
    assert.match((await go({ 'req/r.txt': `a==1${' '.repeat(5e4)}x\n` })).problem, /does not name one version/);
    assert.match((await go({ 'req/r.txt': `a${'-'.repeat(1e5)}b\n` })).problem, /does not name one version/);
    assert.ok(Date.now() - start < 2000);

    for (const line of ['six', 'six>=1', 'six==1.*', 'six==1,!=1.1', 'six~=1.0', './local', '-e git+https://x.example/a', 'https://x.example/a.whl']) {
      assert.match((await go({ 'req/r.txt': `idna==3.7\n${line}\n` })).problem ?? 'accepted', /does not name one version|names no version/, line);
    }
    assert.match((await go({ 'req/r.txt': '-r ../../../../../../../../etc/passwd\n' })).problem, /outside the workspace/);
  },

  async 'what a tool says about a lockfile is shown without its passwords'() {
    const root = write(sandbox(), { 'uv.lock': '', 'pyproject.toml': '[project]\nname = "a"\nversion = "1"\n' });
    const r = await planned(root, { ecosystem: 'pypi' }, { fail: `error at line 5: url = "https://u:${SECRET}@h.example/a.whl?sig=${SECRET}"` });
    assert.match(r.problems[0], /line 5: url = "https:\/\/h\.example\/a\.whl"/);
    assert.doesNotMatch(r.problems[0], new RegExp(SECRET));
    for (const fail of [`at https://u:it's/${SECRET}@h.example/a`, `TOML parse error\n  |\n7 | password = "${SECRET}"\n  |  ^\nunknown field`, `x = "https://u:${SECRET}@h.example"${'\n' + 'y'.repeat(1480)}`]) {
      const [problem] = (await planned(root, { ecosystem: 'pypi' }, { fail })).problems;
      assert.match(problem, /generator\.js failed/);
      assert.doesNotMatch(problem, new RegExp(SECRET.slice(-8)));
    }
  },

  'version ranges are read as PEP 440 and Poetry have them'() {
    // Checked against `packaging` and `poetry-core` over 55,000 pairs when it was written.
    const table = [
      ['1.2.3', '>=1.2,<2', true], ['2.0a1', '<2', false], ['2.0a1', '<2.0b1', true], ['2.0.post1', '>2', false], ['2.0.post2', '>2.post1', true], ['1.0', '==1', true],
      ['1.0+a', '==1.0', true], ['1.0', '==1.0+a', false], ['1.2.9', '==1.2.*', true], ['1.3', '!=1.2.*', true], ['1.4', '~=1.2', true], ['1.4', '~=1.2.0', false],
      ['1.10', '>1.9', true], ['1!1', '>2', true], ['1.0.dev1', '<1.0a1', true], ['1.0rc1', '>=1.0', false], ['1.0', '', true], ['1.0', '(>=1)', true], ['1.0', '>=what', true],
    ];
    for (const [version, range, expected] of table) assert.equal(satisfies(version, range), expected, `${version} ${range}`);
    const poetry = [
      ['1.9', '^1.2', true], ['2.0', '^1.2', false], ['0.3', '^0.2.3', false], ['0.0.4', '^0.0.3', false], ['0.5', '^0', true], ['1.2.9', '~1.2.3', true], ['1.3', '~1.2.3', false],
      ['1.9', '~1', true], ['1.2.3', '1.2.3', true], ['1.2.4', '1.2.3', false], ['1.2.4', '1.2.*', true], ['3.1', '^1.2 || ^3', true], ['1.5', '>= 1.2 <2.0', true], ['9', '*', true], ['1.4', '~=1.2', true],
    ];
    for (const [version, range, expected] of poetry) assert.equal(poetrySatisfies(version, range), expected, `${version} ${range}`);
  },

  'a marker decides only groups and extras'() {
    const table = [
      ['"dev" in dependency_groups', false], ["'default' in dependency_groups and python_version < '3.9'", true],
      ['"dev" in dependency_groups or "default" in dependency_groups', true], ['"x" in extras', false], ['"x" not in extras', true],
      ['("x" in extras or "dev" in dependency_groups) and os_name == "nt"', false], ['sys_platform == "win32"', true], ["'linux' in sys_platform", true],
      ['extra == "x"', false],
    ];
    for (const [marker, expected] of table) assert.equal(installed(marker, ['default']), expected, marker);
    for (const marker of ['(os_name == "nt"', 'os_name', '"a" == "b" "c"', '']) assert.throws(() => installed(marker, []), /cannot read the marker/, marker);
  },

  async 'a Python project that does not say its name and version is refused'() {
    const table = [
      ['[project]\nname = "a"\ndynamic = ["version"]\n[tool.x]\nversion = "1"\n', /no version in \[project\].*sbom-files/],
      ['[tool.poetry.x]\nname = "a"\nversion = "1"\n', /no name in \[project\] or \[tool\.poetry\]/],
      ['[project]\nname = "../a"\nversion = "1"\n', /not a Python project name and version/],
      ['[project]\nname = "a"\nversion = "latest"\n', /not a Python project name and version/],
    ];
    for (const [text, reason] of table) {
      const root = write(sandbox(), { 'pyproject.toml': text, 'uv.lock': '' });
      await assert.rejects(planned(root, { ecosystem: 'pypi' }), (err) => err instanceof ConfigError && reason.test(err.message));
    }
  },

  'Python versions have one normal form'() {
    const table = {
      '1.0': '1.0', '1.0.0': '1.0.0', 'v1.02': '1.2', '1.0-Beta.1': '1.0b1', '1.0alpha': '1.0a0', '1.0c2': '1.0rc2', '1.0_preview_3': '1.0rc3', '1.0pre1': '1.0rc1', '1.0+a_b': '1.0+a.b',
      '1.0-1': '1.0.post1', '1.0.rev2': '1.0.post2', '1.0-dev': '1.0.dev0', '1!2.0': '1!2.0', '0!2.0': '2.0', '1.0+Ubuntu-01': '1.0+ubuntu.1',
      '1.0rc1.post2.dev3': '1.0rc1.post2.dev3', '2026.12.30': '2026.12.30', latest: null, '1.0/x': null, '': null,
    };
    for (const [from, to] of Object.entries(table)) assert.equal(normalizeVersion(from), to, from);
  },

  async 'sbom-files go to the version each one names, with nothing checked out, or not at all'() {
    const sbom = (component, over = {}) => ({ bomFormat: 'CycloneDX', specVersion: '1.5', metadata: { component }, components: [], ...over });
    const root = write(sandbox(), {
      'ok/b.cdx.json': sbom({ name: 'acme_two', version: '0.2.0+b', purl: 'pkg:cargo/acme_two@0.2.0%2Bb?download_url=file://.' }),
      'ok/a.cdx.json': sbom({ name: 'acme-one', version: '0.1.0' }),
      'ok/notes.txt': 'x',
      'ui.json': sbom({ group: '@acme', name: 'ui', version: '1.2.0' }),
    });
    const go = (sbomFiles, ecosystem = 'cargo') => planned(root, { ecosystem, sbomFiles });
    const named = (r) => r.subjects.map((s) => [s.name, s.version, s.documents.map((d) => d.kind).join()]);
    const r = await go('ok\nok/a.cdx.json');
    assert.deepEqual(r.problems, []);
    assert.deepEqual(named(r), [['acme-one', '0.1.0', 'SBOM'], ['acme_two', '0.2.0+b', 'SBOM']]);
    assert.deepEqual(named(await go('ui.json', 'npm')), [['@acme/ui', '1.2.0', 'SBOM']]);
    write(root, { 'py.json': sbom({ name: 'Acme_Py', version: '1.0-rc1', purl: 'pkg:pypi/acme-py@1.0rc1' }) });
    assert.deepEqual(named(await go('py.json', 'pypi')), [['acme-py', '1.0rc1', 'SBOM']]);
    assert.match((await go('ok/b.cdx.json', 'pypi')).problems[0], /is no pypi package/);

    const one = { name: 'acme-one', version: '0.1.0' };
    const table = [
      ['not json', /not a JSON document/],
      [sbom(one, { bomFormat: 'x' }), /not a CycloneDX/], [sbom(one, { specVersion: '1.7' }), /not a CycloneDX/],
      [sbom(one, { components: undefined }), /no components list/],
      [sbom(undefined), /does not name a published/], [sbom({ ...one, version: '1' }), /does not name a published/],
      [sbom({ ...one, name: '../x' }), /does not name a published/],
      [sbom({ ...one, purl: 'pkg:npm/acme-one@0.1.0' }), /is no cargo package/],
      [sbom(one), /both about acme-one@0\.1\.0/],
      [' '.repeat(25 * 1024 * 1024 + 1), /no more than/],
    ];
    for (const [content, reason] of table) {
      write(root, { 'bad.cdx.json': content });
      const bad = await go('ok\nbad.cdx.json');
      assert.match(bad.problems[0], reason);
      assert.deepEqual(bad.subjects, [], 'one bad document means none');
    }
    fs.mkdirSync(path.join(root, 'empty'));
    assert.match((await go('empty')).problems[0], /holds no/);
    assert.match((await go('gone')).problems[0], /does not exist/);
    fs.symlinkSync(path.join(root, 'ok/a.cdx.json'), path.join(root, 'empty/a.cdx.json'));
    assert.match((await go('empty')).problems[0], /not a regular file/);
  },

  async 'provenance counts only when Artify verified its signature'() {
    const root = write(sandbox(), { 'package.json': UI, 'bundle.json': { a: 1 } });
    const { subjects } = await planned(root, { sbom: 'false', provenanceBundle: 'bundle.json' });
    const answer = (body) => attachAll({ subjects, problems: [] }, TARGET, store([{ status: 201, body: { indexed: true, ...body } }]).io);
    assert.deepEqual((await answer({ verification: 'verified', verifiedIdentity: 'ci' })).done, ['provenance of @acme/ui@1.2.0 attached, signed by ci']);
    assert.match((await answer({ verification: 'failed', verificationReason: 'certificate_error' })).problems[0], /did not verify its signature \(certificate_error\)/);
    assert.match((await answer({ signaturePresent: true })).problems[0], /did not verify/);
  },

  async 'read-back requires each document in the store\'s own list'() {
    const digest = createHash('sha256').update(JSON.stringify({ a: 1 })).digest('hex');
    const row = { attestationDigest: digest, indexed: true, verification: 'verified' };
    const go = async (get, signed) => {
      const p = onePlan();
      p.subjects[0].documents[0].signed = signed;
      const s = store([{ status: 201, body: { indexed: true, verification: 'verified', verifiedIdentity: 'ci' } }, get]);
      return { ...(await attachAll(p, { ...TARGET, confirm: true }, s.io)), calls: s.calls };
    };
    const list = (...attestations) => ({ status: 200, body: { attestations } });
    const good = await go(list({ attestationDigest: 'other' }, row));
    assert.deepEqual([good.done, good.problems], [['SBOM of @acme/ui@1.2.0 attached, and read back'], []]);
    assert.equal(good.calls[1].url, good.calls[0].url);
    assert.equal(good.calls[1].init.method, undefined, 'a GET');
    assert.equal(good.calls[1].init.headers.authorization, `Bearer ${SECRET}`);
    assert.deepEqual((await go(list({ ...row, attestationDigest: `sha256:${digest}` }), true)).problems, []);
    for (const [get, reason, signed] of [
      [list(), /does not list it/], [list({ ...row, indexed: false }), /not as indexed/],
      [list({ ...row, verification: 'failed' }), /not as verified/, true],
      [{ status: 200, body: {} }, /sent no list/], [{ status: 403, body: { error: 'forbidden' } }, /packages:read/],
    ]) {
      const bad = await go(get, signed);
      assert.match(bad.problems[0], reason);
      assert.deepEqual(bad.done, []);
    }
  },

  async 'a signed VEX document is one statement about every version it names, signed once'() {
    const doc = twoVersions();
    const s = signing();
    const r = await s.all(write(sandbox(), { 'vex/a.openvex.json': doc }));
    assert.deepEqual(r.problems, []);
    assert.deepEqual(r.done, ['1.0.0', '1.1.0'].map((v) => `VEX vex/a.openvex.json of @acme/ui@${v} attached, signed by ${SIGNER}`));
    const [first, second] = s.puts();
    assert.deepEqual([first[0], second[0]], [listOf('1.0.0'), listOf('1.1.0')]);
    assert.deepEqual(first[1], second[1], 'signed twice');
    assert.deepEqual(statementIn(first[1]), {
      _type: 'https://in-toto.io/Statement/v1',
      subject: [
        { name: 'pkg:npm/%40acme/ui@1.0.0', digest: { sha512: '01'.repeat(64) } },
        { name: 'pkg:npm/%40acme/ui@1.1.0', digest: { sha512: '02'.repeat(64) } },
      ],
      predicateType: 'https://openvex.dev/ns/v0.2.0', predicate: doc,
    });
    assert.equal(s.runs().length, 1);
  },

  async 'cosign gets the job\'s identity and not the token, and writes to the log Artify pins'() {
    const s = signing();
    await s.all(write(sandbox(), { 'vex/a.openvex.json': twoVersions() }));
    const [seen] = s.runs();
    assertNoToken(seen);
    assert.equal(seen.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN, 'oidc-token');
    assert.notEqual(seen.env.HOME, os.homedir());
    assert.deepEqual(seen.args.filter((_, i) => i !== 3 && i !== 5), ['attest-blob', '--yes', '--statement', '--bundle', '--signing-config', SIGNING_CONFIG]);
    const { rekorTlogUrls, caUrls } = JSON.parse(fs.readFileSync(SIGNING_CONFIG, 'utf8'));
    assert.deepEqual(rekorTlogUrls.map((u) => [u.url, u.majorApiVersion]), [['https://rekor.sigstore.dev', 1]]);
    assert.deepEqual(caUrls.map((u) => u.url), ['https://fulcio.sigstore.dev']);
  },

  async 'a crate is looked up in cargo\'s index, with the bare token'() {
    const s = signing();
    const r = await s.all(write(sandbox(), { 'vex/a.openvex.json': vexDoc([claim({ products: [about('pkg:cargo/Acme_One@0.1.0')] })]) }), {}, { ecosystem: 'cargo' });
    assert.deepEqual(r.problems, []);
    assert.deepEqual(statementIn(s.puts()[0][1]).subject, [{ name: 'pkg:cargo/Acme_One@0.1.0', digest: { sha256: 'c'.repeat(64) } }]);
    assert.equal(s.calls[0].authorization, SECRET);
    assert.deepEqual(['a', 'ab', 'Abc', 'abcd'].map(indexPath), ['1/a', '2/ab', '3/a/Abc', 'ab/cd/abcd']);
  },

  async 'nothing is signed when a version the document names would not take it'() {
    const table = [
      ['npm', 'pkg:npm/%40acme/ui@1.0.0', 'pkg:npm/%40acme/ui@9.0.0', /no digest for @acme\/ui@9\.0\.0/],
      ['npm', 'pkg:npm/%40acme/ui@1.0.0', 'pkg:npm/%40acme/ui@1.2.0', /no digest for @acme\/ui@1\.2\.0/],
      ['npm', 'pkg:npm/%40acme/ui@1.0.0', 'pkg:npm/gone@1.0.0', /entry for gone answered 404/],
      ['cargo', 'pkg:cargo/acme-one@0.1.0', 'pkg:cargo/acme-one@0.2.0', /yanked/],
      ['cargo', 'pkg:cargo/acme-one@0.1.0', 'pkg:cargo/acme-one@0.3.0', /no digest for acme-one@0\.3\.0/],
    ];
    for (const [ecosystem, good, bad, reason] of table) {
      const s = signing();
      const r = await s.all(write(sandbox(), { 'vex/a.openvex.json': vexDoc([claim({ products: [about(good), about(bad)] })]) }), {}, { ecosystem });
      assert.deepEqual([r.done, r.problems.length, s.runs(), s.puts()], [[], 1, [], []], bad);
      assert.match(r.problems[0], /^VEX vex\/a\.openvex\.json not signed, so not attached: /);
      assert.match(r.problems[0], reason);
    }
  },

  async 'a version that already has the document, signed here, is not signed for again'() {
    const doc = twoVersions();
    const row = (over = {}) => ({ indexed: true, verification: 'verified', predicateType: 'https://openvex.dev/ns/v0.2.0', verifiedIdentity: SIGNER, attestationDigest: 'd1', subjectDigest: '01'.repeat(64), ...over });
    const held = (over, stored = doc) => ({
      rows: { [listOf('1.0.0')]: [row(over)] },
      bundles: { [`${listOf('1.0.0')}/d1`]: bundleOf({ predicate: stored }) },
    });
    const run = async (options) => {
      const s = signing(options);
      const r = await s.all(write(sandbox(), { 'vex/a.openvex.json': doc }));
      assert.deepEqual(r.problems, []);
      return { s, r, subjects: s.puts().map(([, b]) => statementIn(b).subject.length) };
    };
    const one = await run(held());
    assert.deepEqual(one.subjects, [1]);
    assert.match(one.r.done[0], /1\.0\.0 already attached and signed$/);

    const both = { rows: { [listOf('1.0.0')]: [row()], [listOf('1.1.0')]: [row({ subjectDigest: '02'.repeat(64) })] }, bundles: { ...held().bundles, [`${listOf('1.1.0')}/d1`]: bundleOf({ predicate: doc }) } };
    const none = await run(both);
    assert.deepEqual([none.subjects, none.s.runs(), none.r.done.length], [[], [], 2]);

    for (const [over, stored] of [
      [{ subjectDigest: '09'.repeat(64) }], [{ indexed: false }], [{ predicateType: null }], [{ verifiedIdentity: null }],
      [{ verifiedIdentity: 'https://github.com/acme/app2/.github/workflows/vex.yml@refs/heads/main' }], [{}, { ...doc, version: 2 }],
    ]) assert.deepEqual((await run(held(over, stored))).subjects, [2, 2], JSON.stringify([over, stored?.version]));
  },

  async 'a document that cannot be signed is never sent unsigned, and the rest still goes'() {
    const files = { 'vex/a.openvex.json': twoVersions(), 'package.json': UI, 'own.json': UI_BOM };
    for (const [options, how, reason] of [
      [{ cosignFails: true }, {}, /cosign failed: fulcio said no/],
      [{ noBundle: true }, {}, /cosign wrote no bundle/],
      [{}, { identity: { PATH: process.env.PATH } }, /id-token: write/],
    ]) {
      const s = signing(options);
      const r = await s.all(write(sandbox(), files), {}, how);
      assert.deepEqual([r.done, s.puts()], [[], []]);
      assert.match(r.problems.join(), reason);
    }
    const s = signing({ cosignFails: true, entries: { '/npm/@acme%2Fui': { versions: { '1.2.0': { dist: { integrity: `sha512-${Buffer.alloc(64, 3).toString('base64')}` } } } } } });
    const r = await s.all(write(sandbox(), { ...files, 'vex/a.openvex.json': vexDoc() }), { sbom: 'true', sbomFile: 'own.json' });
    assert.deepEqual([r.done.length, r.problems.length], [1, 1]);
    assert.match(r.done[0], /^SBOM of @acme\/ui@1\.2\.0 attached$/);
    // Whatever happened to the signing step.
    const p = onePlan('VEX');
    p.subjects[0].documents[0].sign = true;
    const unsigned = store([{ status: 201 }]);
    assert.match((await attachAll(p, TARGET, unsigned.io)).problems[0], /it was not signed/);
    assert.equal(unsigned.calls.length, 0);
  },

  async 'a signed document counts only when Artify verified the signer'() {
    for (const put of [{ verification: 'failed', verificationReason: 'no key' }, { verification: undefined }, { verifiedIdentity: null }]) {
      const s = signing({ put });
      const r = await s.all(write(sandbox(), { 'vex/a.openvex.json': twoVersions() }));
      assert.deepEqual([r.done, r.problems.length], [[], 2]);
      assert.match(r.problems[0], /did not verify its signature/);
    }
  },

  async 'nothing is signed that the store would not take, or could not verify before'() {
    const doc = twoVersions();
    const full = Array.from({ length: 100 }, () => ({ uploaderType: 'user' }));
    const unverified = { indexed: true, verification: 'failed', verificationReason: 'no key', predicateType: 'https://openvex.dev/ns/v0.2.0', claimedIdentity: SIGNER, attestationDigest: 'd1', subjectDigest: '02'.repeat(64) };
    const at = listOf('1.1.0');
    for (const [options, reason] of [
      [{ probe: 403 }, /would not take it: it answered 403: said_the_store.*attestations:write/],
      [{ probe: 404 }, /answered 404/], [{ probe: 201 }, /answered 201/],
      [{ rows: { [at]: full } }, /already has 100 attestations/],
      [{ rows: { [at]: [unverified] }, bundles: { [`${at}/d1`]: bundleOf({ predicate: doc }) } }, /could not verify the signature \(no key\)/],
    ]) {
      const s = signing(options);
      const r = await s.all(write(sandbox(), { 'vex/a.openvex.json': doc }));
      assert.deepEqual([r.done, r.problems.length, s.runs(), s.puts()], [[], 1, [], []], String(reason));
      assert.match(r.problems[0], reason);
    }
    // Another document, someone else's claim, or another payload does not stand in the way.
    const other = Buffer.from(JSON.stringify({ predicate: doc })).toString('base64');
    for (const [row, bundle] of [
      [unverified, bundleOf({ predicate: { ...doc, version: 9 } })], [{ ...unverified, claimedIdentity: 'https://github.com/x/y/z' }, bundleOf({ predicate: doc })],
      [unverified, { dsseEnvelope: { payloadType: 'text/plain', payload: other } }], [{ uploaderType: 'user' }, {}],
    ]) {
      const s = signing({ rows: { [at]: [row] }, bundles: { [`${at}/d1`]: bundle } });
      assert.deepEqual((await s.all(write(sandbox(), { 'vex/a.openvex.json': doc }))).problems, []);
      assert.equal(s.runs().length, 1);
    }
  },

  async 'the limit counts what users attached and what this run adds, and not a version that has the document'() {
    const doc = twoVersions();
    const at = listOf('1.1.0');
    const user = { uploaderType: 'user' };
    const held = { ...user, indexed: true, verification: 'verified', verifiedIdentity: SIGNER, predicateType: 'https://openvex.dev/ns/v0.2.0', attestationDigest: 'd1', subjectDigest: '02'.repeat(64) };
    const run = async (list, files = { 'vex/a.openvex.json': doc }) => {
      const s = signing({ rows: { [at]: list }, bundles: { [`${at}/d1`]: bundleOf({ predicate: doc }) } });
      const r = await s.all(write(sandbox(), files));
      return [s.runs().length, r.done.length, r.problems.join()];
    };
    assert.deepEqual(await run([...Array(99).fill(user), { uploaderType: 'system' }]), [1, 2, '']);
    assert.deepEqual(await run([...Array(99).fill(user), held]), [1, 2, '']);
    // Room for one of two: the second is not signed to be refused.
    const [signatures, done, problem] = await run(Array(99).fill(user), { 'vex/a.openvex.json': doc, 'vex/b.openvex.json': { ...doc, version: 2 } });
    assert.deepEqual([signatures, done], [1, 2]);
    assert.match(problem, /b\.openvex\.json not signed.*has 99 attestations, and this run adds 1 more/);
    // One that the store has, signed, takes no place beside its own row.
    const both = { 'vex/a.openvex.json': doc, 'vex/b.openvex.json': { ...doc, version: 2 } };
    assert.deepEqual(await run([...Array(98).fill(user), held], both), [2, 4, '']);
    // An unsigned copy does: the signed one is another document to the store.
    const unsigned = { ...user, attestationDigest: sha256(JSON.stringify(doc)) };
    assert.match((await run([...Array(98).fill(user), unsigned], both))[2], /b\.openvex\.json not signed.*this run adds 1 more/);
    // An SBOM of the same run takes a place too, unless the store has it from an earlier one.
    const dir = write(sandbox(), { 'sbom.json': UI_BOM, 'd.json': doc });
    const besideSbom = async (row, sbom = 'sbom.json', others = 98) => {
      const plan = { subjects: [{ name: '@acme/ui', version: '1.1.0', documents: [{ kind: 'SBOM', file: path.join(dir, sbom) }, { kind: 'VEX', file: path.join(dir, 'd.json'), sign: true }] }], problems: [] };
      const answer = (url) => (url.includes('attestations') ? { attestations: [...Array(others).fill(user), row] } : { versions: { '1.1.0': { dist: { integrity: `sha512-${Buffer.alloc(64, 2).toString('base64')}` } } } });
      const fetch = async (url, init) => new Response(JSON.stringify(answer(url)), { status: init.method === 'PUT' ? 400 : 200 });
      await prepare(plan, { work: sandbox(), tenant: 'acme', ecosystem: 'npm', token: SECRET, signer: 'acme/app' }, { fetch });
      return plan.problems.join();
    };
    assert.match(await besideSbom(user), /has 99 attestations, and this run adds 1 more/);
    assert.equal(await besideSbom({ ...user, attestationDigest: sha256(fs.readFileSync(path.join(dir, 'sbom.json'))) }), '');
    // It is read only when the limit is near: here, a file that is not there.
    assert.equal(await besideSbom(user, 'gone.json', 97), '');
    assert.match(await besideSbom(user, 'gone.json', 98), /ENOENT/);
  },

  async 'one document that cannot be signed does not stop another'() {
    const s = signing();
    const r = await s.all(write(sandbox(), {
      'vex/a.openvex.json': vexDoc([claim({ products: [about('pkg:npm/%40acme/ui@9.0.0')] })]), 'vex/b.openvex.json': twoVersions(),
    }));
    assert.deepEqual([r.done.length, r.problems.length, s.runs().length], [2, 1, 1]);
  },

  async 'the signer is the repository that holds the workflow, also a reusable one'() {
    const token = (claims) => ({ getIDToken: async () => `h.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.s` });
    const env = { GITHUB_REPOSITORY: 'acme/app', ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc' };
    const signer = async (core, vars) => signerRepository(await jobClaims(core, vars), vars);
    assert.equal(await signer(token({ repository: 'acme/app', job_workflow_ref: 'acme/shared/.github/workflows/vex.yml@refs/heads/main' }), env), 'acme/shared');
    await assert.rejects(signer(token({}), env), /names no workflow/);
    assert.equal(await signer({}, { GITHUB_REPOSITORY: 'acme/app' }), 'acme/app');
  },

  async 'the lookup step goes by the signer in the OIDC token, and without one still leaves the rest to attach'() {
    const claims = Buffer.from(JSON.stringify({ job_workflow_ref: 'acme/shared/.github/workflows/vex.yml@refs/heads/main' })).toString('base64url');
    const attempt = async (getIDToken) => {
      const dir = write(sandbox(), { 'v.json': vexDoc() });
      const file = path.join(dir, 'plan.json');
      const documents = [{ kind: 'SBOM', file: 'sbom.json' }, { kind: 'VEX v', file: path.join(dir, 'v.json'), sign: true }];
      fs.writeFileSync(file, JSON.stringify({ subjects: [{ name: '@acme/ui', version: '1.2.0', documents }], problems: [] }));
      const server = http.createServer((req, res) => res.end(JSON.stringify(
        req.url.endsWith('/d1') ? bundleOf({ predicate: vexDoc() })
          : req.url.startsWith('/npm/') ? { versions: { '1.2.0': { dist: { integrity: `sha512-${Buffer.alloc(64, 1).toString('base64')}` } } } }
            : { attestations: [{ indexed: true, verification: 'verified', predicateType: 'https://openvex.dev/ns/v0.2.0', attestationDigest: 'd1', subjectDigest: '01'.repeat(64), verifiedIdentity: 'https://github.com/acme/shared/.github/workflows/vex.yml@refs/heads/main' }] },
      )));
      await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
      const base = `http://127.0.0.1:${server.address().port}`;
      const out = coreStub();
      try {
        await withEnv({
          ATTEST_TOKEN: SECRET, ATTEST_PLAN: file, ATTEST_TENANT: 'acme', ATTEST_ECOSYSTEM: 'npm', ATTEST_URL: base, ATTEST_REGISTRY_URL: `${base}/npm`,
          GITHUB_REPOSITORY: 'acme/app', ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc',
        }, () => runPrepare({ core: { ...out.core, getIDToken } }));
      } finally {
        server.close();
      }
      assert.equal(out.failed, null);
      const { subjects, problems } = JSON.parse(fs.readFileSync(file, 'utf8'));
      return { documents: subjects[0].documents, problems };
    };
    const known = await attempt(async () => `h.${claims}.s`);
    assert.deepEqual([known.documents[1].held, known.problems], [true, []]);
    const down = await attempt(async () => { throw new Error('Failed to get ID Token'); });
    assert.deepEqual([down.documents.map((d) => d.kind), down.problems], [['SBOM'], ['VEX v not signed, so not attached: Failed to get ID Token']]);
  },

  async 'the registry asked by default is the ecosystem\'s own host'() {
    const asked = [];
    const plan = { subjects: [{ name: 'ui', version: '1.0.0', documents: [{ kind: 'VEX', file: path.join(write(sandbox(), { 'd.json': vexDoc() }), 'd.json'), sign: true }] }], problems: [] };
    await prepare(plan, { work: sandbox(), tenant: 'acme', ecosystem: 'npm', token: SECRET, signer: 'acme/app' }, { fetch: async (url) => { asked.push(url); return new Response('{}'); } });
    assert.deepEqual(asked, ['https://npm.artify.monster/t/acme/ui']);
    await assert.rejects(prepare(plan, { tenant: 'acme', ecosystem: 'npm', registry: 'http://npm.example' }, {}), /registry-url must start with https/);
  },

  async 'provenance: one signature for every crate, about the files this job published'() {
    const { s, r } = await provenance();
    assert.deepEqual(r.problems, []);
    assert.deepEqual(r.done, ['acme-one@0.1.0', 'acme_two@0.2.0'].map((v) => `provenance of ${v} attached, signed by ${SIGNER}`));
    assert.equal(s.runs().length, 1);
    assertNoToken(s.runs()[0]);
    const [[, one], [, two]] = s.puts();
    assert.deepEqual(one, two);
    const { _type, subject, predicateType, predicate } = statementIn(one);
    assert.deepEqual([_type, predicateType], ['https://in-toto.io/Statement/v1', 'https://slsa.dev/provenance/v1']);
    assert.deepEqual(subject, [
      { name: 'pkg:cargo/acme-one@0.1.0', digest: { sha256: sha256('one') } }, { name: 'pkg:cargo/acme_two@0.2.0', digest: { sha256: sha256('two') } },
    ]);
    // As actions/attest-build-provenance writes it.
    assert.deepEqual(predicate, {
      buildDefinition: {
        buildType: 'https://actions.github.io/buildtypes/workflow/v1',
        externalParameters: { workflow: { ref: 'refs/heads/main', repository: 'https://github.com/acme/app', path: '.github/workflows/release.yml' } },
        internalParameters: { github: { event_name: 'push', repository_id: '1', repository_owner_id: '2', runner_environment: 'self-hosted' } },
        resolvedDependencies: [{ uri: 'git+https://github.com/acme/app@refs/heads/main', digest: { gitCommit: 'f'.repeat(40) } }],
      },
      runDetails: {
        builder: { id: 'https://github.com/acme/shared/.github/workflows/build.yml@refs/tags/v1' },
        metadata: { invocationId: 'https://github.com/acme/app/actions/runs/7/attempts/2' },
      },
    });
  },

  async 'provenance: a crate whose bytes the registry does not serve is left out, and the rest is signed'() {
    for (const [options, reason] of [
      [{ served: { two: 'something else' } }, /provenance of acme_two@0\.2\.0 not signed.*serves other bytes/],
      [{ served: { two: null } }, /provenance of acme_two@0\.2\.0 not signed.*answered 404/],
      [{ files: { 'pkg/tmp-crate/acme-one-0.1.0.crate': 'one' } }, /no provenance of acme_two@0\.2\.0: .*holds no acme_two-0\.2\.0\.crate/],
      [{ files: { 'pkg/tmp-crate/acme-one-0.1.0.crate': 'one', 'pkg/tmp-crate/acme_two-0.2.0.crate': 'two', 'pkg/acme_two-0.2.0.crate': 'old' } }, /holds different files called acme_two/],
    ]) {
      const { s, r } = await provenance(options);
      assert.deepEqual([r.done.length, r.problems.length, s.runs().length, s.puts().length], [1, 1, 1, 1], String(reason));
      assert.match(r.problems[0], reason);
      assert.deepEqual(statementIn(s.puts()[0][1]).subject.map((x) => x.name), ['pkg:cargo/acme-one@0.1.0']);
    }
  },

  async 'provenance: a version that has some from this repository is not signed for again'() {
    const at = '/t/acme/attestations/cargo/acme-one/0.1.0';
    const row = (over = {}) => ({ indexed: true, verification: 'verified', predicateType: 'https://slsa.dev/provenance/v1', verifiedIdentity: SIGNER, attestationDigest: 'd1', subjectDigest: sha256('one'), ...over });
    const run = async (list) => {
      const { s, r } = await provenance({ rows: { [at]: list } });
      return [s.puts().map(([, b]) => statementIn(b).subject.length), r.done.length, r.problems.join()];
    };
    assert.deepEqual(await run([row()]), [[1], 2, '']);
    for (const other of [{ subjectDigest: sha256('two') }, { predicateType: 'https://openvex.dev/ns/v0.2.0' }, { verifiedIdentity: 'https://github.com/else/app/.github/workflows/x.yml@refs/heads/main' }]) {
      assert.deepEqual(await run([row(other)]), [[2, 2], 2, ''], JSON.stringify(other));
    }
    // Anyone who may attach can write a claimed identity.
    assert.deepEqual(await run([row({ verification: 'failed', verificationReason: 'no key', verifiedIdentity: null, claimedIdentity: SIGNER })]), [[2, 2], 2, '']);
  },

  async 'provenance: without an identity, or a signature, nothing is sent'() {
    for (const [options, reason] of [
      [{ claims: undefined }, /^provenance not signed, so not attached: the job needs 'permissions: id-token: write'$/],
      [{ cosignFails: true }, /^provenance not signed, so not attached: cosign failed: fulcio said no$/],
    ]) {
      const { s, r } = await provenance(options);
      assert.deepEqual([r.done, s.puts(), r.problems.length], [[], [], 1]);
      assert.match(r.problems[0], reason);
    }
  },

  async 'provenance of an npm package names its tarball by both digests, beside its SBOM and VEX'() {
    const sha512 = createHash('sha512').update('tarball').digest();
    const s = signing({ entries: { '/npm/@acme%2Fui': { versions: { '1.2.0': { dist: { integrity: `sha512-${sha512.toString('base64')}` } } } } } });
    const root = write(sandbox(), { 'package.json': UI, 'own.json': UI_BOM, 'vex/a.openvex.json': vexDoc() });
    fs.writeFileSync(path.join(root, 'acme-ui-1.2.0.tgz'), 'tarball');
    const r = await s.all(root, { sbom: 'true', sbomFile: 'own.json', signProvenanceFiles: 'acme-ui-1.2.0.tgz' }, { claims: CLAIMS, commit: commitOf(root) });
    assert.deepEqual([r.problems, r.done.length, s.runs().length], [[], 3, 2]);
    const [, [, bundle]] = s.puts();
    assert.deepEqual(statementIn(bundle).subject, [{ name: 'pkg:npm/%40acme/ui@1.2.0', digest: { sha512: sha512.toString('hex'), sha256: sha256('tarball') } }]);

    fs.writeFileSync(path.join(root, 'acme-ui-1.2.0.tgz'), 'packed again');
    const other = signing({ entries: { '/npm/@acme%2Fui': { versions: { '1.2.0': { dist: { integrity: `sha512-${sha512.toString('base64')}` } } } } } });
    const refused = await other.all(root, { signVex: 'false', vexFiles: '', signProvenanceFiles: 'acme-ui-1.2.0.tgz' }, { claims: CLAIMS, commit: commitOf(root) });
    assert.deepEqual([refused.done, other.runs(), other.puts(), refused.problems.length], [[], [], [], 1]);
    assert.match(refused.problems[0], /serves other bytes/);
  },

  async 'provenance: each listed file is for the version it names, and a useless line is reported without stopping the rest'() {
    const [one, two] = ['pkg/tmp-crate/acme-one-0.1.0.crate', 'pkg/tmp-crate/acme_two-0.2.0.crate'];
    const both = await provenance({ input: `${one}\r\n${two}\n` });
    assert.deepEqual([both.r.problems, both.r.done.length], [[], 2]);
    const files = { [one]: 'one', [two]: 'two', 'pkg/other-1.0.0.crate': 'x' };
    for (const [input, reasons] of [
      [`${one}\ngone.crate`, [/no provenance of acme_two@0\.2\.0/, /gone\.crate does not exist/]],
      [`${one}\n${two}\npkg/other-1.0.0.crate`, [/other-1\.0\.0\.crate is the file of no package/]],
    ]) {
      const { r, s } = await provenance({ input, files });
      assert.deepEqual([r.problems.length, r.done.length, s.runs().length], [reasons.length, 3 - reasons.length, 1], input);
      reasons.forEach((reason, i) => assert.match(r.problems[i], reason));
    }
  },

  async 'provenance: nothing is signed when another commit than the run\'s is checked out'() {
    const { r, s } = await provenance({ commit: 'e'.repeat(40) });
    assert.deepEqual([r.done, s.runs(), r.problems.length], [[], [], 1]);
    assert.match(r.problems[0], /^no provenance: the checkout is at [0-9a-f]{40}, but this run is about e{40}/);
    // As in a container job, where the checkout belongs to another user. GitHub's
    // own runners trust every directory, so their configuration is left out.
    const root = write(sandbox(), { 'package.json': UI, 'acme-ui-1.2.0.tgz': {} });
    const head = commitOf(root);
    const foreign = await withEnv({ GIT_TEST_ASSUME_DIFFERENT_OWNER: '1', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: os.devNull }, () => {
      assert.throws(() => execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, stdio: 'pipe' }), /dubious ownership/);
      return planned(root, { sbom: 'false', signProvenanceFiles: 'acme-ui-1.2.0.tgz' }, { commit: head });
    });
    assert.deepEqual([foreign.problems, foreign.subjects[0].documents.length], [[], 1]);
    const loose = await planned(write(sandbox(), { 'package.json': UI, 'a.tgz': {} }), { sbom: 'false', signProvenanceFiles: 'a.tgz' });
    assert.match(loose.problems.join(), /^no provenance: cannot tell which commit is checked out: /);
  },

  async 'provenance beside VEX, without an SBOM, is still about the version just published'() {
    const root = write(sandbox(), { 'package.json': UI, 'vex/a.openvex.json': vexDoc([claim({ products: [about('pkg:npm/%40acme/ui@1.2.0'), about('pkg:npm/%40acme/ui@1.0.0')] })]), 'acme-ui-1.2.0.tgz': 1 });
    const { subjects, problems } = await planned(root, { ...VEX_ONLY, signProvenanceFiles: 'acme-ui-1.2.0.tgz' }, { commit: commitOf(root) });
    assert.deepEqual([problems, subjects.map((x) => [x.version, x.documents.map((d) => d.kind.split(' ')[0])])], [[], [['1.2.0', ['provenance', 'VEX']]]]);
  },

  async 'provenance: the lookup step passes the claims on, and both steps run for it'() {
    const dir = sandbox();
    const file = path.join(dir, 'plan.json');
    const documents = [{ kind: 'provenance', file: path.join(dir, 'provenance.json'), sign: true, built: { sha256: 'a'.repeat(64) } }];
    fs.writeFileSync(file, JSON.stringify({ subjects: [{ name: 'acme-one', version: '0.1.0', documents }], problems: [] }));
    const server = http.createServer((req, res) => {
      if (req.method === 'PUT') res.statusCode = 400;
      res.end(JSON.stringify(req.url.startsWith('/cargo/') ? { vers: '0.1.0', cksum: 'a'.repeat(64) } : { attestations: [] }));
    });
    await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
    const base = `http://127.0.0.1:${server.address().port}`;
    const getIDToken = async () => `h.${Buffer.from(JSON.stringify(CLAIMS)).toString('base64url')}.s`;
    try {
      await withEnv({
        ATTEST_TOKEN: SECRET, ATTEST_PLAN: file, ATTEST_TENANT: 'acme', ATTEST_ECOSYSTEM: 'cargo', ATTEST_URL: base, ATTEST_REGISTRY_URL: `${base}/cargo`,
        ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc',
      }, () => runPrepare({ core: { ...coreStub().core, getIDToken } }));
    } finally {
      server.close();
    }
    const after = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.deepEqual(after.problems, []);
    const { predicate } = JSON.parse(fs.readFileSync(after.subjects[0].documents[0].statement, 'utf8'));
    assert.equal(predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit, CLAIMS.sha);

    const action = fs.readFileSync(path.join(__dirname, 'attest/action.yml'), 'utf8');
    for (const name of ['Look up the versions to sign for', 'Sign the documents']) {
      const condition = /^ +if: (.*)$/m.exec(action.split(`- name: ${name}`)[1])[1];
      assert.equal(condition, "${{ (inputs.sign-vex == 'true' || inputs.sign-provenance-files != '') && inputs.dry-run != 'true' }}", name);
    }
  },

  async 'provenance: inputs that contradict each other are refused'() {
    const root = write(sandbox(), { 'package.json': UI });
    for (const [inputs, reason] of [
      [{ signProvenanceFiles: 'x', provenanceBundle: 'b' }, /set one of them/],
      [{ signProvenanceFiles: 'x', sbomFiles: 's' }, /remove sign-provenance-files/],
      [{ sbom: 'false', signProvenanceFiles: ' \n' }, /nothing to attach/],
    ]) await assert.rejects(planned(root, inputs), (err) => err instanceof ConfigError && reason.test(err.message));
  },

  async 'from-published-crate generates from the published crate and its lockfile, and skips what is not there'() {
    const root = sandbox();
    const names = ['mine', 'bare', 'swapped', 'yanked', 'absent', 'unfetched', 'empty', 'replaced'];
    const { ws, env } = fakeCargo(root, names.map((name) => ({ name, version: '0.1.0', dir: name, dependencies: name === 'mine' ? [{ kind: null }] : [] })));
    // The checkout's own lockfile, which must not be read.
    fs.writeFileSync(path.join(ws, 'Cargo.lock'), 'checkout');
    const crate = (name, lock = 'published') => execFileSync('tar', ['-czf', '-', `${name}-0.1.0`], {
      cwd: write(sandbox(), { [`${name}-0.1.0/Cargo.toml`]: 'x', ...(lock && { [`${name}-0.1.0/Cargo.lock`]: lock }) }),
    });
    const crates = { mine: crate('mine'), bare: crate('bare', ''), swapped: crate('swapped'), yanked: crate('yanked'), unfetched: crate('unfetched'), empty: crate('empty', 'none'), replaced: crate('replaced', 'local') };
    const seen = [];
    const fetch = async (url, init) => {
      const { pathname } = new URL(url);
      seen.push([init.headers.authorization, init.redirect]);
      const name = /^\/dl\/([^/]+)\/0\.1\.0\/download$/.exec(pathname)?.[1];
      if (name) return new Response(crates[name]);
      const entry = pathname.split('/').pop();
      if (!crates[entry]) return new Response('', { status: 404 });
      // Another version comes first, which is neither this file nor to be skipped for.
      return new Response(`${JSON.stringify({ vers: '0.0.9', yanked: true, cksum: '0' })}\n${JSON.stringify({ vers: '0.1.0', yanked: entry === 'yanked', cksum: entry === 'swapped' ? 'f'.repeat(64) : sha256(crates[entry]) })}\n`);
    };
    await withEnv({ ...env, ARTIFY_TOKEN: SECRET }, async () => {
      const first = await planned(ws, { ecosystem: 'cargo', packages: names.join(' '), fromPublished: 'true' });
      const made = JSON.parse(fs.readFileSync(first.planFile, 'utf8'));
      assert.deepEqual(made.subjects.map((s) => s.documents), names.map(() => []), 'nothing comes from the checkout');
      const work = path.dirname(first.planFile);
      const warned = [];
      await downloadAll(made, { base: 'https://registry', token: SECRET, work }, { fetch, sleep: async () => {}, log: (l) => warned.push(l.replace('artify-attest: ', '')) });
      assert.deepEqual(warned, ['yanked@0.1.0 is yanked; skipped', 'absent@0.1.0 is not in the registry; skipped']);
      assert.ok(seen.every(([token, redirect]) => token === SECRET && redirect === 'manual'));

      // cargo answers for the crate it is pointed at; the generator writes beside it.
      fs.writeFileSync(path.join(root, 'bin/cargo'), `#!${process.execPath}
        const fs = require('fs'), path = require('path');
        const [command, ...args] = process.argv.slice(2);
        const manifest = args[args.indexOf('--manifest-path') + 1];
        fs.appendFileSync(${JSON.stringify(path.join(root, 'published.log'))}, JSON.stringify({ command, args, cwd: process.cwd(), lock: fs.readFileSync(path.join(path.dirname(manifest), 'Cargo.lock'), 'utf8') }) + '\\n');
        if (command === 'fetch' && manifest.includes('unfetched-')) { console.error('the lock file needs an update'); process.exit(1); }
        if (command === 'metadata') console.log(JSON.stringify({ packages: [{ manifest_path: manifest, dependencies: manifest.includes('empty-') ? [{ kind: null }] : [] }] }));`);
      const generator = path.join(root, 'bin/cargo-cyclonedx');
      fs.writeFileSync(generator, `#!${process.execPath}
        const fs = require('fs'), path = require('path');
        if (JSON.stringify(process.env).includes(${JSON.stringify(SECRET)})) throw new Error('the generator has the token');
        const dir = path.dirname(process.argv[process.argv.indexOf('--manifest-path') + 1]);
        const lock = fs.readFileSync(path.join(dir, 'Cargo.lock'), 'utf8');
        fs.writeFileSync(path.join(dir, process.argv[process.argv.indexOf('--override-filename') + 1] + '.json'), JSON.stringify({
          bomFormat: 'CycloneDX', serialNumber: 'random', metadata: { timestamp: 'now', component: { name: path.basename(dir).slice(0, -6), version: '0.1.0', 'bom-ref': 'path+file://' + dir + '#0.1.0' } },
          components: lock === 'none' ? [] : [{ name: lock, ...(lock === 'local' && { 'bom-ref': 'path+file:///elsewhere#itoa@1.0.0' }) }] }));`, { mode: 0o755 });
      await generatePublished(made, { work, fetchTool: async () => generator });
      assert.deepEqual(made.subjects.map((s) => s.name), ['mine']);
      const bom = JSON.parse(fs.readFileSync(made.subjects[0].documents[0].file, 'utf8'));
      assert.deepEqual(bom, { bomFormat: 'CycloneDX', metadata: { component: { name: 'mine', version: '0.1.0', 'bom-ref': 'path+file://#0.1.0' } }, components: [{ name: 'published' }] });
      assert.equal(made.problems.length, 5);
      assert.match(made.problems[0], /swapped@0\.1\.0.*not the file the registry lists/);
      assert.match(made.problems[1], /bare@0\.1\.0.*published without a Cargo\.lock/);
      assert.match(made.problems[2], /unfetched@0\.1\.0.*needs an update/);
      assert.match(made.problems[3], /empty@0\.1\.0.*lists no component, but the package has dependencies/);
      assert.match(made.problems[4], /replaced@0\.1\.0.*took local from a directory/);
      assert.ok(!fs.existsSync(path.join(made.subjects[0].documents[0].file, '../mine-0.1.0')), 'the unpacked crate is removed');
      const ran = fs.readFileSync(path.join(root, 'published.log'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
      assert.ok(ran.every((r) => r.lock !== 'checkout' && r.cwd === fs.realpathSync(ws)), 'cargo reads the crate, with the configuration of the checkout');
      assert.ok(ran.find((r) => r.command === 'fetch').args.includes('--locked'));
    });
    // A dry run has no token, so it checks the checkout.
    await withEnv(env, async () => {
      const { cargoCrates } = fakeCargo(root, [{ name: 'mine', version: '0.1.0', dir: 'mine' }]);
      const dry = await planned(ws, { ecosystem: 'cargo', packages: 'mine', fromPublished: 'true', dryRun: true }, { cargoCrates });
      assert.deepEqual([dry.problems, dry.subjects[0].documents.length], [[], 1]);
      // And through the action's own entry point, where a check left to published.js would be left out.
      const out = coreStub();
      const info = [];
      out.core.info = (line) => info.push(line);
      await withEnv({
        RUNNER_TEMP: sandbox(), GITHUB_WORKSPACE: ws, ATTEST_ECOSYSTEM: 'cargo', ATTEST_TENANT: 'acme', ATTEST_VISIBILITY: 'private', ATTEST_PACKAGES: 'mine',
        ATTEST_SBOM: 'true', ATTEST_FROM_PUBLISHED: 'true', ATTEST_DRY_RUN: 'true',
      }, () => planRun({ core: out.core }, { fetchTool: fakeTool(root, { cargoCrates }).fetchTool }));
      assert.equal(out.failed, null);
      assert.ok(info.some((line) => /dry run: would attach SBOM to mine@0\.1\.0/.test(line)), info.join('\n'));
    });
    await assert.rejects(planned(root, { fromPublished: 'true' }), /from-published-crate is for cargo/);
    await assert.rejects(planned(root, { ecosystem: 'cargo', fromPublished: 'yes' }), /must be 'true' or 'false'/);
    await assert.rejects(planned(root, { ...VEX_ONLY, ecosystem: 'cargo', fromPublished: 'true' }), /attaches SBOMs only.*sbom: false, vex-files/);
  },
  'a downloaded crate is unpacked as plain files only, inside its own directory and up to a size'() {
    const entry = (name, { type = '0', data = '', link = '', magic = 'ustar  \0', prefix = '' } = {}) => {
      const header = Buffer.alloc(512);
      const body = Buffer.from(data);
      for (const [text, at] of [[name, 0], ['0000644\0', 100], [`${body.length.toString(8).padStart(11, '0')}\0`, 124], ['        ', 148], [type, 156], [link, 157], [magic, 257], [prefix, 345]]) header.write(text, at, 'latin1');
      header.write(`${header.reduce((sum, b) => sum + b, 0).toString(8).padStart(6, '0')}\0 `, 148, 'latin1');
      return Buffer.concat([header, body, Buffer.alloc((512 - (body.length % 512)) % 512)]);
    };
    const open = (list, options) => {
      const into = sandbox();
      return unpack(gzipSync(Buffer.concat([...list, Buffer.alloc(1024)])), into, 'mine-0.1.0', options);
    };
    const long = `mine-0.1.0/${'d'.repeat(120)}/lib.rs`;
    const root = open([
      entry('mine-0.1.0/Cargo.toml', { data: 'x'.repeat(513) }), entry('././@LongLink', { type: 'L', data: `${long}\0` }), entry(long.slice(0, 100), { data: 'long' }),
      entry('b.rs', { data: 'ustar', magic: 'ustar\x0000', prefix: 'mine-0.1.0/a' }), entry('mine-0.1.0/empty/', { type: '5' }),
    ]);
    assert.equal(fs.readFileSync(path.join(root, 'Cargo.toml'), 'utf8').length, 513);
    assert.equal(fs.readFileSync(path.join(root, '..', long), 'utf8'), 'long');
    assert.equal(fs.readFileSync(path.join(root, 'a/b.rs'), 'utf8'), 'ustar');
    assert.ok(fs.statSync(path.join(root, 'empty')).isDirectory());
    const lock = 'mine-0.1.0/Cargo.lock';
    for (const type of ['1', '2', '3', '6', 'x', 'g', 'K']) assert.throws(() => open([entry(lock, { type, link: '/proc/self/environ' })]), /something that is no file \("mine-0\.1\.0\/Cargo\.lock"\)/, type);
    assert.throws(() => open([entry('mine-0.1.0', { type: '2', link: '/' })]), /no file/);
    for (const name of ['mine-0.1.0/../x', '../x', 'mine-0.1.0-b/x', 'x']) assert.throws(() => open([entry(name)]), /outside mine-0\.1\.0/, name);
    assert.throws(() => open([entry(lock), entry(lock)]), /EEXIST/);
    assert.throws(() => open([entry(lock, { data: 'x'.repeat(5000) })], { limit: 4000 }), /larger than 4000/);
    assert.throws(() => open([entry(lock, { data: 'x'.repeat(5000) }).subarray(0, 1024)].concat(Buffer.alloc(0))), /cut short/);
    const deep = (n) => [entry('L', { type: 'L', data: `mine-0.1.0${'/a'.repeat(n)}\0` }), entry('mine-0.1.0', { type: '5' })];
    open(deep(99), { most: 99 });
    assert.throws(() => open(deep(100)), /more than 100 directories deep/);
    assert.throws(() => open(deep(99), { most: 98 }), /more than 98 files and directories/);
    assert.throws(() => open(['a', 'b', 'c'].map((name) => entry(`mine-0.1.0/${name}`)), { most: 2 }), /more than 2 files/);
    const damaged = entry(lock);
    damaged[0] = 77;
    assert.throws(() => open([damaged]), /damaged/);
  },
  async 'an npm package without any dependency needs no lockfile, and one with a dependency does'() {
    const of = async (extra, lock = {}) => planned(write(sandbox(), { 'package.json': { name: '@acme/data', version: '0.1.0', devDependencies: { x: '1' }, ...extra }, ...lock }), {}, { log() {} });
    for (const lock of [{}, { 'pnpm-lock.yaml': "lockfileVersion: '9.0'\nimporters:\n  other: {}\n" }]) {
      const r = await of({}, lock);
      assert.deepEqual(r.problems, []);
      const bom = r.document();
      assert.deepEqual([bom.metadata.component.purl, bom.components], ['pkg:npm/%40acme/data@0.1.0', []]);
      assert.equal('serialNumber' in bom, false);
    }
    for (const extra of [{ dependencies: { ms: '1' } }, { peerDependencies: { ms: '1' } }, { optionalDependencies: { ms: '1' } }, { bundleDependencies: ['ms'] }, { bundledDependencies: true }]) {
      const r = await of(extra);
      assert.match(r.problems[0], /no npm or pnpm lockfile/);
      assert.deepEqual(r.subjects[0].documents, []);
    }
  },
  'a private repository is signed for with sigchain, and never by surprise with the public instance'() {
    const root = write(sandbox(), { 'vex/a.openvex.json': vexDoc() });
    const at = { sigchainCaUrl: 'https://ca.test', sigchainTsaUrl: 'https://tsa.test' };
    const instance = async (inputs) => (await planned(root, { ...VEX_ONLY, signVex: 'true', ...inputs })).instance;
    const refused = (inputs, why) => assert.rejects(instance(inputs), why);
    return (async () => {
      for (const visibility of ['private', 'internal', '', 'PUBLIC']) {
        await refused({ visibility }, /not in service yet/);
        assert.equal((await instance({ visibility, ...at })).name, 'sigchain');
      }
      assert.deepEqual(await instance({ visibility: 'public' }), { name: 'public', asked: false });
      assert.deepEqual(await instance({ visibility: 'private', sigstoreInstance: 'public' }), { name: 'public', asked: true });
      assert.equal((await instance({ visibility: 'public', sigstoreInstance: 'sigchain', ...at })).name, 'sigchain');
      await refused({ sigstoreInstance: 'fulcio' }, /must be 'sigchain' or 'public'/);
      await refused({ visibility: 'private', sigchainCaUrl: 'https://ca.test' }, /together/);
      await refused({ visibility: 'private', sigchainCaUrl: 'http://ca.test', sigchainTsaUrl: 'https://tsa.test' }, /https/);
      await refused({ visibility: 'private', sigchainCaUrl: 'https://one.test/ca', sigchainTsaUrl: 'https://one.test/tsa' }, /two hosts/);
      // Nothing to sign: whatever the repository, no instance is needed.
      assert.equal((await planned(root, { ...VEX_ONLY, visibility: 'private' })).instance, undefined);

      // GitHub's word in the token counts more than the event's.
      const claims = (visibility) => ({ repository_visibility: visibility });
      assert.throws(() => assertPublic({ name: 'public' }, claims('private')), /GitHub says it is private/);
      assert.throws(() => assertPublic({ name: 'public' }, {}), /unknown visibility/);
      assertPublic({ name: 'public' }, claims('public'));
      assertPublic({ name: 'public', asked: true }, claims('private'));
      assertPublic({ name: 'sigchain' }, claims('private'));
      const plan = { subjects: [{ name: 'x', version: '1', documents: [{ kind: 'VEX', file: 'x', sign: true, statement: 'x' }] }], problems: [] };
      await assert.rejects(sign(plan, { work: root, env: {} }), /does not say which Sigstore instance/);
    })();
  },

  async 'sigchain signs a statement: a token for each authority, a key used once, and no cosign'() {
    const calls = [];
    const jwt = (audience) => ['h', Buffer.from(JSON.stringify({ sub: 'repo:acme/app:ref:refs/heads/main', aud: audience })).toString('base64url'), 's'].join('.');
    let fault;
    const io = {
      sleep: async () => {},
      random: () => 0,
      fetch: async (url, init) => {
        const body = JSON.parse(init.body);
        calls.push({ url, init, body });
        assert.equal(init.redirect, 'manual');
        if (url === 'https://ca.test/api/v2/signingCert') {
          if (fault === 'ca') return new Response(JSON.stringify({ error: 'forbidden', message: 'not linked to a tenant' }), { status: 403 });
          const { content } = body.publicKeyRequest.publicKey;
          const key = fault === 'key' ? generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey : createPublicKey(content);
          return new Response(JSON.stringify({ signedCertificateDetachedSct: { chain: { certificates: [certificateFor(key)] } } }));
        }
        assert.equal(url, 'https://tsa.test/api/v1/timestamp');
        return new Response(Buffer.from('timestamp'), { status: fault === 'tsa' ? 403 : 201 });
      },
    };
    const at = { ca: 'https://ca.test', tsa: 'https://tsa.test' };
    const statement = Buffer.from('{"_type":"x"}');
    const bundle = await signStatement(statement, at, async (audience) => jwt(audience), io);

    const [issue, stamp] = calls;
    const tokenIn = (token) => JSON.parse(Buffer.from(token.split('.')[1], 'base64url')).aud;
    assert.equal(tokenIn(issue.body.credentials.oidcIdentityToken), 'https://ca.test');
    assert.equal(tokenIn(stamp.init.headers.authorization.replace('Bearer ', '')), 'https://tsa.test');
    const asked = createPublicKey(issue.body.publicKeyRequest.publicKey.content);
    assert.ok(verify('sha256', Buffer.from('repo:acme/app:ref:refs/heads/main'), asked, Buffer.from(issue.body.publicKeyRequest.proofOfPossession, 'base64')));
    const signature = Buffer.from(bundle.dsseEnvelope.signatures[0].sig, 'base64');
    const signed = Buffer.from('DSSEv1 28 application/vnd.in-toto+json 13 {"_type":"x"}');
    const leaf = new X509Certificate(Buffer.from(bundle.verificationMaterial.certificate.rawBytes, 'base64'));
    assert.ok(verify('sha256', signed, leaf.publicKey, signature));
    assert.equal(stamp.body.artifactHash, createHash('sha256').update(signature).digest('base64'));
    assert.equal(Buffer.from(bundle.verificationMaterial.timestampVerificationData.rfc3161Timestamps[0].signedTimestamp, 'base64').toString(), 'timestamp');
    assert.deepEqual(Buffer.from(bundle.dsseEnvelope.payload, 'base64'), statement);

    for (const [name, why] of Object.entries({ ca: /certificate authority answered 403: forbidden: not linked/, tsa: /timestamp authority answered 403/, key: /not for the key it was asked for/ })) {
      fault = name;
      await assert.rejects(signStatement(statement, at, async (audience) => jwt(audience), io), why);
    }

    // Through the action's own step: cosign is never fetched, and a failure is reported, not signed elsewhere.
    for (const broken of [undefined, 'ca']) {
      fault = broken;
      const work = write(sandbox(), { 's.json': statement });
      const plan = { instance: { name: 'sigchain', authorities: at }, problems: [], subjects: [{ name: 'x', version: '1', documents: [{ kind: 'provenance', file: 'p', sign: true, statement: path.join(work, 's.json') }] }] };
      await sign(plan, { work, env: { ACTIONS_ID_TOKEN_REQUEST_URL: 'https://oidc' }, idToken: async (a) => jwt(a), fetchTool: () => assert.fail('cosign was fetched') }, io);
      const [document] = plan.subjects[0].documents;
      if (broken) {
        assert.equal(document, undefined);
        assert.match(plan.problems[0], /provenance not signed, so not attached: .*403/);
      } else {
        assert.equal(document.signed, true);
        assert.match(fs.readFileSync(document.file, 'utf8'), /timestampVerificationData/);
      }
    }
  },

  'the signing step blanks the token the root action exports'() {
    const [, step] = fs.readFileSync(path.join(__dirname, 'attest/action.yml'), 'utf8').split('- name: Sign the documents');
    assert.match(step.split('- name:')[0], /ARTIFY_TOKEN: ''/);
    assert.ok(!step.split('- name:')[0].includes('inputs.token'));
  },

  async 'signing without a token fails before anything is signed'() {
    const out = coreStub();
    await withEnv({ ATTEST_TOKEN: '', ARTIFY_TOKEN: '', ATTEST_PLAN: '/nowhere' }, () => runPrepare({ core: out.core }));
    assert.match(out.failed, /no token/);
  },

  async 'a failed attach warns by default and fails the step when asked; no token always fails'() {
    const attempt = async (vars, p) => {
      const file = path.join(write(sandbox(), { 'plan.json': p }), 'plan.json');
      const out = coreStub();
      await withEnv({ ATTEST_PLAN: file, ATTEST_TENANT: 'acme', ATTEST_ECOSYSTEM: 'npm', ATTEST_TOKEN: '', ARTIFY_TOKEN: '', ...vars }, () => attachRun({ core: out.core }));
      return out;
    };
    const broken = { subjects: [], problems: ['no SBOM was generated: x'] };
    const warned = await attempt({ ARTIFY_TOKEN: SECRET, ATTEST_ON_FAILURE: 'warn' }, broken);
    assert.equal(warned.failed, null);
    assert.equal(warned.outputs.attached, 'false');
    assert.equal(warned.warnings.length, 2);
    const failed = await attempt({ ATTEST_TOKEN: SECRET, ATTEST_ON_FAILURE: 'fail' }, broken);
    assert.match(failed.failed, /the package is published/);
    assert.equal(failed.errors.length, 1);
    assert.match((await attempt({ ATTEST_ON_FAILURE: 'warn' }, broken)).failed, /no token/);
    assert.equal((await attempt({ ATTEST_TOKEN: SECRET }, { subjects: [], problems: [] })).outputs.attached, 'true');
  },

  async 'a dry run checks without a token, lists what would be attached and hands on no plan'() {
    const root = write(sandbox(), { 'good.json': twoVersions(), 'bad.json': vexDoc([claim({ justification: 'trust me' })]) });
    const attempt = async (env) => {
      const out = coreStub();
      const info = [];
      out.core.info = (line) => info.push(line);
      await withEnv({
        RUNNER_TEMP: sandbox(), GITHUB_WORKSPACE: root, ATTEST_ECOSYSTEM: 'npm', ATTEST_TENANT: 'acme', ATTEST_VISIBILITY: 'public',
        ATTEST_SBOM: 'false', ATTEST_VEX_FILES: 'good.json', ...env,
      }, () => planRun({ core: out.core }));
      return { ...out, info: info.filter((line) => line.includes('dry run')) };
    };
    const good = await attempt({ ATTEST_DRY_RUN: 'true', ATTEST_SIGN_VEX: 'true' });
    assert.equal(good.failed, null);
    assert.deepEqual(good.outputs, {});
    assert.deepEqual(good.info, ['1.0.0', '1.1.0'].map((v) => `artify-attest: dry run: would sign and attach VEX good.json to @acme/ui@${v}`));
    assert.match((await attempt({ ATTEST_DRY_RUN: 'true' })).info[0], /would attach VEX/);

    const bad = await attempt({ ATTEST_DRY_RUN: 'true', ATTEST_VEX_FILES: 'good.json\nbad.json', ATTEST_ON_FAILURE: 'warn' });
    assert.match(bad.failed, /dry run/);
    assert.match(bad.errors[0], /bad\.json: statement 1 is not_affected without a justification/);
    assert.deepEqual(bad.info, []);

    for (const value of ['yes', 'TRUE']) assert.match((await attempt({ ATTEST_DRY_RUN: value })).failed, /dry-run must be/);
    for (const value of ['', 'false']) assert.ok((await attempt({ ATTEST_DRY_RUN: value })).outputs.plan, 'a real run gets its plan');
  },
};

(async () => {
  let failed = 0;
  for (const [name, test] of Object.entries(cases)) {
    try {
      await test();
      console.log(`ok   ${name}`);
    } catch (err) {
      failed += 1;
      console.log(`FAIL ${name}\n${err.stack}`);
    }
  }
  console.log(`${Object.keys(cases).length - failed} passed, ${failed} failed`);
  process.exitCode = failed ? 1 : 0;
})();
