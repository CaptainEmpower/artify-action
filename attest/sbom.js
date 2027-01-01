// First half of the attest action: decide which published packages this step is
// about and produce their SBOMs. The token is not used here. The generators run
// with cleanEnv(), an allow-list, because the job's environment can hold the
// publish token (the root action exports ARTIFY_TOKEN by default).
//
// Two kinds of failure, kept apart: a ConfigError is a mistake in the workflow
// and always fails the step; anything else is a `problem`, which the second
// half (attach.js) reports as `on-failure` says, after attaching what it can.
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { fetchTool: pinnedTool } = require('./tools.js');
const vex = require('./vex.js');
const { unpack } = require('./crate.js');
const { readSboms } = require('./sbom-files.js');
const { archives, assertCheckout } = require('./provenance.js');
const { pypiSubject, pypiSboms } = require('./pypi.js');
const { authorities, NOT_IN_SERVICE } = require('./sigchain.js');

class ConfigError extends Error {}

const SUPPORTED = new Set(['npm', 'cargo', 'pypi']);
const LOCKFILES = {
  'npm-shrinkwrap.json': 'npm',
  'package-lock.json': 'npm',
  'pnpm-lock.yaml': 'pnpm',
  'yarn.lock': 'yarn',
  'bun.lock': 'bun',
  'bun.lockb': 'bun',
};

const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf8'));
const writeJson = (file, value) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(value));
};
const posix = (p) => p.split(path.sep).join('/');

// ---------------------------------------------------------------- environment

const PASSED_THROUGH = new Set([
  'PATH', 'LANG', 'LC_ALL', 'TMPDIR', 'TMP', 'TEMP', 'SYSTEMROOT', 'PATHEXT', 'COMSPEC',
  'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'NODE_EXTRA_CA_CERTS',
  'RUSTUP_TOOLCHAIN',
]);

// What a generator sees: names it needs to run, an empty HOME, and nothing
// else. An allow-list, so a credential under a name nobody thought of stays out.
function cleanEnv(home, env = process.env) {
  const out = { HOME: home, USERPROFILE: home };
  for (const [name, value] of Object.entries(env)) {
    if (PASSED_THROUGH.has(name.toUpperCase()) || /^CARGO_REGISTRIES_[A-Z0-9_]+_INDEX$/.test(name)) out[name] = value;
  }
  return out;
}

function exec(file, args, options) {
  try {
    return execFileSync(file, args, { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'], ...options });
  } catch (err) {
    const all = String(err.stderr || err.message).trim();
    // Whole lines only: half a line can hide what is in it from what redacts it.
    const said = all.length > 1500 ? all.slice(-1500).replace(/^[^\n]*\n?/, '') || all.slice(0, 1500) : all;
    throw new Error(`${path.basename(file)} failed: ${said}`);
  }
}

// ------------------------------------------------------------------------ npm

function npmSubject(dir) {
  const manifest = path.join(dir, 'package.json');
  if (!fs.existsSync(manifest)) throw new ConfigError(`no package.json in ${dir}; set working-directory to the package you published`);
  const { name, version, dependencies = {}, ...rest } = readJson(manifest);
  if (!name || !version) throw new ConfigError(`${manifest} has no name or no version`);
  const others = ['optionalDependencies', 'peerDependencies', 'bundleDependencies', 'bundledDependencies'];
  const needsNothing = [dependencies, ...others.map((field) => rest[field] ?? {})].every((d) => d !== true && Object.keys(d).length === 0);
  return { name, version, dir, hasDependencies: Object.keys(dependencies).length > 0, needsNothing };
}

// The nearest directory, from the package up to the workspace, with a lockfile.
function findLockfile(dir, stop) {
  for (let at = dir; ; at = path.dirname(at)) {
    const found = Object.keys(LOCKFILES).filter((f) => fs.existsSync(path.join(at, f)));
    if (found.length > 0) {
      const managers = new Set(found.map((f) => LOCKFILES[f]));
      let manager = LOCKFILES[found[0]];
      if (managers.size > 1) {
        const manifest = path.join(at, 'package.json');
        const declared = fs.existsSync(manifest) ? String(readJson(manifest).packageManager ?? '').split('@')[0] : '';
        if (!managers.has(declared)) {
          throw new Error(`${at} has ${found.join(' and ')}, and package.json's packageManager does not say which one is used`);
        }
        manager = declared;
      }
      if (manager !== 'npm' && manager !== 'pnpm') {
        throw new Error(`SBOMs are generated from npm and pnpm lockfiles, not ${manager}'s; generate one yourself and pass it as sbom-file`);
      }
      return { root: at, file: found.find((f) => LOCKFILES[f] === manager), manager };
    }
    if (at === stop || at === path.dirname(at)) {
      throw new Error(`no npm or pnpm lockfile in ${dir} or above it; commit one, or pass an SBOM as sbom-file`);
    }
  }
}

// Copy what the generator reads, and only that, to `copy`. The checkout's own
// .npmrc, pnpm-workspace.yaml and packageManager field stay behind: they can
// name credentials, hooks and another version of the tool.
function copyManifests(root, copy, dirs) {
  for (const dir of new Set(['.', ...dirs])) {
    const from = path.join(root, dir, 'package.json');
    const inside = !path.relative(root, from).startsWith('..');
    if (!inside || !fs.existsSync(from)) continue;
    const { packageManager, devEngines, scripts, pnpm, ...manifest } = readJson(from);
    // npm cannot describe a root without a version, which private roots often lack.
    writeJson(path.join(copy, dir, 'package.json'), { name: 'root', version: '0.0.0', ...manifest });
  }
}

async function npmLockSbom(subject, lock, { work, env, io, fetchTool }) {
  const copy = path.join(work, 'copy');
  const lockJson = readJson(path.join(lock.root, lock.file));
  const packages = lockJson.packages ?? {};
  if (packages['']) packages[''] = { name: 'root', version: '0.0.0', ...packages[''] };
  const members = Object.values(packages).filter((p) => p.link && p.resolved).map((p) => p.resolved);
  copyManifests(lock.root, copy, members);
  writeJson(path.join(copy, lock.file), lockJson);

  const member = posix(path.relative(lock.root, subject.dir));
  if (member && !members.includes(member)) {
    throw new Error(`${member} is not a workspace in ${path.join(lock.root, lock.file)}`);
  }
  const cli = await fetchTool('npm', work, env, io);
  const bom = JSON.parse(exec(process.execPath, [
    cli, 'sbom', '--sbom-format=cyclonedx', '--omit=dev', '--package-lock-only', '--no-update-notifier',
    ...(member ? [`--workspace=${member}`] : ['--no-workspaces']),
  ], { cwd: copy, env }));
  const described = member ? promote(bom, subject) : bom;
  // npm names a project after its directory, here the copy's.
  described.metadata.component.name = subject.name;
  return described;
}

// npm describes a workspace as a component of the root project. The SBOM is
// about the package, so make it the subject and drop the root.
function promote(bom, { name, version }) {
  const component = bom.components.find((c) => c['bom-ref'] === `${name}@${version}`);
  if (!component) throw new Error(`npm's SBOM does not list ${name}@${version}; is the lockfile up to date?`);
  const root = bom.metadata.component['bom-ref'];
  const { scope, ...promoted } = component;
  bom.metadata.component = promoted;
  bom.components = bom.components.filter((c) => c !== component);
  bom.dependencies = (bom.dependencies ?? []).filter((d) => d.ref !== root);
  return bom;
}

// pnpm writes the versions of pnpm itself and of config dependencies as a YAML
// document of their own, before the workspace's. It has an `importers:` too, so
// only the last document says what the workspace's packages are.
const pnpmWorkspaceDocument = (text) => text.split(/^---[ \t]*\r?\n/m).at(-1);

// The keys of the lockfile's `importers:` block: the workspace's packages.
function pnpmImporters(text) {
  const lines = text.split(/\r?\n/);
  const start = lines.indexOf('importers:');
  if (start === -1) return ['.'];
  const out = [];
  for (const line of lines.slice(start + 1)) {
    if (/^\S/.test(line)) break;
    const key = /^ {2}(\S.*?):(?: \{\})?$/.exec(line);
    if (key) out.push(key[1].replace(/^(['"])(.*)\1$/, '$2'));
  }
  return out;
}

async function pnpmLockSbom(subject, lock, { work, env, io, fetchTool }) {
  const copy = path.join(work, 'copy');
  const text = pnpmWorkspaceDocument(fs.readFileSync(path.join(lock.root, lock.file), 'utf8'));
  const importers = pnpmImporters(text);
  const member = posix(path.relative(lock.root, subject.dir)) || '.';
  if (!importers.includes(member)) {
    throw new Error(`${member} is not a workspace package in ${path.join(lock.root, lock.file)}`);
  }
  copyManifests(lock.root, copy, importers);
  fs.writeFileSync(path.join(copy, lock.file), text);
  // JSON is YAML.
  writeJson(path.join(copy, 'pnpm-workspace.yaml'), { packages: importers.filter((i) => i !== '.' && !i.startsWith('..')) });

  const cli = await fetchTool('pnpm', work, env, io);
  return JSON.parse(exec(cli, [
    '--filter', member === '.' ? '.' : `./${member}`,
    // The store reads CycloneDX 1.5 and 1.6; pnpm's default is 1.7.
    'sbom', '--sbom-format', 'cyclonedx', '--sbom-spec-version', '1.6', '--prod', '--lockfile-only',
  ], { cwd: copy, env }));
}

// A package that declares no dependency of any kind: the whole SBOM is the package.
function bareSbom({ name, version }) {
  const purl = `pkg:npm/${name.replace('@', '%40')}@${version}`;
  return {
    bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
    metadata: { component: { type: 'library', 'bom-ref': purl, name, version, purl } },
    components: [], dependencies: [{ ref: purl }],
  };
}

async function npmSboms([subject], ctx) {
  try {
    const lock = findLockfile(subject.dir, ctx.workspace);
    return [await (lock.manager === 'npm' ? npmLockSbom : pnpmLockSbom)(subject, lock, ctx)];
  } catch (err) {
    if (!subject.needsNothing) throw err;
    ctx.log(`artify-attest: ${err.message}. The package declares no dependencies, so its SBOM needs no lockfile`);
    return [bareSbom(subject)];
  }
}

// ---------------------------------------------------------------------- cargo

const needsOthers = (p) => p.dependencies.some((d) => d.kind !== 'dev' && !d.optional);

function cargoSubjects(dir, wanted, env) {
  const manifest = path.join(dir, 'Cargo.toml');
  if (!fs.existsSync(manifest)) throw new ConfigError(`no Cargo.toml in ${dir}; set working-directory to the crate or workspace you published`);
  const metadata = JSON.parse(exec('cargo', ['metadata', '--no-deps', '--format-version=1', '--offline', '--manifest-path', manifest], { cwd: dir, env }));
  const crates = metadata.packages.map((p) => ({
    name: p.name,
    version: p.version,
    dir: path.dirname(p.manifest_path),
    manifest: p.manifest_path,
    publishable: !(Array.isArray(p.publish) && p.publish.length === 0),
    hasDependencies: needsOthers(p),
    root: metadata.workspace_root,
  }));
  if (wanted.length > 0) {
    return wanted.map((name) => crates.find((c) => c.name === name) ?? (() => {
      throw new ConfigError(`packages names ${name}, which is not a crate of this workspace (${crates.map((c) => c.name).join(', ')})`);
    })());
  }
  const here = crates.find((c) => path.resolve(c.manifest) === path.resolve(manifest));
  if (here) return [here];
  const publishable = crates.filter((c) => c.publishable);
  if (publishable.length === 1) return publishable;
  throw new ConfigError(`this workspace has ${publishable.length} publishable crates (${publishable.map((c) => c.name).join(', ')}); ` +
    'name the ones you published in packages');
}

const ownCargoHome = (env = process.env) => env.CARGO_HOME || path.join(os.homedir(), '.cargo');

// A CARGO_HOME with the job's downloaded crates and registry names but not its
// credentials.toml. Tokens written into config.toml itself are blanked.
function cargoEnv(home, env = process.env) {
  const own = ownCargoHome(env);
  const cargoHome = path.join(home, 'cargo');
  fs.mkdirSync(cargoHome, { recursive: true });
  for (const dir of ['registry', 'git']) {
    // On a fresh runner neither exists until `cargo fetch` fills it, after this.
    fs.mkdirSync(path.join(own, dir), { recursive: true });
    fs.symlinkSync(path.join(own, dir), path.join(cargoHome, dir), 'junction');
  }
  for (const file of ['config.toml', 'config']) {
    if (!fs.existsSync(path.join(own, file))) continue;
    const text = fs.readFileSync(path.join(own, file), 'utf8');
    fs.writeFileSync(path.join(cargoHome, file), text.replace(/((?:token|secret-key)["']?\s*=\s*)("(?:[^"\\]|\\.)*"|'[^']*')/g, '$1""'));
    break;
  }
  return {
    ...cleanEnv(home, env),
    CARGO_HOME: cargoHome,
    RUSTUP_HOME: env.RUSTUP_HOME || path.join(os.homedir(), '.rustup'),
    CARGO_NET_OFFLINE: 'true',
  };
}

// `configured` is where cargo runs, for the .cargo/config.toml and toolchain
// it finds from there. `published`: what is in `root` is a published crate, so
// its own lockfile and manifest decide, and nothing may be resolved again.
async function cargoSboms(subjects, { work, env, io, log, fetchTool, configured = subjects[0].root, published = false }) {
  const { root } = subjects[0];
  const manifest = path.join(root, 'Cargo.toml');
  const lockfile = path.join(root, 'Cargo.lock');
  const hadLock = fs.existsSync(lockfile);
  if (published && !hadLock) throw new Error('it was published without a Cargo.lock, so which versions it was built with is not recorded; make the SBOM yourself and pass it as sbom-file');
  const output = `artify-sbom-${randomUUID()}`;
  let written = [];
  try {
    // cargo itself, with the job's own credentials, downloads what is missing
    // (crates for other platforms, mostly): it has just published with them.
    // The generator then works offline, without them.
    try {
      exec('cargo', ['fetch', ...(hadLock ? ['--locked'] : []), '--manifest-path', manifest], { cwd: configured, env: process.env });
    } catch (err) {
      if (published) throw err;
      log(`artify-attest: ${err.message}; generating the SBOM from the crates already downloaded`);
    }
    const members = JSON.parse(exec('cargo', ['metadata', '--no-deps', '--format-version=1', '--manifest-path', manifest], { cwd: configured, env })).packages;
    if (published) subjects[0].hasDependencies = needsOthers(members[0]);
    written = members.map((p) => path.join(path.dirname(p.manifest_path), `${output}.json`));
    const cli = await fetchTool('cargo-cyclonedx', work, env, io);
    exec(cli, ['cyclonedx', '--manifest-path', manifest, '--format', 'json', '--spec-version', '1.6', '--target', 'all', '--override-filename', output], { cwd: configured, env });
    return subjects.map((s) => {
      // Component ids carry the checkout's absolute path; make them relative.
      const text = fs.readFileSync(path.join(s.dir, `${output}.json`), 'utf8');
      const prefix = JSON.stringify(`file://${root.startsWith('/') ? '' : '/'}${posix(root)}`).slice(1, -1);
      const bom = JSON.parse(text.replaceAll(prefix, 'file://'));
      const { name, version } = bom.metadata?.component ?? {};
      if (name !== s.name || version !== s.version) throw new Error(`the SBOM of ${s.name}@${s.version} says it is about ${name}@${version}`);
      // A published crate depends on registries only: the configuration cargo found put a directory in their place.
      const local = published && bom.components?.find((c) => c['bom-ref']?.startsWith('path+file:'));
      if (local) throw new Error(`cargo took ${local.name} from a directory, as \`paths\` or \`[patch]\` in .cargo/config.toml says, not from a registry`);
      return bom;
    });
  } finally {
    for (const file of written) fs.rmSync(file, { force: true });
    if (!hadLock) fs.rmSync(lockfile, { force: true });
  }
}

// The second half of from-published-crate (see published.js).
async function generatePublished(plan, { work, io, log = () => {}, fetchTool = pinnedTool }) {
  const env = cargoEnv(path.join(work, 'published-home'));
  const kept = [];
  for (const { published, configured, ...subject } of plan.subjects) {
    const { name, version } = subject;
    try {
      const root = unpack(fs.readFileSync(path.join(published, 'crate')), published, `${name}-${version}`);
      const crate = { name, version, dir: root, root };
      const [bom] = await cargoSboms([crate], { work, env, io, log, fetchTool, configured, published: true });
      const file = path.join(published, 'sbom.cdx.json');
      // No time in it: the same crate gives the same bytes, whichever commit asks.
      writeJson(file, settle(bom, crate));
      log(`artify-attest: SBOM of ${name}@${version}, from the published crate, lists ${bom.components?.length ?? 0} component(s)`);
      kept.push({ ...subject, documents: [{ kind: 'SBOM', file }] });
    } catch (err) {
      plan.problems.push(`nothing attached to ${name}@${version}: ${err.message}`);
    } finally {
      try {
        fs.rmSync(path.join(published, `${name}-${version}`), { recursive: true, force: true });
      } catch (err) {
        log(`artify-attest: could not remove the unpacked ${name}@${version}: ${err.message}`);
      }
    }
  }
  plan.subjects = kept;
}

// ----------------------------------------------------------------------- pypi

function pypiSubjects(dir) {
  try {
    return [pypiSubject(dir)];
  } catch (err) {
    throw new ConfigError(err.message);
  }
}

const GENERATE = { npm: npmSboms, cargo: cargoSboms, pypi: pypiSboms };

// --------------------------------------------------------------------- common

function commitTime(workspace) {
  try {
    const seconds = execFileSync('git', ['log', '-1', '--format=%ct'], { cwd: workspace, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    return new Date(Number(seconds.trim()) * 1000).toISOString();
  } catch {
    return undefined;
  }
}

// The same commit gives the same bytes, so a re-run attaches nothing new: drop
// the random serial number and use the commit's time.
function settle(bom, subject, timestamp) {
  if (bom.bomFormat !== 'CycloneDX') throw new Error('the generator did not write a CycloneDX document');
  if (subject.hasDependencies && !(bom.components?.length > 0)) {
    throw new Error(`the SBOM of ${subject.name} lists no component, but the package has dependencies`);
  }
  delete bom.serialNumber;
  if (timestamp) bom.metadata.timestamp = timestamp;
  else delete bom.metadata.timestamp;
  return bom;
}

function checkedDocument(file, workspace, input) {
  const full = path.resolve(workspace, file);
  if (!fs.existsSync(full)) throw new Error(`${input} ${file} does not exist`);
  try {
    readJson(full);
  } catch (err) {
    throw new Error(`${input} ${file} is not a JSON document (${err.message})`);
  }
  return full;
}

// Who signs: public Sigstore, or sigchain, which publishes nothing. A private
// repository never gets the public one unless it asks for it by name, and one
// whose visibility is not known counts as private.
function signingInstance({ sigstoreInstance = '', visibility = '', sigchainCaUrl = '', sigchainTsaUrl = '' }) {
  if (!['', 'sigchain', 'public'].includes(sigstoreInstance)) throw new ConfigError(`sigstore-instance must be 'sigchain' or 'public' (got '${sigstoreInstance}')`);
  const name = sigstoreInstance || (visibility === 'public' ? 'public' : 'sigchain');
  if (name === 'public') return { name, asked: sigstoreInstance === 'public' };
  let at;
  try {
    at = authorities({ ca: sigchainCaUrl, tsa: sigchainTsaUrl });
  } catch (err) {
    throw new ConfigError(err.message);
  }
  if (!at) throw new ConfigError(NOT_IN_SERVICE);
  return { name, authorities: at };
}

// Returns { subjects: [{ name, version, documents: [{ kind, file }] }], problems: [string] }.
async function plan(inputs, { temp, workspace, commit, io, log = () => {}, warn = () => {}, fetchTool = pinnedTool }) {
  const { ecosystem, tenant, workingDirectory, packages, sbom, sbomFile, sbomFiles = '', lockfile = '', provenanceBundle, signProvenanceFiles = '', vexFiles = '', signVex = 'false', readBack = 'false', fromPublished = 'false', dryRun = false, onFailure } = inputs;
  if (!SUPPORTED.has(ecosystem)) {
    throw new ConfigError(ecosystem === 'agent'
      ? "this action attests npm, cargo and pypi packages; attach to an agent package with `artify-cli attestation attach`"
      : `Artify's attestation store does not support ecosystem '${ecosystem}' yet, so nothing can be attached. ` +
        'This action supports npm, cargo and pypi; remove this step.');
  }
  if (!/^[A-Za-z0-9_-]+$/.test(tenant)) throw new ConfigError(`tenant must be the <tenant> of your registry URL, /t/<tenant> (got '${tenant}')`);
  if (sbom !== 'true' && sbom !== 'false') throw new ConfigError(`sbom must be 'true' or 'false' (got '${sbom}')`);
  if (onFailure !== 'warn' && onFailure !== 'fail') throw new ConfigError(`on-failure must be 'warn' or 'fail' (got '${onFailure}')`);
  if (sbom === 'false' && sbomFile) throw new ConfigError("sbom-file is set, but sbom is 'false'");
  const wantsVex = vexFiles.trim() !== '';
  const wantsProvenance = signProvenanceFiles.trim() !== '';
  if (wantsProvenance && provenanceBundle) throw new ConfigError('sign-provenance-files signs what provenance-bundle has signed already; set one of them');
  if (signVex !== 'true' && signVex !== 'false') throw new ConfigError(`sign-vex must be 'true' or 'false' (got '${signVex}')`);
  if (signVex === 'true' && !wantsVex) throw new ConfigError("sign-vex is 'true', but vex-files is empty");
  if (readBack !== 'true' && readBack !== 'false') throw new ConfigError(`read-back must be 'true' or 'false' (got '${readBack}')`);
  if (fromPublished !== 'true' && fromPublished !== 'false') throw new ConfigError(`from-published-crate must be 'true' or 'false' (got '${fromPublished}')`);
  if (fromPublished === 'true' && ecosystem !== 'cargo') throw new ConfigError('from-published-crate is for cargo: only a crate carries the lockfile it was published with');
  const instance = wantsProvenance || signVex === 'true' ? signingInstance(inputs) : undefined;
  // SBOMs of versions already published: each says which one it is about.
  const sbomsOnly = sbomFiles.trim() !== '';
  if (sbomsOnly) {
    const other = Object.entries({ 'sbom: false': sbom === 'false', 'sbom-file': sbomFile, packages: packages.trim(), 'provenance-bundle': provenanceBundle, 'sign-provenance-files': wantsProvenance, 'vex-files': wantsVex })
      .filter(([, set]) => set).map(([name]) => name);
    if (other.length > 0) throw new ConfigError(`sbom-files goes alone, to the version each document names; remove ${other.join(', ')}`);
  }
  // VEX alone is about versions already published: the documents say which.
  const vexOnly = sbom === 'false' && !provenanceBundle && !wantsProvenance && wantsVex;
  if (sbom === 'false' && !provenanceBundle && !wantsProvenance && !wantsVex) {
    throw new ConfigError("nothing to attach: sbom is 'false', and provenance-bundle, sign-provenance-files and vex-files are empty");
  }
  const wanted = packages.split(/[\s,]+/).filter(Boolean);
  if (ecosystem !== 'cargo' && wanted.length > 0) {
    throw new ConfigError(`packages is for cargo workspaces; for ${ecosystem} use one step per package, with working-directory`);
  }
  if (lockfile && (ecosystem !== 'pypi' || sbom === 'false' || sbomFile || sbomsOnly)) {
    throw new ConfigError('lockfile says what to generate the SBOM of a pypi package from; remove it');
  }
  // A Python version is several files, and signing and VEX here know versions of one.
  if (ecosystem === 'pypi' && (wantsProvenance || wantsVex)) {
    throw new ConfigError(`${wantsProvenance ? 'sign-provenance-files' : 'vex-files'} is for npm and cargo; for pypi this action attaches SBOMs and a provenance-bundle`);
  }
  if (vexOnly && wanted.length > 0) {
    throw new ConfigError('vex-files alone go to every version the documents name; remove packages');
  }
  if (fromPublished === 'true') {
    const other = Object.entries({ 'sbom: false': sbom === 'false', 'sbom-file': sbomFile, 'sbom-files': sbomsOnly, 'provenance-bundle': provenanceBundle, 'sign-provenance-files': wantsProvenance, 'vex-files': wantsVex })
      .filter(([, set]) => set).map(([name]) => name);
    if (other.length > 0) throw new ConfigError(`from-published-crate attaches SBOMs only, and generates them; move ${other.join(', ')} to a step of its own`);
  }
  if (sbomFile && wanted.length > 1) throw new ConfigError('sbom-file describes one crate; use one step per crate');

  // Real paths throughout: cargo and process.cwd() both answer with them.
  const realWorkspace = fs.realpathSync(workspace);
  const requested = path.resolve(realWorkspace, workingDirectory);
  if (!fs.existsSync(requested)) throw new ConfigError(`working-directory ${workingDirectory} does not exist`);
  const dir = fs.realpathSync(requested);
  const work = fs.mkdtempSync(path.join(fs.realpathSync(temp), 'artify-attest-'));
  const home = path.join(work, 'home');
  fs.mkdirSync(home);
  const published = vexOnly || sbomsOnly;
  const env = ecosystem === 'cargo' && !published ? cargoEnv(home) : cleanEnv(home);

  const found = published ? [] : ecosystem === 'npm' ? [npmSubject(dir)] : ecosystem === 'pypi' ? pypiSubjects(dir) : cargoSubjects(dir, wanted, env);
  const subjects = found.map(({ name, version, written }) => ({ name, version, written, documents: [] }));
  const problems = [];
  const attempt = async (what, fn) => {
    try {
      await fn();
    } catch (err) {
      problems.push(`${what}: ${err.message}`);
    }
  };

  if (sbomsOnly) {
    await attempt('no SBOM', () => {
      for (const { name, version, written, file } of readSboms(sbomFiles, realWorkspace, ecosystem)) subjects.push({ name, version, written, documents: [{ kind: 'SBOM', file }] });
    });
  } else if (sbomFile) {
    await attempt('no SBOM', () => {
      subjects[0].documents.push({ kind: 'SBOM', file: checkedDocument(sbomFile, realWorkspace, 'sbom-file') });
    });
  } else if (fromPublished === 'true' && !dryRun) {
    // published.js fills these in, with the token this step is not given.
    for (const s of subjects) s.configured = dir;
  } else if (sbom === 'true') {
    await attempt('no SBOM was generated', async () => {
      const boms = await GENERATE[ecosystem](found, { work, env, io, log, warn, fetchTool, exec, lockfile, workspace: realWorkspace });
      const timestamp = commitTime(dir);
      boms.forEach((bom, i) => {
        const file = path.join(work, `sbom-${i}.cdx.json`);
        writeJson(file, settle(bom, found[i], timestamp));
        subjects[i].documents.push({ kind: 'SBOM', file });
        log(`artify-attest: SBOM of ${found[i].name}@${found[i].version} lists ${bom.components?.length ?? 0} component(s)`);
      });
    });
  }
  if (provenanceBundle) {
    await attempt('no provenance', () => {
      const file = checkedDocument(provenanceBundle, realWorkspace, 'provenance-bundle');
      for (const s of subjects) s.documents.push({ kind: 'provenance', file, signed: true });
    });
  }
  if (wantsProvenance) {
    await attempt('no provenance', async () => {
      assertCheckout(dir, commit, work);
      const built = archives(signProvenanceFiles, realWorkspace, ecosystem);
      for (const s of subjects) {
        // One file for all: they get one signature.
        await attempt(`no provenance of ${s.name}@${s.version}`, () => {
          s.documents.push({ kind: 'provenance', file: path.join(work, 'provenance.json'), sign: true, built: built.digests(s) });
        });
      }
      problems.push(...built.faults());
    });
  }
  if (wantsVex) {
    await attempt('no VEX', () => {
      const documents = vex.readDocuments(vexFiles, realWorkspace);
      if (vexOnly) {
        log('artify-attest: only VEX to attach, so each document goes to every published version it names');
        for (const d of documents) {
          if (!vex.names(d, ecosystem)) log(`artify-attest: ${d.label} names no ${ecosystem} package; skipped`);
        }
        subjects.push(...vex.namedSubjects(documents, ecosystem));
        if (subjects.length === 0) throw new Error(`no document in vex-files names a version of an ${ecosystem} package`);
        return;
      }
      for (const s of subjects) {
        const sbomDocument = s.documents.find((d) => d.kind === 'SBOM');
        const claims = sbomDocument ? vex.unreviewed(documents, ecosystem, s, readJson(sbomDocument.file)) : [];
        if (claims.length > 0) {
          warn(`artify-attest: ${s.name}@${s.version} still contains what a VEX document says does not affect another version: ` +
            `${claims.join(', ')}. Check whether that holds for ${s.version}, and add it to a document if so`);
        }
        const about = vex.documentsFor(documents, ecosystem, s);
        s.documents.push(...about);
        log(`artify-attest: ${about.length} of ${documents.length} VEX document(s) name ${s.name}@${s.version}`);
      }
    });
  }
  if (signVex === 'true') {
    for (const s of subjects) for (const d of s.documents) if (d.vex) d.sign = true;
  }
  const planFile = path.join(work, 'plan.json');
  writeJson(planFile, { subjects, problems, instance });
  return { subjects, problems, planFile, instance };
}

// What a dry run says instead of attaching. Every problem fails it: nothing has
// been published that a red job would come too late for.
function reportDryRun(core, { subjects, problems }) {
  for (const { name, version, documents } of subjects) {
    for (const { kind, sign } of documents) core.info(`artify-attest: dry run: would ${sign ? 'sign and attach' : 'attach'} ${kind} to ${name}@${version}`);
  }
  for (const problem of problems) core.error(`artify-attest: ${problem}`);
  if (problems.length > 0) core.setFailed('artify-attest: dry run: not everything asked for could be attached');
  else core.notice('artify-attest: dry run: the checks passed; nothing was signed or attached');
}

// The github-script entry point.
async function run({ core }, { fetchTool = pinnedTool } = {}) {
  const e = process.env;
  try {
    const dryRun = e.ATTEST_DRY_RUN || 'false';
    // The later steps run unless this is 'true', so nothing else may pass for it.
    if (dryRun !== 'true' && dryRun !== 'false') throw new ConfigError(`dry-run must be 'true' or 'false' (got '${dryRun}')`);
    const result = await plan({
      ecosystem: e.ATTEST_ECOSYSTEM,
      tenant: e.ATTEST_TENANT,
      workingDirectory: e.ATTEST_WORKING_DIRECTORY || '.',
      packages: e.ATTEST_PACKAGES || '',
      sbom: e.ATTEST_SBOM || 'true',
      sbomFile: e.ATTEST_SBOM_FILE || '',
      sbomFiles: e.ATTEST_SBOM_FILES || '',
      lockfile: e.ATTEST_LOCKFILE || '',
      provenanceBundle: e.ATTEST_PROVENANCE_BUNDLE || '',
      signProvenanceFiles: e.ATTEST_SIGN_PROVENANCE_FILES || '',
      vexFiles: e.ATTEST_VEX_FILES || '',
      signVex: e.ATTEST_SIGN_VEX || 'false',
      readBack: e.ATTEST_READ_BACK || 'false',
      fromPublished: e.ATTEST_FROM_PUBLISHED || 'false',
      dryRun: dryRun === 'true',
      sigstoreInstance: e.ATTEST_SIGSTORE_INSTANCE || '',
      visibility: e.ATTEST_VISIBILITY || '',
      sigchainCaUrl: e.ATTEST_SIGCHAIN_CA_URL || '',
      sigchainTsaUrl: e.ATTEST_SIGCHAIN_TSA_URL || '',
      onFailure: e.ATTEST_ON_FAILURE || 'warn',
    }, {
      temp: e.RUNNER_TEMP,
      workspace: e.GITHUB_WORKSPACE,
      commit: e.GITHUB_SHA,
      io: { log: (line) => core.warning(line) },
      log: (line) => core.info(line),
      warn: (line) => core.warning(line),
      fetchTool,
    });
    if (dryRun === 'true') reportDryRun(core, result);
    else core.setOutput('plan', result.planFile);
  } catch (err) {
    core.setFailed(`artify-attest: ${err.message}`);
  }
}

module.exports = { run, plan, generatePublished, cleanEnv, cargoEnv, pnpmImporters, ConfigError };
