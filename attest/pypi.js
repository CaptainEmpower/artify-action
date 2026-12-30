// Python projects: which version a pyproject.toml is about, and its SBOM from
// uv.lock. The store takes an SBOM of a version, not of a file: it is about every
// file the version has when it is attached, wheels and sdist alike.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,212}[A-Za-z0-9])?$/;
const VERSION = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/;
const PHASE = { alpha: 'a', beta: 'b', c: 'rc', pre: 'rc', preview: 'rc' };

// PEP 503: the one spelling that every other compares equal to.
const normalizeName = (name) => (NAME.test(name) ? name.toLowerCase().replace(/[-_.]+/g, '-') : null);

// PEP 440's normal form, which build tools write into what they publish
// (`1.0-beta1` becomes `1.0b1`). The store looks a version up by that text. Null
// when it is no version.
function normalizeVersion(version) {
  const m = VERSION.exec(String(version).trim().toLowerCase());
  if (!m) return null;
  const [, epoch, release, pre, preN, postOnly, post, postN, dev, devN, local] = m;
  const plain = (digits) => (digits || '0').replace(/^0+(?=\d)/, '');
  return [
    epoch && plain(epoch) !== '0' ? `${plain(epoch)}!` : '',
    release.split('.').map(plain).join('.'),
    pre ? `${PHASE[pre] ?? pre}${plain(preN)}` : '',
    postOnly || post ? `.post${plain(postOnly ?? postN)}` : '',
    dev ? `.dev${plain(devN)}` : '',
    local ? `+${local.split(/[-_.]/).map((p) => (/^\d+$/.test(p) ? plain(p) : p)).join('.')}` : '',
  ].join('');
}

// { name, version } as the store knows them, or null.
function versionOf(name, version) {
  const [n, v] = [normalizeName(String(name)), normalizeVersion(version)];
  return n && v ? { name: n, version: v } : null;
}

// The text of the [project] table. Not a TOML parser: it reads the two plain
// strings the standard requires there, and uv, which is one, has to agree with
// both before its SBOM is used.
function projectTable(text) {
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((l) => /^\s*\[\s*project\s*\]\s*(?:#.*)?$/.test(l));
  if (start === -1) return null;
  const length = lines.slice(start + 1).findIndex((l) => /^\s*\[\[?\s*[\w"'][^\]]*\]\]?\s*(?:#.*)?$/.test(l));
  return lines.slice(start + 1, length === -1 ? undefined : start + 1 + length).join('\n');
}
const field = (table, key) => new RegExp(String.raw`^\s*${key}\s*=\s*(?:"([^"\\]*)"|'([^']*)')\s*(?:#.*)?$`, 'm').exec(table)?.slice(1).find((v) => v !== undefined);

function pypiSubject(dir) {
  const manifest = path.join(dir, 'pyproject.toml');
  if (!fs.existsSync(manifest)) throw new Error(`no pyproject.toml in ${dir}; set working-directory to the project you published`);
  const table = projectTable(fs.readFileSync(manifest, 'utf8'));
  const [name, version] = ['name', 'version'].map((key) => table && field(table, key));
  if (!name) throw new Error(`${manifest} has no name in [project]`);
  if (!version) {
    throw new Error(`${manifest} has no version in [project]. If the build sets it, ` +
      'make the SBOM yourself with that version in metadata.component, and pass it as sbom-files');
  }
  const subject = versionOf(name, version);
  if (!subject) throw new Error(`${manifest}: '${name}' ${version} is not a Python project name and version`);
  return { ...subject, dir, hasDependencies: /^\s*dependencies\s*=\s*\[(?:\s|#.*)*["']/m.test(table) };
}

function assertLock(dir, stop) {
  for (let at = dir; ; at = path.dirname(at)) {
    if (fs.existsSync(path.join(at, 'uv.lock'))) return;
    if (at === stop || at === path.dirname(at)) {
      throw new Error(`no uv.lock in ${dir} or above it. SBOMs are generated from uv's lockfile only; for another, generate one yourself and pass it as sbom-file`);
    }
  }
}

// `--frozen` takes uv.lock as it is and writes nothing. Nothing is resolved or
// downloaded, so the private indexes the lock names need no credential here.
async function pypiSboms([subject], { workspace, work, env, io, fetchTool, exec }) {
  assertLock(subject.dir, workspace);
  const cli = await fetchTool('uv', work, env, io);
  const bom = JSON.parse(exec(cli, [
    'export', '--frozen', '--no-config', '--no-cache', '--quiet', '--package', subject.name, '--no-default-groups',
    '--format', 'cyclonedx1.5', '--preview-features', 'sbom-export',
  ], { cwd: subject.dir, env: { ...env, UV_OFFLINE: '1', UV_PYTHON_DOWNLOADS: 'never' } }));
  const { name, version } = bom.metadata?.component ?? {};
  const said = versionOf(name, version);
  if (said?.name !== subject.name || said.version !== subject.version) {
    throw new Error(`uv.lock is about ${name}@${version}, but pyproject.toml says ${subject.name}@${subject.version}; is the lockfile up to date?`);
  }
  return [bom];
}

module.exports = { pypiSubject, pypiSboms, versionOf, normalizeVersion };
