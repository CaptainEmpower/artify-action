// Python projects: which version a pyproject.toml is about, and its SBOM from
// its lockfile. The store takes an SBOM of a version, not of a file: it is about every
// file the version has when it is attached, wheels and sdist alike.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const { versionOf } = require('./pypi-names.js');
const { lockedSbom, readsLock, compared } = require('./python-locks.js');

// The text of a table. Not a TOML parser: it reads two plain strings before
// anything is downloaded, and a parser has to agree with both before an SBOM
// is used.
function tableOf(text, header) {
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((l) => header.test(l));
  if (start === -1) return '';
  const length = lines.slice(start + 1).findIndex((l) => /^\s*\[\[?\s*[\w"'][^\]]*\]\]?\s*(?:#.*)?$/.test(l));
  return lines.slice(start + 1, length === -1 ? undefined : start + 1 + length).join('\n');
}
const field = (table, key) => new RegExp(String.raw`^[ \t]*${key}[ \t]*=[ \t]*(?:"([^"\\]*)"|'([^']*)')[ \t]*(?:#.*)?$`, 'm').exec(table)?.slice(1).find((v) => v !== undefined);

function pypiSubject(dir) {
  const manifest = path.join(dir, 'pyproject.toml');
  if (!fs.existsSync(manifest)) throw new Error(`no pyproject.toml in ${dir}; set working-directory to the project you published`);
  const text = fs.readFileSync(manifest, 'utf8');
  // Poetry reads its own table for what [project] leaves out.
  const tables = [/^\s*\[\s*project\s*\]\s*(?:#.*)?$/, /^\s*\[\s*tool\s*\.\s*poetry\s*\]\s*(?:#.*)?$/].map((header) => tableOf(text, header));
  const [name, version] = ['name', 'version'].map((key) => field(tables[0], key) ?? field(tables[1], key));
  if (!name) throw new Error(`${manifest} has no name in [project] or [tool.poetry]; make the SBOM yourself, and pass it as sbom-files`);
  if (!version) {
    throw new Error(`${manifest} has no version in [project] or [tool.poetry]. If the build sets it, ` +
      'make the SBOM yourself with that version in metadata.component, and pass it as sbom-files');
  }
  const subject = versionOf(name, version);
  if (!subject) throw new Error(`${manifest}: '${name}' ${version} is not a Python project name and version`);
  return { ...subject, dir };
}

const LOCKS = ['uv.lock', 'poetry.lock', 'pdm.lock', 'Pipfile.lock', 'pylock.toml'];

// The lockfile to read: the one that was named, or the only one beside the
// project. A uv workspace has its uv.lock above the project.
const nearestUvLock = (dir, workspace) => {
  for (let at = dir; ; at = path.dirname(at)) {
    if (fs.existsSync(path.join(at, 'uv.lock'))) return path.join(at, 'uv.lock');
    if (at === workspace || at === path.dirname(at)) return null;
  }
};
function findLock(dir, workspace, named) {
  if (named) {
    const file = path.resolve(workspace, named);
    if (!fs.existsSync(file)) throw new Error(`lockfile ${named} does not exist`);
    if (path.basename(file) !== 'uv.lock' && !readsLock(file)) throw new Error(`lockfile ${named} is none that this action reads (${LOCKS.join(', ')} or a requirements .txt)`);
    // uv takes the one it finds, and cannot be given another.
    if (path.basename(file) === 'uv.lock' && file !== nearestUvLock(dir, workspace)) throw new Error(`lockfile ${named} is not the uv.lock of the project in ${dir}`);
    return file;
  }
  const beside = LOCKS.filter((f) => fs.existsSync(path.join(dir, f)));
  if (beside.length > 1) throw new Error(`${dir} has ${beside.join(' and ')}; say which one the package is locked by, with lockfile`);
  if (beside.length === 1) return path.join(dir, beside[0]);
  const above = nearestUvLock(dir, workspace);
  if (above) return above;
  throw new Error(`no lockfile in ${dir} (${LOCKS.join(', ')}). Name one with lockfile, such as a requirements.txt that pins ` +
    'every package, or generate an SBOM yourself and pass it as sbom-file');
}

// A lockfile can name a package by a URL with a password or a signed query, and
// uv copies it into the purl. Drop both, and keep the address and git's commit.
function publicUrl(url) {
  const commit = /#[0-9a-f]{40,64}$/.exec(url)?.[0] ?? '';
  return url.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/?#]*@/i, '$1').replace(/[?#].*$/s, '') + commit;
}
function publicPurl(purl) {
  const [base, qualifiers] = purl.split(/\?(.*)/s);
  if (!qualifiers) return purl;
  // uv writes a `&` inside a value as it is, and a `=` as `%3D`.
  return `${base}?${qualifiers.split(/&(?=[a-z0-9._-]+=)/i).map((q) => {
    const [key, value = ''] = q.split(/=(.*)/s);
    const url = decodeURIComponent(value);
    const clean = publicUrl(url);
    return clean === url ? q : `${key}=${encodeURIComponent(clean)}`;
  }).join('&')}`;
}

// `--frozen` takes uv.lock as it is and writes nothing. Nothing is resolved or
// downloaded, so the private indexes the lock names need no credential here.
function uvSbom(subject, cli, { env, exec }) {
  const bom = JSON.parse(exec(cli, [
    'export', '--frozen', '--no-config', '--no-cache', '--quiet', '--package', subject.name, '--no-default-groups',
    '--format', 'cyclonedx1.5', '--preview-features', 'sbom-export',
  ], { cwd: subject.dir, env: { ...env, UV_OFFLINE: '1', UV_PYTHON_DOWNLOADS: 'never' } }));
  const { name, version } = bom.metadata?.component ?? {};
  const said = versionOf(name, version);
  if (said?.name !== subject.name || said.version !== subject.version) {
    throw new Error(`uv.lock is about ${name}@${version}, but pyproject.toml says ${subject.name}@${subject.version}; is the lockfile up to date?`);
  }
  for (const c of bom.components ?? []) if (c.purl) c.purl = publicPurl(c.purl);
  return bom;
}

// Tools quote the files they cannot read, and the URLs in those can hold a
// password: drop the lines uv quotes, and what a URL has before its host or after its path.
const scrub = (text) => text.split('\n').filter((l) => !/^\s*\d*\s*\|/.test(l)).join('\n')
  .replace(/:\/\/[^\s"]*/g, (rest) => rest.replace(/^:\/\/.*@/, '://').replace(/\?[^'<>)]*/, ''));

async function pypiSboms(subjects, context) {
  try {
    return await generate(subjects, context);
  } catch (err) {
    throw new Error(scrub(err.message));
  }
}

async function generate([subject], { workspace, work, env, io, log, warn, fetchTool, exec, lockfile }) {
  const lock = findLock(subject.dir, workspace, lockfile);
  const label = path.relative(workspace, lock);
  if (path.relative(workspace, fs.realpathSync(lock)).startsWith('..')) throw new Error(`lockfile ${label} is outside the workspace`);
  const parser = await fetchTool('smol-toml', work, env, io);
  const toml = (file) => JSON.parse(exec(process.execPath, [path.join(__dirname, 'toml.js'), parser, file], { cwd: work, env }));
  const manifest = toml(path.join(subject.dir, 'pyproject.toml'));
  const [name, version] = ['name', 'version'].map((key) => manifest.project?.[key] ?? manifest.tool?.poetry?.[key]);
  const said = versionOf(name, version);
  if (said?.name !== subject.name || said.version !== subject.version) throw new Error(`pyproject.toml is about ${name}@${version}, not ${subject.name}@${subject.version}`);

  let bom;
  if (path.basename(lock) === 'uv.lock') {
    bom = uvSbom(subject, await fetchTool('uv', work, env, io), { env, exec });
  } else {
    try {
      const read = lockedSbom(subject, lock, { manifest, toml, workspace });
      bom = read.bom;
      if (read.doubt) warn(`artify-attest: ${label} may not list every package: ${read.doubt}. The SBOM says so too`);
    } catch (err) {
      throw new Error(`${label}: ${err.message}`);
    }
  }
  const beside = path.join(path.dirname(lock), 'pyproject.toml');
  const root = path.basename(lock) === 'uv.lock' && path.dirname(lock) !== subject.dir && fs.existsSync(beside) ? toml(beside) : undefined;
  const { missing, outside, skipped, unsure } = compared(manifest, subject, bom, root);
  if (outside.length > 0) throw new Error(`${label} has versions that pyproject.toml does not allow: ${outside.join('; ')}; is it up to date?`);
  if (unsure.length > 0) warn(`artify-attest: ${label} has versions that pyproject.toml does not allow, unless no platform it supports needs them: ${unsure.join('; ')}`);
  if (skipped.length > 0 && !bom.compositions) warn(`artify-attest: ${label} does not list ${skipped.join(', ')}, which pyproject.toml requires for some platforms; is it up to date?`);
  if (missing.length > 0) throw new Error(`${label} does not list ${missing.join(', ')}, which pyproject.toml requires; is it up to date?`);
  log(`artify-attest: read ${label}`);
  return [bom];
}

module.exports = { pypiSubject, pypiSboms };
