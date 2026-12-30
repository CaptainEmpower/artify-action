// The packages that a Python lockfile other than uv.lock lists for a project,
// as a CycloneDX document. Read as data: no package manager, no interpreter and
// no network. Development groups and extras are left out, as uv's export does.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { versionOf, normalizeName } = require('./pypi-names.js');

const PYPI = /^https:\/\/(?:pypi\.org\/simple|pypi\.python\.org\/simple|files\.pythonhosted\.org)(?:\/|$)/;

// An index URL can carry a password, and the SBOM is published.
function publicUrl(text) {
  const url = URL.canParse(text) ? new URL(text) : null;
  if (!url || !/^https?:$/.test(url.protocol)) return null;
  return `${url.origin}${url.pathname}`;
}

// `index` is where it came from; `elsewhere` marks a git, URL or path source,
// which is no release of an index, so it gets no package URL.
function component({ name, version, index, elsewhere }) {
  const n = normalizeName(String(name ?? ''));
  if (!n) throw new Error(`'${name}' is not a Python package name`);
  if (elsewhere) return { type: 'library', 'bom-ref': `${n}@${version ?? 'source'}`, name: n, ...(version ? { version: String(version) } : {}) };
  const locked = versionOf(n, version ?? '');
  if (!locked) throw new Error(`${n} has no version`);
  const from = index && !PYPI.test(index) ? publicUrl(index) : null;
  const purl = `pkg:pypi/${n}@${encodeURIComponent(locked.version)}${from ? `?repository_url=${encodeURIComponent(from)}` : ''}`;
  return { type: 'library', 'bom-ref': purl, name: n, version: locked.version, purl };
}

// ------------------------------------------------------------- environment markers

// Only `extras` and `dependency_groups` are decided, for a plain install. Any
// other clause depends on the machine, and counts as true: an SBOM of a version
// covers every machine it can be installed on.
function installed(marker, groups) {
  const tokens = marker.match(/"[^"]*"|'[^']*'|[()]|[<>=!~]+|[\w.]+/g) ?? [];
  let at = 0;
  const literal = (t) => (/^["']/.test(t ?? '') ? t.slice(1, -1) : null);
  const either = () => { let v = both(); while (tokens[at] === 'or') { at += 1; v = both() || v; } return v; };
  const both = () => { let v = one(); while (tokens[at] === 'and') { at += 1; v = one() && v; } return v; };
  const one = () => {
    if (tokens[at] === '(') {
      at += 1;
      const v = either();
      if (tokens[at] !== ')') throw new Error(`cannot read the marker ${marker}`);
      at += 1;
      return v;
    }
    const left = tokens[at++];
    const not = tokens[at] === 'not';
    if (not) at += 1;
    const op = tokens[at++];
    const right = tokens[at++];
    if (right === undefined) throw new Error(`cannot read the marker ${marker}`);
    if (op === 'in' && right === 'dependency_groups') return groups.includes(literal(left)) !== not;
    if (op === 'in' && right === 'extras') return not;
    if (left === 'extra' || right === 'extra') return op === '!=';
    return true;
  };
  const v = either();
  if (at !== tokens.length) throw new Error(`cannot read the marker ${marker}`);
  return v;
}

// ---------------------------------------------------------------------- lockfiles

const list = (value) => (Array.isArray(value) ? value : value === undefined ? [] : [value]);
const table = (value) => (value && typeof value === 'object' && !Array.isArray(value) ? value : {});

// Poetry 2 says which groups need a package. Poetry 1 does not, so follow what
// the project requires.
function poetry(lock, manifest) {
  const packages = list(lock.package);
  const of = (p) => {
    const { type, url } = table(p.source);
    return component({ name: p.name, version: p.version, index: type === 'legacy' ? url : undefined, elsewhere: type !== undefined && type !== 'legacy' });
  };
  if (packages.length > 0 && packages.every((p) => p.groups !== undefined)) {
    return packages.filter((p) => p.groups.includes('main') && p.optional !== true).map(of);
  }
  const byName = new Map();
  for (const p of packages) byName.set(normalizeName(p.name), [...(byName.get(normalizeName(p.name)) ?? []), p]);
  const seen = new Set();
  const found = new Set();
  const visit = (name, extras) => {
    const key = `${name}[${[...extras].sort()}]`;
    if (seen.has(key)) return;
    seen.add(key);
    for (const p of byName.get(name) ?? []) {
      found.add(p);
      const wanted = new Set(extras.flatMap((e) => list(table(p.extras)[e]).map((r) => requirement(r)?.name)));
      for (const [dep, spec] of Object.entries(table(p.dependencies))) {
        const n = normalizeName(dep);
        for (const s of list(spec)) if (s.optional !== true || wanted.has(n)) visit(n, list(s.extras));
      }
    }
  };
  for (const { name, extras } of declared(manifest)) visit(name, extras);
  return [...found].map(of);
}

function pdm(lock) {
  const packages = list(lock.package);
  if (!packages.every((p) => p.groups !== undefined)) throw new Error('it does not say which groups need a package; update it with PDM 2.8 or later');
  return packages.filter((p) => p.groups.includes('default')).map((p) => component({ ...p, elsewhere: Boolean(p.git ?? p.url ?? p.path) }));
}

function pylock(lock) {
  if (!/^1(\.|$)/.test(String(lock['lock-version']))) throw new Error(`its lock-version is ${lock['lock-version']}, not 1`);
  const groups = list(lock['default-groups']);
  return list(lock.packages).filter((p) => p.marker === undefined || installed(p.marker, groups))
    .map((p) => component({ ...p, elsewhere: Boolean(p.vcs ?? p.directory ?? p.archive) }));
}

function pipfile(lock) {
  const indexes = new Map(list(lock._meta?.sources).map((s) => [s.name, s.url]));
  if (!lock.default) throw new Error('it has no default section');
  return Object.entries(lock.default).map(([name, p]) => component({
    name, version: p.version?.replace(/^===?/, ''), index: indexes.get(p.index), elsewhere: Boolean(p.git ?? p.file ?? p.path),
  }));
}

// `name[extras]` at the start of a requirement, and what follows.
function requirement(text) {
  const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?\s*(.*)$/s.exec(text);
  const name = m && normalizeName(m[1].replace(/[._-]+$/, ''));
  return name ? { name, extras: (m[2] ?? '').split(',').map((e) => e.trim()).filter(Boolean), rest: m[3] } : null;
}

// pip's requirements format. Every line has to name one version: a range says
// what may be installed, not what was locked.
function requirements(file, workspace, state = { seen: new Set(), index: undefined, hashed: true }) {
  const real = fs.realpathSync(file);
  if (path.relative(workspace, real).startsWith('..')) throw new Error(`${file} is outside the workspace`);
  if (state.seen.has(real)) return [];
  state.seen.add(real);
  const found = [];
  const lines = fs.readFileSync(real, 'utf8').replace(/\\\r?\n/g, ' ').split(/\r?\n/).map((l) => l.replace(/(^|\s)#.*$/, '').trim()).filter(Boolean);
  for (const line of lines) {
    const option = /^(-[a-zA-Z]|--[a-z-]+)(?:\s*=\s*|\s*)(.*)$/.exec(line);
    if (option) {
      const [, flag, value] = option;
      if (flag === '-r' || flag === '--requirement') found.push(...requirements(path.resolve(path.dirname(real), value), workspace, state));
      else if (flag === '-i' || flag === '--index-url') state.index = value;
      // More than one index: which of them a package came from is not written down.
      else if (flag === '--extra-index-url') state.extra = true;
      else if ((flag === '-e' || flag === '--editable') && value !== '.') throw new Error(`'${line}' names no version`);
      continue;
    }
    if (line === '.') continue;
    const r = requirement(line);
    const pin = r && /^\(?\s*===?\s*([^\s;,)*]+)\s*\)?\s*(?=;|--hash|$)/.exec(r.rest);
    if (r && /^@/.test(r.rest)) found.push({ name: r.name, elsewhere: true });
    else if (pin) found.push({ name: r.name, version: pin[1] });
    else throw new Error(`'${line.slice(0, 80)}' does not name one version (name==version)`);
    if (!/\s--hash[=\s]/.test(line)) state.hashed = false;
  }
  return state.seen.values().next().value === real
    ? { packages: found.map((p) => component({ ...p, index: state.extra ? undefined : state.index })), complete: state.hashed }
    : found;
}

// What the manifest requires of every install, without groups, extras or
// anything that only some machines need.
function declared(manifest) {
  if (manifest.project?.dependencies) {
    return manifest.project.dependencies.map((d) => ({ ...requirement(d), marked: d.includes(';') })).filter((d) => d.name);
  }
  return Object.entries(table(manifest.tool?.poetry?.dependencies)).filter(([name]) => name !== 'python').flatMap(([name, spec]) => {
    const specs = list(spec).filter((s) => s.optional !== true);
    return specs.length === 0 ? [] : [{ name: normalizeName(name), extras: specs.flatMap((s) => list(s.extras)), marked: specs.every((s) => s.markers || s.python || s.platform) }];
  });
}

const READERS = { 'poetry.lock': poetry, 'pdm.lock': pdm };

const PYLOCK = /^pylock(?:\..+)?\.toml$/;
const REQUIREMENTS = /\.txt$/;
const readsLock = (file) => [...Object.keys(READERS), 'Pipfile.lock'].includes(path.basename(file)) || PYLOCK.test(path.basename(file)) || REQUIREMENTS.test(file);

// What pyproject.toml requires and the SBOM does not list: the lockfile is older.
function unlisted(manifest, subject, bom) {
  const names = new Set((bom.components ?? []).map((c) => normalizeName(c.name)));
  return [...new Set(declared(manifest).filter((d) => !d.marked && d.name !== subject.name && !names.has(d.name)).map((d) => d.name))];
}

// `toml` reads a TOML file. Returns the CycloneDX document.
function lockedSbom(subject, file, { manifest, toml, workspace }) {
  const base = path.basename(file);
  let packages;
  let complete = true;
  if (base === 'Pipfile.lock') packages = pipfile(JSON.parse(fs.readFileSync(file, 'utf8')));
  else if (READERS[base]) packages = READERS[base](toml(file), manifest);
  else if (PYLOCK.test(base)) packages = pylock(toml(file));
  else ({ packages, complete } = requirements(file, workspace));
  const components = [...new Map(packages.filter((c) => c.name !== subject.name).map((c) => [c['bom-ref'], c])).values()]
    .sort((a, b) => (a['bom-ref'] < b['bom-ref'] ? -1 : 1));
  const ref = `pkg:pypi/${subject.name}@${encodeURIComponent(subject.version)}`;
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: { component: { type: 'library', 'bom-ref': ref, name: subject.name, version: subject.version, purl: ref } },
    components,
    // pip checks that a list with hashes is whole. Nothing says so of one without.
    ...(complete ? {} : { compositions: [{ aggregate: 'unknown', assemblies: [ref] }] }),
  };
}

module.exports = { lockedSbom, readsLock, unlisted, installed };
