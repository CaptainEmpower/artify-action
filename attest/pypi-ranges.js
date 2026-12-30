// Whether a locked version is one that pyproject.toml allows: PEP 440
// specifiers, and the ranges that Poetry adds (`^1.2`, `~1.2`, `1.*`, `||`).
'use strict';

const { normalizeVersion } = require('./pypi-names.js');

const PARTS = /^(?:(\d+)!)?(\d+(?:\.\d+)*)(?:(a|b|rc)(\d+))?(?:\.post(\d+))?(?:\.dev(\d+))?(?:\+(.+))?$/;

function parse(text) {
  const normal = normalizeVersion(text);
  if (!normal) return null;
  const [, epoch = '0', release, pre, preN, post, dev, local] = PARTS.exec(normal);
  return { epoch: BigInt(epoch), release: release.split('.').map(BigInt), pre, preN, post, dev, local };
}

const order = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const at = (v, i) => v.release[i] ?? 0n;
function compareRelease(a, b, length = Math.max(a.release.length, b.release.length)) {
  let c = order(a.epoch, b.epoch);
  for (let i = 0; c === 0 && i < length; i += 1) c = order(at(a, i), at(b, i));
  return c;
}
// 1.0.dev1 < 1.0a1.dev1 < 1.0a1 < 1.0a1.post1 < 1.0b1 < 1.0rc1 < 1.0 < 1.0.post1.dev1 < 1.0.post1
const phase = (v) => (v.pre ? { a: 1, b: 2, rc: 3 }[v.pre] : v.post === undefined && v.dev !== undefined ? 0 : 4);
const number = (text, absent) => (text === undefined ? absent : BigInt(text));
const LAST = 10n ** 30n;
// Without the local part.
function compare(a, b) {
  return compareRelease(a, b) || order(phase(a), phase(b)) || order(number(a.preN, 0n), number(b.preN, 0n)) ||
    order(number(a.post, -1n), number(b.post, -1n)) || order(number(a.dev, LAST), number(b.dev, LAST));
}

// One clause. A clause that cannot be read rules nothing out: undefined.
function allows(clause, version) {
  const [, op, text] = /^(===|~=|==|!=|<=|>=|<|>)(.+)$/.exec(clause) ?? [];
  if (!op) return undefined;
  if (op === '===') return normalizeVersion(text) === normalizeVersion(version) || undefined;
  const v = parse(version);
  const prefix = /^(.+)\.\*$/.exec(text);
  const w = parse(prefix ? prefix[1] : text);
  if (!v || !w || (prefix && !['==', '!='].includes(op))) return undefined;
  if (prefix) return (compareRelease(v, w, w.release.length) === 0) === (op === '==');
  const c = compare(v, w);
  const equal = c === 0 && (w.local === undefined || w.local === v.local);
  switch (op) {
    case '==': return equal;
    case '!=': return !equal;
    case '<=': return c <= 0;
    case '>=': return c >= 0;
    // `<2` leaves out 2's own pre-releases, and `>2` its post-releases.
    case '<': return c < 0 && !(compareRelease(v, w) === 0 && !w.pre && w.post === undefined && w.dev === undefined && (v.pre || v.dev !== undefined));
    case '>': return c > 0 && !(v.post !== undefined && w.post === undefined && compare({ ...v, post: undefined, dev: undefined }, w) === 0);
    default: return w.release.length > 1 ? c >= 0 && compareRelease(v, w, w.release.length - 1) === 0 : undefined;
  }
}

// Whether every clause of `a,b` allows the version.
const satisfies = (version, range) => range.replace(/[()]/g, '').split(',').map((c) => c.replace(/\s+/g, '')).filter(Boolean)
  .every((c) => allows(c, version) !== false);

// `^1.2.3` and `~1.2.3` as the clauses they stand for.
function poetryClauses(term) {
  const [, op, text] = /^(\^|~(?!=))?(.*)$/.exec(term);
  if (text === '*') return [];
  if (!op) return [/^[\dv]/i.test(term) ? `==${term}` : term];
  const v = parse(text);
  if (!v) return [];
  const nonzero = v.release.findIndex((n) => n !== 0n);
  const i = op === '~' ? Math.min(1, v.release.length - 1) : nonzero === -1 ? v.release.length - 1 : nonzero;
  const upper = [...v.release.slice(0, i), v.release[i] + 1n].join('.');
  return [`>=${text}`, `<${v.epoch}!${upper}`];
}

const poetrySatisfies = (version, range) => range.split(/\|\|?/).some((either) => either.replace(/(\^|~=?|[<>=!]=?=?)\s+/g, '$1')
  .split(/[,\s]+/).filter(Boolean).flatMap(poetryClauses).every((c) => allows(c, version) !== false));

module.exports = { satisfies, poetrySatisfies };
