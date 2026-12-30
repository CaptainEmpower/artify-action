// pip's requirements format, read as a lockfile: every line has to name one
// version, because a range says what may be installed, not what was locked. A
// line can hold a password, so no message quotes one.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { normalizeName } = require('./pypi-names.js');

// `name[extras]` at the start of a requirement, and what follows.
function requirement(text) {
  const m = /^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]{0,212}[A-Za-z0-9])?)\s*(?:\[([^\]]*)\])?\s*(.*)$/s.exec(text);
  return m ? { name: normalizeName(m[1]), extras: (m[2] ?? '').split(',').map((e) => e.trim()).filter(Boolean), rest: m[3] } : null;
}

// The lines as pip joins them, each with the number it starts at. A comment ends
// a continuation, whatever it ends in.
function joined(text) {
  const lines = [];
  let open = null;
  text.replace(/^\ufeff/, '').split(/\r?\n/).forEach((line, i) => {
    const comment = /(?:^|\s)#/.exec(line);
    const goesOn = !comment && line.endsWith('\\');
    const part = comment ? line.slice(0, comment.index) : goesOn ? line.slice(0, -1) : line;
    open = open ? { ...open, text: `${open.text} ${part}` } : { number: i + 1, text: part };
    if (!goesOn) {
      lines.push(open);
      open = null;
    }
  });
  if (open) lines.push(open);
  return lines.map((l) => ({ ...l, text: l.text.trim() })).filter((l) => l.text);
}

const VALUED = {
  '-r': 'file', '--requirement': 'file', '-i': 'index', '--index-url': 'index', '--extra-index-url': 'extra', '-e': 'editable', '--editable': 'editable',
  '-c': 'other', '--constraint': 'other', '-f': 'other', '--find-links': 'other', '--trusted-host': 'other', '--no-binary': 'other', '--only-binary': 'other',
};
// [kind, value] of each option of a line that starts with one.
function options(text) {
  const tokens = (text.match(/(?:"[^"]*"|'[^']*'|[^\s"'])+/g) ?? []).map((t) => t.replace(/["']/g, ''));
  const found = [];
  while (tokens.length > 0) {
    const [, flag, own] = /^(--[a-z-]+|-[a-zA-Z])=?(.*)$/s.exec(tokens.shift()) ?? [];
    if (VALUED[flag]) found.push([VALUED[flag], own || tokens.shift() || '']);
  }
  return found;
}
// PowerShell writes UTF-16, with a byte order mark.
function decoded(bytes) {
  const utf16 = { fffe: 'utf-16le', feff: 'utf-16be' }[bytes.subarray(0, 2).toString('hex')];
  return new TextDecoder(utf16 ?? 'utf-8').decode(bytes);
}
const ITSELF = /^\.(?:\[[^\]]*\])?$/;

// `project` is the directory of the package itself, which `pip freeze` can list.
// Returns { packages: [{ name, version, index, elsewhere }], hashed }.
function requirements(file, workspace, project) {
  const seen = new Set();
  const packages = [];
  let index;
  let several = false;
  let hashed = true;
  const read = (name, from) => {
    if (!fs.existsSync(name)) throw new Error(`${from} includes a file that does not exist`);
    const real = fs.realpathSync(name);
    if (path.relative(workspace, real).startsWith('..')) throw new Error(`${from} includes a file outside the workspace`);
    if (seen.has(real)) return;
    seen.add(real);
    for (const { number, text } of joined(decoded(fs.readFileSync(real)))) {
      const where = `line ${number} of ${path.relative(workspace, real)}`;
      if (text.startsWith('-')) {
        for (const [kind, value] of options(text)) {
          if (kind === 'file') read(path.resolve(path.dirname(real), value), where);
          else if (kind === 'index') {
            if (!URL.canParse(value) || /\$\{/.test(value.replace(/^([a-z]+:\/\/)[^/]*@/, '$1'))) throw new Error(`${where} has an index URL that cannot be read`);
            index = value;
          } else if (kind === 'extra') several = true; // which one a package came from is not written down
          else if (kind === 'editable' && !ITSELF.test(value) && path.resolve(path.dirname(real), value) !== project) {
            const egg = /#(?:[^&]*&)*egg=([A-Za-z0-9._-]{1,214})/.exec(value)?.[1];
            if (!egg || !normalizeName(egg)) throw new Error(`${where} names no version`);
            packages.push({ name: egg, elsewhere: true });
            hashed = false;
          }
        }
        continue;
      }
      if (ITSELF.test(text)) continue;
      const r = requirement(text);
      const pin = r && /^\(?\s*===?\s*([^\s;,)*]+)(?:\s*\))?\s*(?=;|--hash|$)/.exec(r.rest);
      if (r?.rest.startsWith('@')) packages.push({ name: r.name, elsewhere: true });
      else if (pin) packages.push({ name: r.name, version: pin[1] });
      else throw new Error(`${where} does not name one version (name==version)`);
      if (!/\s--hash[=\s]/.test(text)) hashed = false;
    }
  };
  read(file, 'it');
  return { packages: packages.map((p) => ({ ...p, index: several ? undefined : index })), hashed };
}

module.exports = { requirement, requirements };
