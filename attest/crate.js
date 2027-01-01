// Unpacks a downloaded .crate. Not with `tar`: that would also make the links an
// archive can hold, and a Cargo.lock that is a link to another file of the
// machine ends up quoted in cargo's error, in the job's log.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { gunzipSync } = require('node:zlib');

const LIMIT = 512 * 1024 * 1024;
const MOST = 100_000;
const DEEPEST = 100;
const BLOCK = 512;

const textOf = (bytes) => {
  const end = bytes.indexOf(0);
  return bytes.subarray(0, end === -1 ? bytes.length : end).toString('utf8');
};
const octal = (bytes, what) => {
  const text = textOf(bytes).trim();
  if (!/^[0-7]+$/.test(text)) throw new Error(`its archive has an entry with an unreadable ${what}`);
  return parseInt(text, 8);
};

// What cargo writes: files, and GNU's extra entry for a name over 100 bytes.
function* entries(tar) {
  let long;
  for (let at = 0; at + BLOCK <= tar.length;) {
    const header = tar.subarray(at, at + BLOCK);
    if (header.every((b) => b === 0)) return;
    const sum = header.reduce((total, b, i) => total + (i >= 148 && i < 156 ? 32 : b), 0);
    if (sum !== octal(header.subarray(148, 156), 'checksum')) throw new Error('its archive is damaged');
    const size = octal(header.subarray(124, 136), 'size');
    const data = tar.subarray(at + BLOCK, at + BLOCK + size);
    if (data.length !== size) throw new Error('its archive is cut short');
    at += BLOCK + Math.ceil(size / BLOCK) * BLOCK;
    const type = String.fromCharCode(header[156] || 48);
    if (type === 'L') {
      long = textOf(data);
      continue;
    }
    // In ustar archives the start of a long name has a field of its own.
    const prefix = header.subarray(257, 263).toString('latin1') === 'ustar\0' ? textOf(header.subarray(345, 500)) : '';
    const name = long ?? [prefix, textOf(header.subarray(0, 100))].filter(Boolean).join('/');
    long = undefined;
    yield { name, type, data };
  }
}

// Writes the files of `crate` into `into`, and returns the directory they are
// all in, which is always named <name>-<version>. Files and directories are
// counted too: each takes room, and a long name makes many of them from nothing.
function unpack(crate, into, top, { limit = LIMIT, most = MOST } = {}) {
  const root = path.join(into, top);
  fs.mkdirSync(root);
  let made = 0;
  const makeDirectory = (dir) => {
    const first = fs.mkdirSync(dir, { recursive: true });
    if (first) made += 1 + path.relative(first, dir).split(path.sep).filter(Boolean).length;
  };
  for (const { name, type, data } of entries(gunzipSync(crate, { maxOutputLength: limit }))) {
    if (type !== '0' && type !== '5') throw new Error(`its archive holds something that is no file (${JSON.stringify(name)})`);
    const to = path.join(into, name);
    if (to !== root && !to.startsWith(root + path.sep)) throw new Error(`its archive holds a file outside ${top} (${JSON.stringify(name)})`);
    if (path.relative(into, to).split(path.sep).length > DEEPEST) throw new Error(`its archive holds a file more than ${DEEPEST} directories deep`);
    if (type === '5') {
      makeDirectory(to);
    } else {
      makeDirectory(path.dirname(to));
      fs.writeFileSync(to, data, { flag: 'wx' });
      made += 1;
    }
    if (made > most) throw new Error(`its archive holds more than ${most} files and directories`);
  }
  return fs.realpathSync(root);
}

module.exports = { unpack };
