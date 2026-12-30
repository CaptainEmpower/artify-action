// Prints a TOML file as JSON. Usage: node toml.js <smol-toml's index.cjs> <file>
// A process of its own, so the parser gets the generators' environment.
'use strict';
const { parse } = require(process.argv[2]);
const text = require('node:fs').readFileSync(process.argv[3], 'utf8');
try {
  process.stdout.write(JSON.stringify(parse(text)));
} catch (err) {
  // Its own message quotes the lines around, which can hold a password.
  console.error(`not valid TOML${err.line ? ` (line ${err.line})` : ''}`);
  process.exitCode = 1;
}
