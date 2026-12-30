// The SBOM generators, a TOML parser and cosign, each pinned to one version and the hash of its download.
// They are downloaded and unpacked, never installed: no package manager, no
// install script and no dependency resolution runs. To update one, change its
// version and every hash with it (npm: `npm view <pkg>@<version> dist.integrity`;
// cargo-cyclonedx and uv: the release's .sha256 files; cosign: its cosign_checksums.txt;
// hex turned into base64).
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { request } = require('./request.js');

const PNPM = '12.30.1';
const CARGO_CYCLONEDX = '0.5.10';
const COSIGN = '3.1.5';
const UV = '0.11.32';

const pnpm = (target, hash) => ({
  url: `https://registry.npmjs.org/@pnpm/exe.${target}/-/exe.${target}-${PNPM}.tgz`,
  integrity: `sha512-${hash}`,
  bin: 'package/pnpm',
});
const cargoCyclonedx = (triple, hash) => ({
  url: `https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/download/cargo-cyclonedx-${CARGO_CYCLONEDX}/cargo-cyclonedx-${triple}.tar.xz`,
  integrity: `sha256-${hash}`,
  bin: `cargo-cyclonedx-${triple}/cargo-cyclonedx`,
});
const uv = (triple, hash) => ({
  url: `https://github.com/astral-sh/uv/releases/download/${UV}/uv-${triple}.tar.gz`,
  integrity: `sha256-${hash}`,
  bin: `uv-${triple}/uv`,
});
// A program by itself, not an archive. The Linux builds are static.
const cosign = (target, hash) => ({
  url: `https://github.com/sigstore/cosign/releases/download/v${COSIGN}/cosign-${target}`,
  integrity: `sha256-${hash}`,
});

const npm = {
  url: 'https://registry.npmjs.org/npm/-/npm-11.21.3.tgz',
  integrity: 'sha512-5Cf+jE+XctbhH/zjOOqXC+ity7eec/Tkk4Ql38tf6w+1htp2wYPHmE4c1R1Es3DY227Ac14+SLrlYJwkBicbTg==',
  bin: 'package/bin/npm-cli.js',
};

// Keyed by <platform>-<arch>, with -musl for a musl libc.
const TOOLS = {
  // A library: reads the TOML lockfiles of Python projects.
  'smol-toml': {
    any: {
      url: 'https://registry.npmjs.org/smol-toml/-/smol-toml-1.9.1.tgz',
      integrity: 'sha512-j7WyPdf0CJoutMzMoPLF/bVXHtKZIT9Rb4eGeEbWw8X2t5oirjPgpL+OpaENZrILYaXqYwnVH+qgUwVbl+pUJQ==',
      bin: 'package/dist/index.cjs',
    },
  },
  npm: { any: npm },
  pnpm: {
    'linux-x64': pnpm('linux-x64', 'WMPwIwsKex7d1yHcJt+cbaDV3cgqG26kVf3+0D4lk0UbjdPwi2OpTh2lj7XaeC9yLvcY4ymwwDaK6P+TLrP5aQ=='),
    'linux-x64-musl': pnpm('linux-x64-musl', 'LscuMHK2bXLBdDZFRmuNz6oNxFXtbdCxRZ4A5r0gEkhAhRa289H0addQWcWS55QrRA/scZ4sa/iFFfxqLmjwjw=='),
    'linux-arm64': pnpm('linux-arm64', '3SiAKy6D4+Fs7jy3xNIdL1bt1Ag9DD8K5FGBhEV5ouMZXJ8XBcBEdqZrdypwoU3r58m/nd9qy9pRkaMwnapeRg=='),
    'linux-arm64-musl': pnpm('linux-arm64-musl', 'ekXoLYK9QA8SNjtjGbO88qP5o8foZOVIM/EvgaZZ2UwEKA83Ww9HWlJ4CP7fQgJnh77KoXD6T+z7xESlzmvbaQ=='),
    'darwin-x64': pnpm('darwin-x64', 'Fo0assAvE6GwhIs1T5G85y66SEpJnZlSxKMvE1FhF7HZK8SI+jP17iZZ1iBSJerhrG3sRbmXAdxPADRWVfXDzg=='),
    'darwin-arm64': pnpm('darwin-arm64', 'rnNTOxN6qZ+RfaJ6Dzz9DYBJ+RAL5vsnpOQMhUMZEreDoi1HRQrGKTQkPSFh9heSIOpsDEULIe0pejVuWx1kBA=='),
  },
  'cargo-cyclonedx': {
    // The musl build is static, so it also runs on glibc systems older than the gnu build's.
    'linux-x64': cargoCyclonedx('x86_64-unknown-linux-musl', 'Uovp3ZmuUiw+4U+4gf0Mv1F2fo8St0JI9DfmpmsaPBs='),
    'linux-x64-musl': cargoCyclonedx('x86_64-unknown-linux-musl', 'Uovp3ZmuUiw+4U+4gf0Mv1F2fo8St0JI9DfmpmsaPBs='),
    'linux-arm64': cargoCyclonedx('aarch64-unknown-linux-gnu', 'aTGyNJFPqb6GhvRr0c5xNYtL5tTNPOa3CCvsIxPlmo4='),
    'darwin-x64': cargoCyclonedx('x86_64-apple-darwin', 'XxTFEjeW4ninplVoYWLvcVhCGDZlhUAnC938SB5RZBw='),
    'darwin-arm64': cargoCyclonedx('aarch64-apple-darwin', 'TDnhNJTVHJ1/Y+KSPnr9tWSKeoBqntdoTb43htLi0do='),
  },
  // The musl builds are static, so they also run on glibc systems.
  uv: {
    'linux-x64': uv('x86_64-unknown-linux-musl', 'H9BS8ZYQjYfmH8PZj+BrTsdYyaHrFGam/RpDb+RYhfI='),
    'linux-x64-musl': uv('x86_64-unknown-linux-musl', 'H9BS8ZYQjYfmH8PZj+BrTsdYyaHrFGam/RpDb+RYhfI='),
    'linux-arm64': uv('aarch64-unknown-linux-musl', '1wza5of+tqrZoJ/o1obfjI769poQB/pYE3miAlrcEKU='),
    'linux-arm64-musl': uv('aarch64-unknown-linux-musl', '1wza5of+tqrZoJ/o1obfjI769poQB/pYE3miAlrcEKU='),
    'darwin-x64': uv('x86_64-apple-darwin', 'd/XKJsDeIOmSo2d6F0/hEh7iXDb5sUNKhj91vwd6Bes='),
    'darwin-arm64': uv('aarch64-apple-darwin', '7TNtC6SduO+JsrQf/6NyzmO9Ay8ipW8AHCZYka7DKCk='),
  },
  cosign: {
    'linux-x64': cosign('linux-amd64', 'kSUC3vS6+BDq82shCk9R4dohT59tZk4qmiFUz8Z+4NY='),
    'linux-x64-musl': cosign('linux-amd64', 'kSUC3vS6+BDq82shCk9R4dohT59tZk4qmiFUz8Z+4NY='),
    'linux-arm64': cosign('linux-arm64', 'UWiTMB6ewPJZTt/Pj5Q+w7O6lvOq0rUH7/K3HmROX8o='),
    'linux-arm64-musl': cosign('linux-arm64', 'UWiTMB6ewPJZTt/Pj5Q+w7O6lvOq0rUH7/K3HmROX8o='),
    'darwin-x64': cosign('darwin-amd64', 'i2Ez69rx5cUN8etGAtJCoFgbY7vPX/84gxSHgcunFAM='),
    'darwin-arm64': cosign('darwin-arm64', 'Nc/O/+aESAGfdby7LEcARe4vQmTPWtbVZPCPMn+X0T8='),
  },
};

function hostTarget() {
  const musl = process.platform === 'linux' && !process.report.getReport().header.glibcVersionRuntime;
  return `${process.platform}-${process.arch}${musl ? '-musl' : ''}`;
}

// Download, check and unpack a tool under `dir`; returns the path of its program.
async function fetchTool(name, dir, env, io) {
  const target = hostTarget();
  const tool = TOOLS[name].any ?? TOOLS[name][target];
  if (!tool) {
    throw new Error(`no pinned ${name} build for ${target}${name === 'cosign' ? '' : '; generate the SBOM yourself and pass it as sbom-file'}`);
  }
  const { status, body } = await request(tool.url, {}, `artify-attest: download of ${name}`, io);
  if (status !== 200) throw new Error(`download of ${name} answered ${status} (${tool.url})`);
  const algorithm = tool.integrity.slice(0, tool.integrity.indexOf('-'));
  const actual = `${algorithm}-${createHash(algorithm).update(body).digest('base64')}`;
  if (actual !== tool.integrity) {
    throw new Error(`${name} from ${tool.url} does not match its pinned hash (expected ${tool.integrity}, got ${actual})`);
  }
  const root = path.join(dir, name);
  fs.mkdirSync(root, { recursive: true });
  if (!tool.bin) {
    const program = path.join(root, name);
    fs.writeFileSync(program, body, { mode: 0o755 });
    return program;
  }
  const archive = path.join(root, 'archive');
  fs.writeFileSync(archive, body);
  // Relative names: GNU tar reads `C:\...` as a remote host.
  execFileSync('tar', ['-xf', 'archive'], { cwd: root, env, stdio: ['ignore', 'ignore', 'pipe'] });
  return path.join(root, tool.bin);
}

module.exports = { fetchTool, TOOLS };
