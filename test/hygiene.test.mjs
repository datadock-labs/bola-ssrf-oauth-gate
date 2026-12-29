import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  RULES,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  resolveConfig,
  runPolicyGate,
  scanContent,
  scanDirectory,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function collectFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) collectFiles(abs, out);
    else if (entry.isFile()) out.push(abs);
  }
  return out;
}

describe('Package, Node24 Action & Repository Hygiene (M61)', () => {
  it('src/index.js exports all mandatory reusable ESM APIs', () => {
    assert.ok(Array.isArray(RULES) && RULES.length === 14);
    assert.equal(typeof scanContent, 'function');
    assert.equal(typeof scanDirectory, 'function');
    assert.equal(typeof resolveConfig, 'function');
    assert.equal(typeof runPolicyGate, 'function');
    assert.equal(typeof formatSarif, 'function');
    assert.equal(typeof formatCsv, 'function');
    assert.equal(typeof formatJson, 'function');
    assert.equal(typeof formatMarkdown, 'function');
  });

  it('package.json has zero dependencies, ESM type, MIT license, bin, exports, and node --test', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.name, '@datadock-labs/bola-ssrf-oauth-gate');
    assert.equal(pkg.type, 'module');
    assert.equal(pkg.license, 'MIT');
    assert.equal(pkg.scripts.test, 'node --test');
    assert.equal(pkg.bin['bola-ssrf-oauth-gate'], './bin/cli.mjs');
    assert.equal(pkg.exports['.'], './src/index.js');
    assert.deepEqual(pkg.dependencies, {});
    assert.deepEqual(pkg.devDependencies, {});
  });

  it('action.yml uses node24, description <= 125 chars, red shield branding', () => {
    const yml = fs.readFileSync(path.join(REPO_ROOT, 'action.yml'), 'utf8');
    assert.ok(yml.includes('name: "BOLA / IDOR, SSRF & OAuth 2.1 / JWT Security Gate"'));
    assert.ok(yml.includes('author: "DataDock Labs"'));
    assert.ok(yml.includes('using: "node24"'));
    assert.ok(yml.includes('main: "bin/action-entry.mjs"'));
    assert.ok(yml.includes('icon: shield'));
    assert.ok(yml.includes('color: red'));

    const descMatch = yml.match(/^description:\s*"([^"]+)"/m);
    assert.ok(descMatch && descMatch[1].length <= 125);
  });

  it('all repository files are UTF-8 without BOM and use strict LF line endings', () => {
    const files = collectFiles(REPO_ROOT);
    assert.ok(files.length >= 20);
    for (const abs of files) {
      const rel = path.relative(REPO_ROOT, abs);
      const buf = fs.readFileSync(abs);
      assert.ok(
        !(buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf),
        `UTF-8 BOM found in ${rel}`,
      );
      const text = buf.toString('utf8');
      assert.ok(!text.includes('\r\n'), `CRLF line endings found in ${rel}`);
    }
  });

  it('src/ and bin/ contain zero outbound network imports or fetch calls', () => {
    const files = collectFiles(path.join(REPO_ROOT, 'src')).concat(
      collectFiles(path.join(REPO_ROOT, 'bin')),
    );
    for (const abs of files) {
      const rel = path.relative(REPO_ROOT, abs);
      const text = fs.readFileSync(abs, 'utf8');
      assert.ok(
        !/from\s+['"](?:node:)?(?:http|https|http2|net|tls|dns|dgram)['"]/.test(text),
        `Network module import in ${rel}`,
      );
      assert.ok(!/\bfetch\s*\(/.test(text), `fetch() call found in ${rel}`);
    }
  });

  it('README and OPS include the exact privacy policy URL', () => {
    const url = 'https://datadock-labs.github.io/privacy/github-bola-ssrf-oauth-gate.html';
    assert.ok(fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8').includes(url));
    assert.ok(fs.readFileSync(path.join(REPO_ROOT, 'OPS.md'), 'utf8').includes(url));
  });

  it('passes dogfood self-scan with zero errors and zero warnings', () => {
    const config = resolveConfig({ rootDir: REPO_ROOT });
    const report = runPolicyGate(scanDirectory(REPO_ROOT, config), config);
    assert.equal(report.status, 'pass');
    assert.equal(report.counts.errors, 0, JSON.stringify(report.findings, null, 2));
    assert.equal(report.counts.warnings, 0, JSON.stringify(report.findings, null, 2));
    assert.equal(report.externalEgress, false);
    assert.equal(report.piiCollected, false);
  });
});
