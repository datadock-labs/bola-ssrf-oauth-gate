import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  ConfigError,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  resolveConfig,
  runPolicyGate,
  scanContent,
  scanDirectory,
} from '../src/index.js';
import { runAction } from '../bin/action-entry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'cli.mjs');

function makeTempDir(prefix = 'auth-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('Reporters, Policy Config, CLI & GitHub Action E2E (M61)', () => {
  it('formatSarif emits SARIF 2.1.0 with 14 rules and zero-egress metadata', () => {
    const bad = ['const u = "https://idp.example/auth?response_', 'type=token";\n'].join('');
    const report = scanContent('src/oauth.ts', bad);
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.rules.length, 14);
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.equal(sarif.runs[0].results[0].ruleId, 'AUTH-008');
  });

  it('formatCsv outputs RFC 4180 CRLF and neutralizes formula injection (CWE-1236)', () => {
    const bad = ['const u = "https://idp.example/auth?response_', 'type=token";\n'].join('');
    const report = scanContent('src/oauth.ts', bad);
    report.findings[0].message = '@HYPERLINK("http://evil")';
    const csv = formatCsv(report);
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.includes("'@HYPERLINK"));
  });

  it('formatJson embeds verifiable SHA-256 integrity envelope', () => {
    const report = scanContent('src/clean.ts', 'export const ok = true;\n');
    const parsed = JSON.parse(formatJson(report));
    const clone = { ...parsed };
    delete clone.integrity;
    const expected = crypto.createHash('sha256').update(JSON.stringify(clone)).digest('hex');
    assert.equal(parsed.integrity.sha256, expected);
  });

  it('formatMarkdown renders FAIL table, rule ID, and SHA-256 digest', () => {
    const bad = ['const u = "https://idp.example/auth?response_', 'type=token";\n'].join('');
    const report = scanContent('src/oauth.ts', bad);
    const md = formatMarkdown(report);
    assert.ok(md.includes('FAIL'));
    assert.ok(md.includes('AUTH-008'));
    assert.ok(md.includes(report.summarySha256));
  });

  it('resolveConfig reads .datadock-policy.json and throws ConfigError on invalid values', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(tmp, '.datadock-policy.json'),
        JSON.stringify({ failOn: 'warning', disableRules: ['AUTH-006'] }),
      );
      const cfg = resolveConfig({ rootDir: tmp });
      assert.equal(cfg.failOn, 'warning');
      assert.ok(cfg.disableRules.includes('AUTH-006'));
      assert.throws(() => resolveConfig({ overrides: { failOn: 'bogus' } }), ConfigError);
      assert.throws(() => resolveConfig({ configPath: path.join(tmp, 'missing.json') }), ConfigError);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI rules --json prints all 14 AUTH rules', () => {
    const out = execFileSync(process.execPath, [CLI_PATH, 'rules', '--json'], { encoding: 'utf8' });
    const rules = JSON.parse(out);
    assert.equal(rules.length, 14);
    assert.equal(rules[0].id, 'AUTH-001');
    assert.equal(rules[13].id, 'AUTH-014');
  });

  it('CLI scan exits 1 on security violation and writes --sarif, --csv, --json-file', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'auth.ts'), ['const p = jw', 't.decode(token);\n'].join(''));
      const sarifOut = path.join(tmp, 'r.sarif');
      const csvOut = path.join(tmp, 'r.csv');
      const jsonOut = path.join(tmp, 'r.json');

      let status = 0;
      try {
        execFileSync(
          process.execPath,
          [CLI_PATH, 'scan', tmp, '--sarif', sarifOut, '--csv', csvOut, '--json-file', jsonOut],
          { encoding: 'utf8' },
        );
      } catch (err) {
        status = err.status;
      }
      assert.equal(status, 1);
      assert.ok(fs.existsSync(sarifOut));
      assert.ok(fs.existsSync(csvOut));
      assert.ok(fs.existsSync(jsonOut));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI --disable-rules passes when finding is disabled and --strict fails on warning', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'route.js'), ['app.g', 'et("/account/delete", fn);\n'].join(''));
      let strictStatus = 0;
      try {
        execFileSync(process.execPath, [CLI_PATH, 'scan', tmp, '--strict'], { stdio: 'pipe' });
      } catch (err) {
        strictStatus = err.status;
      }
      assert.equal(strictStatus, 1);

      const ok = execFileSync(
        process.execPath,
        [CLI_PATH, 'scan', tmp, '--strict', '--disable-rules', 'AUTH-013', '--json'],
        { encoding: 'utf8' },
      );
      assert.equal(JSON.parse(ok).status, 'pass');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI exits 2 on unknown option', () => {
    let status = 0;
    try {
      execFileSync(process.execPath, [CLI_PATH, '--bad-flag'], { stdio: 'pipe' });
    } catch (err) {
      status = err.status;
    }
    assert.equal(status, 2);
  });

  it('GitHub Action entry writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, and SARIF/CSV/JSON', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'auth.ts'), ['const p = jw', 't.decode(token);\n'].join(''));
      const ghOut = path.join(tmp, 'out.txt');
      const ghSum = path.join(tmp, 'sum.md');
      const report = runAction({
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: ghOut,
        GITHUB_STEP_SUMMARY: ghSum,
        INPUT_PATH: '.',
        'INPUT_SARIF-FILE': 'auth.sarif',
        'INPUT_CSV-FILE': 'auth.csv',
        'INPUT_JSON-FILE': 'auth.json',
      });
      assert.equal(report.status, 'fail');
      assert.ok(fs.readFileSync(ghOut, 'utf8').includes('status=fail'));
      assert.ok(fs.readFileSync(ghOut, 'utf8').includes('sarif-file=auth.sarif'));
      assert.ok(fs.readFileSync(ghSum, 'utf8').includes('AUTH-004'));
      assert.ok(fs.existsSync(path.join(tmp, 'auth.sarif')));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('scanDirectory + runPolicyGate produces deterministic SHA-256 digests', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'app.ts'), 'export function health() { return { ok: true }; }\n');
      const cfg = resolveConfig({ rootDir: tmp });
      const r1 = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      const r2 = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      assert.equal(r1.status, 'pass');
      assert.equal(r1.summarySha256, r2.summarySha256);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
