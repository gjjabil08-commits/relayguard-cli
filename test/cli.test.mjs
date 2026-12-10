import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditDomain } from '../bin/relayguard-check.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(__dirname, '../bin/relayguard-check.mjs');

test('auditDomain scores sample fixtures accurately', async () => {
  const risky = await auditDomain('acme-client.example');
  assert.equal(risky.domain, 'acme-client.example');
  assert.ok(risky.checks.spf.lookups > 10, `expected >10 lookups, got ${risky.checks.spf.lookups}`);
  assert.equal(risky.checks.dmarc.policy, 'none');
  assert.ok(risky.score < 60);

  const hardened = await auditDomain('shield-msp.example');
  assert.equal(hardened.score, 100);
  assert.equal(hardened.grade, 'A+');
});

test('CLI emits valid JSON and enforces --min-score exit code', () => {
  const out = execFileSync(process.execPath, [BIN, 'shield-msp.example', '--json', '--min-score', '90'], {
    encoding: 'utf8',
  });
  const parsed = JSON.parse(out);
  assert.equal(parsed.grade, 'A+');

  assert.throws(() => {
    execFileSync(process.execPath, [BIN, 'acme-client.example', '--min-score', '80'], { stdio: 'pipe' });
  });
});
