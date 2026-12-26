import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { checkTrackedPath, scanFileContent } from './check-repo-guard.mjs';

const SYNTHETIC_AWS_KEY = 'AKIA' + 'IOSFODNN7EXAMPLE';
const SYNTHETIC_GH_TOKEN = 'ghp_' + 'A'.repeat(36);

test('wp-config path guard blocks dot/underscore/hyphen variants while allowing official samples', () => {
  for (const blocked of [
    'wp-config.php',
    'public/wp-config.php',
    'wp-config-local.php',
    'wp-config.local.php',
    'wp-config_dev.php',
    'wp-config.staging.php.bak',
    'wp-config-sample.php.bak',
    'wp-config-sample-prod.php',
  ]) {
    assert.ok(
      checkTrackedPath(blocked).length > 0,
      `expected ${blocked} to be blocked`,
    );
  }

  for (const allowed of [
    'wp-config-sample.php',
    'docs/wp-config-example.php',
  ]) {
    assert.equal(
      checkTrackedPath(allowed).length,
      0,
      `expected ${allowed} to be allowed`,
    );
  }
});

test('.env and .envrc path guard blocks local/env variants while allowing example/sample/template', () => {
  for (const blocked of [
    '.env',
    '.env.local',
    '.env.production',
    '.env.example.local',
    '.envrc',
    '.envrc.local',
    'infra/.envrc.prod',
  ]) {
    assert.ok(
      checkTrackedPath(blocked).length > 0,
      `expected ${blocked} to be blocked`,
    );
  }

  for (const allowed of [
    '.env.example',
    '.env.sample',
    '.env.template',
    '.envrc.example',
    '.envrc.sample',
    '.envrc.template',
  ]) {
    assert.equal(
      checkTrackedPath(allowed).length,
      0,
      `expected ${allowed} to be allowed`,
    );
  }
});

test('UTF-16LE with leading NUL after BOM (FF FE 00 00) cannot evade secret scan via UTF-32LE collision', () => {
  const dir = mkdtempSync(join(tmpdir(), 'loyut-guard-test-'));
  try {
    // FF FE (UTF-16LE BOM) + 00 00 (leading NUL char) + UTF-16LE secret payload
    const bom = Buffer.from([0xff, 0xfe]);
    const payload = Buffer.from(`\u0000AWS_ACCESS_KEY_ID=${SYNTHETIC_AWS_KEY}\n`, 'utf16le');
    const filePath = join(dir, 'config.txt');
    writeFileSync(filePath, Buffer.concat([bom, payload]));

    const findings = scanFileContent(filePath, 'config.txt');
    assert.ok(
      findings.some((f) => f.reason.includes('AWS access key')),
      `expected AWS access key finding, got: ${JSON.stringify(findings)}`,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('genuine UTF-32LE and UTF-32BE secret payloads are still detected', () => {
  const dir = mkdtempSync(join(tmpdir(), 'loyut-guard-test-'));
  try {
    const text = `TOKEN=${SYNTHETIC_GH_TOKEN}\n`;

    const utf32le = Buffer.alloc(4 + text.length * 4);
    utf32le.set([0xff, 0xfe, 0x00, 0x00], 0);
    for (let i = 0; i < text.length; i += 1) {
      utf32le.writeUInt32LE(text.codePointAt(i), 4 + i * 4);
    }
    const lePath = join(dir, 'le.txt');
    writeFileSync(lePath, utf32le);
    assert.ok(
      scanFileContent(lePath, 'le.txt').some((f) => f.reason.includes('GitHub token')),
      'expected UTF-32LE GitHub token finding',
    );

    const utf32be = Buffer.alloc(4 + text.length * 4);
    utf32be.set([0x00, 0x00, 0xfe, 0xff], 0);
    for (let i = 0; i < text.length; i += 1) {
      utf32be.writeUInt32BE(text.codePointAt(i), 4 + i * 4);
    }
    const bePath = join(dir, 'be.txt');
    writeFileSync(bePath, utf32be);
    assert.ok(
      scanFileContent(bePath, 'be.txt').some((f) => f.reason.includes('GitHub token')),
      'expected UTF-32BE GitHub token finding',
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('NUL-padded secrets in extensionless dotfiles (.npmrc, .htaccess) and extensionless files are caught', () => {
  const dir = mkdtempSync(join(tmpdir(), 'loyut-guard-test-'));
  try {
    for (const rel of ['.npmrc', '.htaccess', 'Dockerfile', 'credentials']) {
      const filePath = join(dir, rel);
      writeFileSync(filePath, Buffer.concat([Buffer.from([0x00]), Buffer.from(`key=${SYNTHETIC_AWS_KEY}\n`, 'utf8')]));
      const findings = scanFileContent(filePath, rel);
      assert.ok(
        findings.some((f) => f.reason.includes('AWS access key')),
        `expected secret finding in NUL-padded ${rel}`,
      );
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
