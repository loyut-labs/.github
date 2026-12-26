import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { checkTrackedPath, scanFileContent } from './check-repo-guard.mjs';

const SYNTHETIC_AWS_KEY = 'AKIA' + 'IOSFODNN7EXAMPLE';
const SYNTHETIC_GH_TOKEN = 'ghp_' + 'A'.repeat(36);

test('wp-config path guard blocks all variants/backups/swaps while allowing official samples', () => {
  for (const blocked of [
    'wp-config.php',
    'public/wp-config.php',
    'wp-config-local.php',
    'wp-config.local.php',
    'wp-config_dev.php',
    'wp-config2.php',
    'wp-configlocal.php',
    'wp-config.staging.php.bak',
    'wp-config.php~',
    'wp-config.php-bak',
    'wp-config.php_old',
    'wp-config.bak',
    'wp-config.old',
    'wp-config.phtml',
    '.wp-config.php.swp',
    '.wp-config.php.swo',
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

test('.env and .envrc path guard blocks all secret variants while allowing example/sample/template', () => {
  for (const blocked of [
    '.env',
    '.env.local',
    '.env-local',
    '.env_local',
    '.env~',
    '.env.production',
    '.env.example.local',
    '.envrc',
    '.envrc.local',
    '.envrc-local',
    '.envrc_local',
    '.envrc~',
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

test('UTF-16LE with leading NUL, fake BOM + UTF-8, and odd-byte-shifted UTF-16 payloads cannot evade secret scan', () => {
  const dir = mkdtempSync(join(tmpdir(), 'loyut-guard-test-'));
  try {
    const cases = [
      [
        'utf16le-leading-nul.txt',
        Buffer.concat([
          Buffer.from([0xff, 0xfe]),
          Buffer.from(`\u0000AWS_ACCESS_KEY_ID=${SYNTHETIC_AWS_KEY}\n`, 'utf16le'),
        ]),
      ],
      [
        'fake-bom-le-utf8.txt',
        Buffer.concat([
          Buffer.from([0xff, 0xfe]),
          Buffer.from(`KEY=${SYNTHETIC_AWS_KEY}\n`, 'utf8'),
        ]),
      ],
      [
        'fake-bom-be-utf8.txt',
        Buffer.concat([
          Buffer.from([0xfe, 0xff]),
          Buffer.from(`KEY=${SYNTHETIC_AWS_KEY}\n`, 'utf8'),
        ]),
      ],
      [
        'odd-shifted-utf16le.txt',
        Buffer.concat([
          Buffer.from([0xff, 0xfe, 0x00]),
          Buffer.from(`KEY=${SYNTHETIC_AWS_KEY}\n`, 'utf16le'),
        ]),
      ],
      [
        'odd-shifted-utf32le.txt',
        Buffer.concat([
          Buffer.from([0xff, 0xfe, 0x00, 0x00, 0x00]),
          Buffer.from(`KEY=${SYNTHETIC_AWS_KEY}\n`, 'utf16le'),
        ]),
      ],
    ];

    for (const [name, buf] of cases) {
      const filePath = join(dir, name);
      writeFileSync(filePath, buf);
      const findings = scanFileContent(filePath, name);
      assert.ok(
        findings.some((f) => f.reason.includes('AWS access key')),
        `expected AWS access key finding for ${name}, got: ${JSON.stringify(findings)}`,
      );
    }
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

test('NUL-padded secrets in dotfiles, extensionless files, and config extensions (.jsonc/.cfg/.properties) are caught while dot-prefixed binaries are skipped', () => {
  const dir = mkdtempSync(join(tmpdir(), 'loyut-guard-test-'));
  try {
    for (const rel of ['.npmrc', '.htaccess', 'Dockerfile', 'credentials', 'biome.jsonc', 'app.cfg', 'app.properties']) {
      const filePath = join(dir, rel);
      writeFileSync(filePath, Buffer.concat([Buffer.from([0x00]), Buffer.from(`key=${SYNTHETIC_AWS_KEY}\n`, 'utf8')]));
      const findings = scanFileContent(filePath, rel);
      assert.ok(
        findings.some((f) => f.reason.includes('AWS access key')),
        `expected secret finding in NUL-padded ${rel}`,
      );
    }

    const hiddenPng = join(dir, '.hidden.png');
    writeFileSync(hiddenPng, Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.from('binary-payload')]));
    assert.equal(scanFileContent(hiddenPng, '.hidden.png').length, 0);

    // Pure-ASCII files starting with ASCII binary-magic prefixes (GIF8, wOFF, %PDF-) must still be scanned
    for (const [name, content] of [
      ['valid-js-gif8.js', `GIF8: const key = "${SYNTHETIC_AWS_KEY}";\n`],
      ['valid-js-woff.js', `wOFF = 1; const key = "${SYNTHETIC_AWS_KEY}";\n`],
      ['valid-md-pdf.md', `%PDF-1.7 notes\nAWS_ACCESS_KEY_ID=${SYNTHETIC_AWS_KEY}\n`],
    ]) {
      const p = join(dir, name);
      writeFileSync(p, content, 'utf8');
      assert.ok(
        scanFileContent(p, name).some((f) => f.reason.includes('AWS access key')),
        `expected secret finding in ${name}`,
      );
    }

    // Binary magic + NUL in an extensionless ELF binary is skipped
    const elfPath = join(dir, 'tool-bin');
    writeFileSync(elfPath, Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x00]), Buffer.from(SYNTHETIC_AWS_KEY)]));
    assert.equal(scanFileContent(elfPath, 'tool-bin').length, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('package.json guards reject UTF-32/UTF-16 polyglots, malformed packageManager, and handle UTF-8 BOM', () => {
  const dir = mkdtempSync(join(tmpdir(), 'loyut-guard-test-'));
  try {
    // 1. FF FE 00 00 polyglot: UTF-32 decodes "{}" while UTF-16LE contains disallowed "vue"
    const polyBuf = Buffer.concat([
      Buffer.from([0xff, 0xfe, 0x00, 0x00]),
      Buffer.from([0x7b, 0x00, 0x00, 0x00]),
      Buffer.from('"dependencies":{"vue":"^3.0.0"} ', 'utf16le'),
      Buffer.from([0x7d, 0x00, 0x00, 0x00]),
    ]);
    const polyPath = join(dir, 'poly-package.json');
    writeFileSync(polyPath, polyBuf);
    const polyFindings = scanFileContent(polyPath, 'package.json');
    assert.ok(
      polyFindings.some((f) => f.reason.includes('UTF-8 encoded without NUL bytes')),
      `expected non-UTF-8 package.json rejection, got: ${JSON.stringify(polyFindings)}`,
    );
    assert.ok(
      polyFindings.some((f) => f.reason.includes('disallowed frontend dependency "vue"')),
      `expected disallowed vue dependency to be caught across candidates, got: ${JSON.stringify(polyFindings)}`,
    );

    // 2. Malformed or non-string packageManager
    const badPmPath = join(dir, 'bad-pm.json');
    writeFileSync(badPmPath, JSON.stringify({ name: 'demo', packageManager: 'pnpm@12.29.0\nhas_package=false' }));
    const badPmFindings = scanFileContent(badPmPath, 'package.json');
    assert.ok(
      badPmFindings.some((f) => f.reason.includes('malformed packageManager')),
      `expected malformed packageManager rejection, got: ${JSON.stringify(badPmFindings)}`,
    );

    const numPmPath = join(dir, 'num-pm.json');
    writeFileSync(numPmPath, JSON.stringify({ name: 'demo', packageManager: 123 }));
    assert.ok(
      scanFileContent(numPmPath, 'package.json').some((f) => f.reason.includes('malformed packageManager')),
      'expected non-string packageManager rejection',
    );

    // 3. Valid UTF-8 BOM package.json parses cleanly without false positive
    const bomPath = join(dir, 'bom.json');
    writeFileSync(
      bomPath,
      Buffer.concat([
        Buffer.from([0xef, 0xbb, 0xbf]),
        Buffer.from('{"name":"demo","packageManager":"pnpm@12.29.0"}\n', 'utf8'),
      ]),
    );
    assert.equal(scanFileContent(bomPath, 'package.json').length, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('10 MiB guard applies unconditionally to unknown extensions, binaries, and text files', () => {
  const dir = mkdtempSync(join(tmpdir(), 'loyut-guard-size-'));
  try {
    const exactLimit = 10 * 1024 * 1024;
    const overLimit = exactLimit + 1;

    // Exact 10 MiB boundary must be allowed
    const exactPath = join(dir, 'exact.bin');
    writeFileSync(exactPath, '');
    truncateSync(exactPath, exactLimit);
    assert.equal(scanFileContent(exactPath, 'exact.bin').length, 0);

    // 10 MiB + 1 must be rejected unconditionally regardless of extension or binary magic
    for (const rel of ['payload.dat', 'archive.bin', 'oversized.txt']) {
      const p = join(dir, rel);
      writeFileSync(p, '');
      truncateSync(p, overLimit);
      const findings = scanFileContent(p, rel);
      assert.ok(
        findings.some((f) => f.reason.includes('exceeds 10 MiB guard limit')),
        `expected >10 MiB rejection for ${rel}, got: ${JSON.stringify(findings)}`,
      );
    }

    const elfOver = join(dir, 'tool-bin');
    writeFileSync(elfOver, Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
    truncateSync(elfOver, overLimit);
    assert.ok(
      scanFileContent(elfOver, 'tool-bin').some((f) => f.reason.includes('exceeds 10 MiB guard limit')),
      'expected >10 MiB rejection for extensionless ELF binary',
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
