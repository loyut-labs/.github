#!/usr/bin/env node
// Deterministic repository guard for loyut-labs repositories:
// 1. Blocks forbidden WordPress/secret/runtime files and escaping/forbidden symlinks.
// 2. Scans tracked text files (including UTF-16 & NUL-padded text files) for leaked secrets.
// 3. Enforces the LOYUT frontend toolchain guard (pnpm + Biome, no Vue/ESLint/Prettier/jQuery).
import { execFileSync } from 'node:child_process';
import { lstatSync, readFileSync, readlinkSync, realpathSync } from 'node:fs';
import { dirname, extname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const forbiddenPathRules = [
  [
    'WordPress wp-config file (contains DB credentials/salts)',
    /(?:^|\/)wp-config(?!(?:-sample|-example)\.php$)(?:-[^/]+)?\.php(?:\.[^/]+)?$/iu,
  ],
  [
    'environment secret file (.env / .envrc)',
    /(?:^|\/)(?:\.envrc|\.env(?:\.(?!example$|sample$|template$)[^/]+)?)$/iu,
  ],
  [
    'tracked private key or certificate',
    /(?:^|\/)(?:id_(?:rsa|ed25519|ecdsa|dsa)|[^/]+\.(?:pem|key|p8|ppk|keystore|p12|jks|pfx))$/iu,
  ],
  ['WordPress Core directory (wp-admin/)', /(?:^|\/)wp-admin\//iu],
  ['WordPress Core directory (wp-includes/)', /(?:^|\/)wp-includes\//iu],
  ['WordPress media uploads directory', /(?:^|\/)wp-content\/uploads\//iu],
  [
    'WordPress runtime cache/backup/debug artifact',
    /(?:^|\/)wp-content\/(?:cache|upgrade|updraft|ai1wm-backups)\/|(?:^|\/)wp-content\/debug\.log$/iu,
  ],
  ['database dump or site archive', /\.(?:sql|sql\.gz|wpress)$/iu],
  ['tracked dependency directory (node_modules/ or vendor/)', /(?:^|\/)(?:node_modules|vendor)\//iu],
  [
    'disallowed package lockfile or manager config (use pnpm-lock.yaml only)',
    /(?:^|\/)(?:package-lock\.json|yarn\.lock|bun\.lock|bun\.lockb|\.yarnrc\.yml)$/iu,
  ],
  [
    'disallowed legacy JS linter/formatter config (use biome.json)',
    /(?:^|\/)(?:\.eslintrc(?:\.[^/]+)?|eslint\.config\.[^/]+|\.prettierrc(?:\.[^/]+)?|prettier\.config\.[^/]+)$/iu,
  ],
];

const secretPatterns = [
  ['private key', new RegExp('-----BEGIN ' + '(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----', 'g')],
  ['PGP private key', new RegExp('-----BEGIN ' + 'PGP PRIVATE KEY BLOCK-----', 'g')],
  ['GitHub token', new RegExp('\\bgh' + '[pousr]_[A-Za-z0-9]{36,}\\b', 'g')],
  ['GitHub fine-grained token', new RegExp('\\bgithub_' + 'pat_[A-Za-z0-9_]{70,}\\b', 'g')],
  ['AWS access key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g],
  ['Stripe live secret', /\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b/g],
  ['Stripe webhook secret', /\bwhsec_[0-9A-Za-z]{24,}\b/g],
  ['WooCommerce API credential', /\b(?:ck|cs)_[0-9a-f]{40}\b/g],
  ['Slack token', /\bxox[baprs]-[0-9A-Za-z-]{20,}\b/g],
  ['OpenAI API key', new RegExp('\\bsk-' + '(?:proj|svcacct)-[A-Za-z0-9_-]{20,}\\b', 'g')],
  ['Anthropic API key', new RegExp('\\bsk-ant-' + 'api03-[A-Za-z0-9_-]{20,}\\b', 'g')],
  ['npm access token', new RegExp('\\bnpm_' + '[A-Za-z0-9]{36}\\b', 'g')],
  ['SendGrid API key', new RegExp('\\bSG\\.' + '[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}\\b', 'g')],
  ['Database URL with credentials', /\b(?:postgres(?:ql)?|mysql|mariadb):\/\/[^:\s/@]+:[^@\s/]+@[^\s/]+/gi],
];

const disallowedFrontendPackages = new Set([
  'vue',
  'nuxt',
  '@angular/core',
  'svelte',
  'eslint',
  'prettier',
  'jquery',
]);

const textExtensions = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.json', '.yml', '.yaml',
  '.php', '.rs', '.toml', '.md', '.txt', '.sh', '.bash', '.conf', '.css',
  '.html', '.xml', '.svg', '.sql', '.ini', '.env', '.example', '.sample',
]);

const MAX_SCAN_BYTES = 10 * 1024 * 1024;
const MAX_PACKAGE_JSON_BYTES = 2 * 1024 * 1024;

export function checkTrackedPath(relPath) {
  const normalized = relPath.replaceAll('\\', '/');
  const violations = [];
  for (const [reason, pattern] of forbiddenPathRules) {
    if (pattern.test(normalized)) {
      violations.push({ path: normalized, line: 1, reason });
    }
  }
  return violations;
}

function decodeTextBuffer(buf, relPath) {
  // Detect UTF-16 BOMs so UTF-16 text files cannot evade secret scanning via NUL bytes.
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    return buf.subarray(2).toString('utf16le');
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.allocUnsafe(buf.length - 2);
    for (let i = 2; i + 1 < buf.length; i += 2) {
      swapped[i - 2] = buf[i + 1];
      swapped[i - 1] = buf[i];
    }
    return swapped.toString('utf16le');
  }

  const hasNull = buf.includes(0);
  const ext = extname(relPath).toLowerCase();
  if (hasNull) {
    if (textExtensions.has(ext) || /(?:^|\/)package\.json$/u.test(relPath)) {
      // Strip embedded NUL bytes from text-extension files so NUL-padding cannot bypass scans.
      return buf.toString('utf8').replaceAll('\0', '');
    }
    return null;
  }
  return buf.toString('utf8');
}

function checkPackageJson(text, relPath, findings) {
  try {
    const pkg = JSON.parse(text);
    if (typeof pkg !== 'object' || pkg === null) {
      findings.push({ path: relPath, line: 1, reason: 'package.json root must be a JSON object' });
      return;
    }

    if (Object.hasOwn(pkg, 'eslintConfig')) {
      findings.push({ path: relPath, line: 1, reason: 'disallowed inline eslintConfig in package.json (use biome.json)' });
    }
    if (Object.hasOwn(pkg, 'prettier')) {
      findings.push({ path: relPath, line: 1, reason: 'disallowed inline prettier config in package.json (use biome.json)' });
    }
    if (typeof pkg.packageManager === 'string' && !pkg.packageManager.startsWith('pnpm@')) {
      findings.push({
        path: relPath,
        line: 1,
        reason: `disallowed packageManager "${pkg.packageManager}" (must use pnpm@...)`,
      });
    }

    const depGroups = [
      pkg.dependencies,
      pkg.devDependencies,
      pkg.peerDependencies,
      pkg.optionalDependencies,
    ].filter((g) => g && typeof g === 'object');

    for (const group of depGroups) {
      for (const [depName, spec] of Object.entries(group)) {
        if (disallowedFrontendPackages.has(depName)) {
          findings.push({
            path: relPath,
            line: 1,
            reason: `disallowed frontend dependency "${depName}" (use React + TypeScript + Tailwind + Biome + pnpm)`,
          });
        }
        // Catch npm: alias smuggling, e.g. "my-alias": "npm:vue@3"
        if (typeof spec === 'string' && spec.startsWith('npm:')) {
          const target = spec.slice(4);
          const pkgId = target.startsWith('@')
            ? target.split('@').slice(0, 2).join('@')
            : target.split('@')[0];
          if (disallowedFrontendPackages.has(pkgId)) {
            findings.push({
              path: relPath,
              line: 1,
              reason: `disallowed aliased frontend dependency "${depName}" -> "${spec}"`,
            });
          }
        }
      }
    }
  } catch {
    findings.push({ path: relPath, line: 1, reason: 'invalid JSON in package.json' });
  }
}

export function scanFileContent(absPath, relPath) {
  const findings = [];
  let stat;
  try {
    stat = lstatSync(absPath);
  } catch {
    return findings;
  }

  if (!stat.isFile()) {
    return findings;
  }

  const isPkgJson = /(?:^|\/)package\.json$/u.test(relPath);
  if (isPkgJson && stat.size > MAX_PACKAGE_JSON_BYTES) {
    findings.push({ path: relPath, line: 1, reason: 'package.json exceeds 2 MiB guard limit' });
    return findings;
  }
  if (stat.size > MAX_SCAN_BYTES) {
    const ext = extname(relPath).toLowerCase();
    if (textExtensions.has(ext)) {
      findings.push({ path: relPath, line: 1, reason: 'tracked text file exceeds 10 MiB secret-scan limit' });
    }
    return findings;
  }

  const buf = readFileSync(absPath);
  const text = decodeTextBuffer(buf, relPath);
  if (text === null) {
    return findings;
  }

  const seen = new Set();
  for (const [name, pattern] of secretPatterns) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(text)) !== null) {
      const line = text.slice(0, match.index).split('\n').length;
      const key = `${line}:${name}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({ path: relPath, line, reason: `possible leaked ${name}` });
      }
      if (match.index === pattern.lastIndex) {
        pattern.lastIndex += 1;
      }
    }
  }

  if (isPkgJson) {
    checkPackageJson(text, relPath, findings);
  }

  return findings;
}

function checkSymlinkTarget(root, absPath, relPath) {
  const violations = [];
  let target;
  try {
    target = readlinkSync(absPath);
  } catch {
    return violations;
  }

  const resolvedTarget = resolve(dirname(absPath), target);
  const relToRoot = relative(root, resolvedTarget);
  if (relToRoot.startsWith('..') || relToRoot === '..' || resolvedTarget.split(sep)[0] !== root.split(sep)[0]) {
    violations.push({
      path: relPath,
      line: 1,
      reason: `tracked symlink target "${target}" escapes repository root`,
    });
    return violations;
  }

  for (const v of checkTrackedPath(relToRoot)) {
    violations.push({
      path: relPath,
      line: 1,
      reason: `tracked symlink points to forbidden target "${relToRoot}": ${v.reason}`,
    });
  }
  return violations;
}

export function listTrackedEntries(dir) {
  const raw = execFileSync('git', ['ls-files', '-s', '-z'], { cwd: dir }).toString('utf8');
  const entries = [];
  for (const record of raw.split('\0')) {
    if (!record) continue;
    const tabIdx = record.indexOf('\t');
    if (tabIdx === -1) continue;
    const meta = record.slice(0, tabIdx).split(' ');
    const mode = meta[0];
    const relPath = record.slice(tabIdx + 1);
    entries.push({ mode, relPath });
  }
  return entries;
}

export function runGuard(dir) {
  const root = realpathSync(resolve(dir));
  const entries = listTrackedEntries(root);
  const violations = [];

  for (const { mode, relPath } of entries) {
    violations.push(...checkTrackedPath(relPath));
    const absPath = join(root, relPath);
    if (mode === '160000') {
      // Git submodule (gitlink): skip content read to avoid EISDIR.
      continue;
    }
    if (mode === '120000') {
      // Symlink: audit target path without following into host files or directories.
      violations.push(...checkSymlinkTarget(root, absPath, relPath));
      continue;
    }
    violations.push(...scanFileContent(absPath, relPath));
  }

  return { root, scannedFiles: entries.length, violations };
}

function parseArgs(argv) {
  let dir = process.cwd();
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--dir' && argv[i + 1]) {
      dir = argv[i + 1];
      i += 1;
    }
  }
  return { dir };
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  const { dir } = parseArgs(process.argv.slice(2));
  const result = runGuard(dir);
  if (result.violations.length === 0) {
    console.log(`LOYUT guard passed (${result.scannedFiles} tracked files checked in ${result.root}).`);
  } else {
    for (const v of result.violations) {
      console.error(`::error file=${v.path},line=${v.line}::${v.path}:${v.line}: ${v.reason}`);
    }
    process.exitCode = 1;
  }
}
