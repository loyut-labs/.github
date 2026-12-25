#!/usr/bin/env node
// Deterministic repository guard for loyut-labs repositories:
// 1. Blocks forbidden WordPress/secret/runtime files from being committed to Git.
// 2. Scans tracked text files for high-confidence leaked secrets.
// 3. Enforces the LOYUT frontend toolchain guard (pnpm + Biome, no Vue/ESLint/Prettier/jQuery).
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const forbiddenPathRules = [
  ['WordPress wp-config.php (contains DB credentials/salts)', /(?:^|\/)wp-config(?:-local)?\.php$/iu],
  ['environment secret file (.env)', /(?:^|\/)\.env(?:\.(?!example$|sample$|template$)[^/]+)?$/iu],
  ['tracked private key or certificate', /(?:^|\/)[^/]+\.(?:pem|key|keystore|p12|jks|pfx)$/iu],
  ['WordPress Core directory (wp-admin/)', /(?:^|\/)wp-admin\//iu],
  ['WordPress Core directory (wp-includes/)', /(?:^|\/)wp-includes\//iu],
  ['WordPress media uploads directory', /(?:^|\/)wp-content\/uploads\//iu],
  ['WordPress runtime cache/backup/debug artifact', /(?:^|\/)wp-content\/(?:cache|upgrade|updraft|ai1wm-backups)\/|(?:^|\/)wp-content\/debug\.log$/iu],
  ['database dump or site archive', /\.(?:sql|sql\.gz|wpress)$/iu],
  ['tracked dependency directory (node_modules/ or vendor/)', /(?:^|\/)(?:node_modules|vendor)\//iu],
  ['disallowed package lockfile (use pnpm-lock.yaml only)', /(?:^|\/)(?:package-lock\.json|yarn\.lock|bun\.lock|bun\.lockb)$/iu],
  ['disallowed legacy JS linter/formatter config (use biome.json)', /(?:^|\/)(?:\.eslintrc(?:\.[^/]+)?|eslint\.config\.[^/]+|\.prettierrc(?:\.[^/]+)?|prettier\.config\.[^/]+)$/iu],
];

const secretPatterns = [
  ['private key', new RegExp('-----BEGIN ' + '(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----', 'g')],
  ['PGP private key', new RegExp('-----BEGIN ' + 'PGP PRIVATE KEY BLOCK-----', 'g')],
  ['GitHub token', new RegExp('\\bgh' + '[pousr]_[A-Za-z0-9]{36,}\\b', 'g')],
  ['GitHub fine-grained token', new RegExp('\\bgithub_' + 'pat_[A-Za-z0-9_]{70,}\\b', 'g')],
  ['AWS access key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g],
  ['Stripe live secret', /\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b/g],
  ['Slack token', /\bxox[baprs]-[0-9A-Za-z-]{20,}\b/g],
  ['OpenAI API key', new RegExp('\\bsk-' + '(?:proj|svcacct)-[A-Za-z0-9_-]{20,}\\b', 'g')],
  ['Anthropic API key', new RegExp('\\bsk-ant-' + 'api03-[A-Za-z0-9_-]{20,}\\b', 'g')],
  ['npm access token', new RegExp('\\bnpm_' + '[A-Za-z0-9]{36}\\b', 'g')],
  ['SendGrid API key', new RegExp('\\bSG\\.' + '[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}\\b', 'g')],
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

const MAX_TEXT_BYTES = 2 * 1024 * 1024;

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

export function scanFileContent(absPath, relPath) {
  const findings = [];
  if (!existsSync(absPath)) {
    return findings;
  }
  const buf = readFileSync(absPath);
  if (buf.length > MAX_TEXT_BYTES || buf.includes(0)) {
    return findings;
  }
  const text = buf.toString('utf8');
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

  if (/(?:^|\/)package\.json$/u.test(relPath)) {
    try {
      const pkg = JSON.parse(text);
      const depGroups = [pkg.dependencies, pkg.devDependencies, pkg.peerDependencies].filter(Boolean);
      for (const group of depGroups) {
        for (const depName of Object.keys(group)) {
          if (disallowedFrontendPackages.has(depName)) {
            findings.push({
              path: relPath,
              line: 1,
              reason: `disallowed frontend dependency "${depName}" (use React + TypeScript + Tailwind + Biome + pnpm)`,
            });
          }
        }
      }
    } catch {
      findings.push({ path: relPath, line: 1, reason: 'invalid JSON in package.json' });
    }
  }

  return findings;
}

export function listTrackedFiles(dir) {
  return execFileSync('git', ['ls-files', '-z'], { cwd: dir })
    .toString('utf8')
    .split('\0')
    .filter(Boolean);
}

export function runGuard(dir) {
  const root = resolve(dir);
  const files = listTrackedFiles(root);
  const violations = [];

  for (const relPath of files) {
    violations.push(...checkTrackedPath(relPath));
    violations.push(...scanFileContent(join(root, relPath), relPath));
  }

  return { root, scannedFiles: files.length, violations };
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
