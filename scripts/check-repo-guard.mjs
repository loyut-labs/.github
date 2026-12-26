#!/usr/bin/env node
// Deterministic repository guard for loyut-labs repositories:
// 1. Blocks forbidden WordPress/secret/runtime files and escaping/forbidden/chained symlinks.
// 2. Scans tracked text files (UTF-8, UTF-16, UTF-32 & NUL-padded text files) for leaked secrets.
// 3. Enforces the LOYUT frontend toolchain guard (pnpm + Biome, no Vue/ESLint/Prettier/jQuery).
import { execFileSync } from 'node:child_process';
import { lstatSync, readFileSync, readlinkSync, realpathSync } from 'node:fs';
import { basename, dirname, extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const forbiddenPathRules = [
  [
    'WordPress wp-config file (contains DB credentials/salts)',
    /(?:^|\/)wp-config(?!(?:-sample|-example)\.php$)(?:[-_.][^/]+)?\.php(?:\.[^/]+)?$/iu,
  ],
  [
    'environment secret file (.env / .envrc)',
    /(?:^|\/)\.env(?:rc)?(?:\.(?!example$|sample$|template$)[^/]+)?$/iu,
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
  '.html', '.xml', '.svg', '.sql', '.ini', '.env', '.example', '.sample', '.template',
]);

const knownTextBasenames = new Set([
  'dockerfile',
  'makefile',
  'justfile',
  'procfile',
  'gemfile',
  'rakefile',
  'vagrantfile',
  'jenkinsfile',
  'brewfile',
]);

const MAX_SCAN_BYTES = 10 * 1024 * 1024;
const MAX_PACKAGE_JSON_BYTES = 2 * 1024 * 1024;
const MAX_SYMLINK_HOPS = 32;
const GIT_MAX_BUFFER = 64 * 1024 * 1024;

function isTextLikePath(relPath) {
  const base = basename(relPath).toLowerCase();
  const ext = extname(base);
  return (
    textExtensions.has(ext) ||
    base === 'package.json' ||
    base.startsWith('.') ||
    ext === '' ||
    knownTextBasenames.has(base)
  );
}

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

function isPathOutsideRoot(root, candidate) {
  const rel = relative(root, candidate);
  return rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel);
}

function decodeUtf32(buf, littleEndian) {
  let out = '';
  for (let i = 4; i + 3 < buf.length; i += 4) {
    const cp = littleEndian ? buf.readUInt32LE(i) : buf.readUInt32BE(i);
    if (cp > 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
      out += String.fromCodePoint(cp);
    }
  }
  return out;
}

function decodeUtf16Be(buf, offset) {
  const evenLen = (buf.length - offset) & ~1;
  if (evenLen <= 0) {
    return '';
  }
  const swapped = Buffer.alloc(evenLen);
  for (let i = 0; i < evenLen; i += 2) {
    swapped[i] = buf[offset + i + 1];
    swapped[i + 1] = buf[offset + i];
  }
  return swapped.toString('utf16le').replaceAll('\0', '');
}

function decodeTextCandidates(buf, relPath) {
  // UTF-32LE BOM (FF FE 00 00) collides with UTF-16LE BOM (FF FE) followed by a leading NUL (00 00).
  // Decode BOTH interpretations so neither UTF-32LE nor NUL-prefixed UTF-16LE can evade secret scanning.
  if (buf.length >= 4 && buf[0] === 0xff && buf[1] === 0xfe && buf[2] === 0x00 && buf[3] === 0x00) {
    const utf32 = decodeUtf32(buf, true);
    const evenLen = (buf.length - 2) & ~1;
    const utf16 = buf.subarray(2, 2 + evenLen).toString('utf16le').replaceAll('\0', '');
    return utf32 === utf16 ? [utf32] : [utf32, utf16];
  }
  // UTF-32BE BOM (00 00 FE FF) can also mask two leading NUL bytes before a UTF-16BE BOM (FE FF).
  if (buf.length >= 4 && buf[0] === 0x00 && buf[1] === 0x00 && buf[2] === 0xfe && buf[3] === 0xff) {
    const utf32 = decodeUtf32(buf, false);
    const utf16 = decodeUtf16Be(buf, 4);
    return utf32 === utf16 ? [utf32] : [utf32, utf16];
  }
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    const evenLen = (buf.length - 2) & ~1;
    return [buf.subarray(2, 2 + evenLen).toString('utf16le').replaceAll('\0', '')];
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    return [decodeUtf16Be(buf, 2)];
  }

  const hasNull = buf.includes(0);
  if (hasNull) {
    if (isTextLikePath(relPath)) {
      return [buf.toString('utf8').replaceAll('\0', '')];
    }
    return [];
  }
  return [buf.toString('utf8')];
}

function inspectDepSpec(depName, spec, relPath, findings) {
  if (disallowedFrontendPackages.has(depName)) {
    findings.push({
      path: relPath,
      line: 1,
      reason: `disallowed frontend dependency "${depName}" (use React + TypeScript + Tailwind + Biome + pnpm)`,
    });
  }
  if (typeof spec === 'string') {
    const trimmed = spec.trim();
    if (trimmed.toLowerCase().startsWith('npm:')) {
      const target = trimmed.slice(4).trim();
      const pkgId = target.startsWith('@')
        ? target.split('@').slice(0, 2).join('@')
        : target.split('@')[0];
      if (disallowedFrontendPackages.has(pkgId)) {
        findings.push({
          path: relPath,
          line: 1,
          reason: `disallowed aliased frontend dependency "${depName}" -> "${trimmed}"`,
        });
      }
    }
  }
}

function checkPackageJson(text, relPath, findings) {
  try {
    const pkg = JSON.parse(text);
    if (typeof pkg !== 'object' || pkg === null || Array.isArray(pkg)) {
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
      pkg.overrides,
      pkg.resolutions,
      pkg.pnpm && typeof pkg.pnpm === 'object' ? pkg.pnpm.overrides : null,
    ].filter((g) => g && typeof g === 'object' && !Array.isArray(g));

    for (const group of depGroups) {
      for (const [depName, spec] of Object.entries(group)) {
        inspectDepSpec(depName, spec, relPath, findings);
      }
    }
  } catch {
    findings.push({ path: relPath, line: 1, reason: 'invalid JSON in package.json' });
  }
}

function computeLineNumber(lineStarts, index) {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (lineStarts[mid] <= index) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return lo;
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
    if (isTextLikePath(relPath)) {
      findings.push({ path: relPath, line: 1, reason: 'tracked text file exceeds 10 MiB secret-scan limit' });
    }
    return findings;
  }

  const buf = readFileSync(absPath);
  const candidates = decodeTextCandidates(buf, relPath);
  if (candidates.length === 0) {
    return findings;
  }

  const seen = new Set();
  for (const text of candidates) {
    const lineStarts = [0];
    for (let i = 0; i < text.length; i += 1) {
      if (text.charCodeAt(i) === 10) {
        lineStarts.push(i + 1);
      }
    }

    for (const [name, pattern] of secretPatterns) {
      pattern.lastIndex = 0;
      let match;
      while ((match = pattern.exec(text)) !== null) {
        const line = computeLineNumber(lineStarts, match.index);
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
  }

  if (isPkgJson) {
    const jsonCandidate = candidates.find((c) => {
      try {
        JSON.parse(c);
        return true;
      } catch {
        return false;
      }
    });
    checkPackageJson(jsonCandidate ?? candidates[0], relPath, findings);
  }

  return findings;
}

function readSymlinkRawTarget(root, absPath, oid) {
  try {
    return readlinkSync(absPath);
  } catch {
    try {
      return execFileSync('git', ['cat-file', 'blob', oid], {
        cwd: root,
        maxBuffer: GIT_MAX_BUFFER,
      }).toString('utf8');
    } catch {
      return null;
    }
  }
}

/**
 * Safely walk a symlink (including intermediate directory symlinks & dangling chains)
 * without ever following targets outside `root`.
 */
function resolveSymlinkSafely(root, startAbsPath, initialTarget) {
  let currentPath = startAbsPath;
  let currentTarget = initialTarget;

  for (let hop = 0; hop < MAX_SYMLINK_HOPS; hop += 1) {
    if (isAbsolute(currentTarget) || currentTarget.startsWith('/') || currentTarget.startsWith('\\')) {
      return { escaped: true, reason: `absolute symlink target "${currentTarget}" is forbidden` };
    }

    const baseDir = dirname(currentPath);
    const parts = currentTarget.split(/[\\/]+/u).filter(Boolean);
    let cursor = baseDir;
    let followedHop = false;

    for (let i = 0; i < parts.length; i += 1) {
      cursor = resolve(cursor, parts[i]);
      if (isPathOutsideRoot(root, cursor)) {
        return { escaped: true, reason: `symlink chain escapes repository root at "${currentTarget}"` };
      }

      try {
        const st = lstatSync(cursor);
        if (st.isSymbolicLink()) {
          const nextTarget = readlinkSync(cursor);
          const remaining = parts.slice(i + 1).join('/');
          currentPath = cursor;
          currentTarget = remaining ? `${nextTarget}/${remaining}` : nextTarget;
          followedHop = true;
          break;
        }
      } catch {
        // Dangling target component; continue lexical boundary check on remaining parts.
      }
    }

    if (!followedHop) {
      // Also verify OS realpath when the resolved target exists.
      try {
        const real = realpathSync(cursor);
        if (isPathOutsideRoot(root, real)) {
          return { escaped: true, reason: `resolved symlink target escapes repository root` };
        }
        return { escaped: false, resolved: real };
      } catch {
        return { escaped: false, resolved: cursor };
      }
    }
  }

  return { escaped: true, reason: `symlink chain exceeded ${MAX_SYMLINK_HOPS} hops (possible loop)` };
}

function checkSymlinkTarget(root, absPath, relPath, oid) {
  const violations = [];
  if (/(?:^|\/)package\.json$/u.test(relPath)) {
    violations.push({
      path: relPath,
      line: 1,
      reason: 'tracked package.json must be a regular file, not a symlink',
    });
  }

  const target = readSymlinkRawTarget(root, absPath, oid);
  if (target === null) {
    violations.push({
      path: relPath,
      line: 1,
      reason: 'unable to read tracked symlink target (fail-closed)',
    });
    return violations;
  }

  const walked = resolveSymlinkSafely(root, absPath, target);
  if (walked.escaped) {
    violations.push({ path: relPath, line: 1, reason: walked.reason });
    return violations;
  }

  const relToRoot = relative(root, walked.resolved).replaceAll('\\', '/');
  if (relToRoot) {
    const targetViolations = [
      ...checkTrackedPath(relToRoot),
      ...checkTrackedPath(`${relToRoot}/`),
    ];
    const seenReasons = new Set();
    for (const v of targetViolations) {
      if (!seenReasons.has(v.reason)) {
        seenReasons.add(v.reason);
        violations.push({
          path: relPath,
          line: 1,
          reason: `tracked symlink points to forbidden target "${relToRoot}": ${v.reason}`,
        });
      }
    }
  }
  return violations;
}

export function listTrackedEntries(dir) {
  const raw = execFileSync('git', ['ls-files', '-s', '-z'], {
    cwd: dir,
    maxBuffer: GIT_MAX_BUFFER,
  }).toString('utf8');
  const entries = [];
  for (const record of raw.split('\0')) {
    if (!record) continue;
    const tabIdx = record.indexOf('\t');
    if (tabIdx === -1) continue;
    const meta = record.slice(0, tabIdx).split(' ');
    const mode = meta[0];
    const oid = meta[1];
    const relPath = record.slice(tabIdx + 1);
    entries.push({ mode, oid, relPath });
  }
  return entries;
}

export function runGuard(dir) {
  const root = realpathSync(resolve(dir));
  const entries = listTrackedEntries(root);
  const violations = [];

  for (const { mode, oid, relPath } of entries) {
    violations.push(...checkTrackedPath(relPath));
    const absPath = join(root, relPath);
    if (mode === '160000') {
      // Git submodule (gitlink): also test directory-suffixed path without reading content.
      violations.push(...checkTrackedPath(`${relPath}/`));
      continue;
    }
    if (mode === '120000') {
      violations.push(...checkSymlinkTarget(root, absPath, relPath, oid));
      continue;
    }
    violations.push(...scanFileContent(absPath, relPath));
  }

  return { root, scannedFiles: entries.length, violations };
}

function escapeGhaProperty(value) {
  return String(value)
    .replaceAll('%', '%25')
    .replaceAll('\r', '%0D')
    .replaceAll('\n', '%0A')
    .replaceAll(':', '%3A')
    .replaceAll(',', '%2C');
}

function escapeGhaData(value) {
  return String(value)
    .replaceAll('%', '%25')
    .replaceAll('\r', '%0D')
    .replaceAll('\n', '%0A');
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

function isMainModule() {
  try {
    return (
      Boolean(process.argv[1]) &&
      realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
    );
  } catch {
    return false;
  }
}

if (isMainModule()) {
  const { dir } = parseArgs(process.argv.slice(2));
  const result = runGuard(dir);
  if (result.violations.length === 0) {
    console.log(`LOYUT guard passed (${result.scannedFiles} tracked files checked in ${result.root}).`);
  } else {
    for (const v of result.violations) {
      const safeFile = escapeGhaProperty(v.path);
      const safeMsg = escapeGhaData(`${v.path}:${v.line}: ${v.reason}`);
      console.error(`::error file=${safeFile},line=${v.line}::${safeMsg}`);
    }
    process.exitCode = 1;
  }
}
