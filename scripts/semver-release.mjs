#!/usr/bin/env node
// Deterministic SemVer 2.0 release helper for loyut-labs repositories:
// - validate-tag: enforces strict SemVer 2.0 git tags (vX.Y.Z or vX.Y.Z-prerelease)
// - next-version: computes the next SemVer version from Conventional Commits
// - extract-notes: extracts the exact CHANGELOG.md section for a release version (fail-closed)
import { execFileSync } from 'node:child_process';
import { readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const SEMVER_CORE_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?$/u;

const COMMIT_HEADER_RE =
  /^(?<type>feat|fix|perf|refactor|docs|ci|chore|ops|test|build|revert)(?:\([a-z0-9][a-z0-9._/-]*\))?(?<bang>!)?:\s+\S/u;

export function parseSemver(version) {
  if (typeof version !== 'string') {
    throw new Error('Version must be a string.');
  }
  const match = SEMVER_CORE_RE.exec(version);
  if (!match) {
    throw new Error(
      `Invalid SemVer 2.0 version "${version}". Expected X.Y.Z or X.Y.Z-prerelease (no leading zeros or build metadata).`,
    );
  }
  return {
    version,
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ?? null,
    isPrerelease: Boolean(match[4]),
  };
}

export function parseSemverTag(tag, prefix = 'v') {
  if (typeof tag !== 'string' || typeof prefix !== 'string') {
    throw new Error('Tag and prefix must be strings.');
  }
  if (!tag.startsWith(prefix)) {
    throw new Error(`Invalid release tag "${tag}": must start with "${prefix}".`);
  }
  const parsed = parseSemver(tag.slice(prefix.length));
  return {
    tag,
    prefix,
    ...parsed,
  };
}

export function computeNextVersion(currentVersion, commits) {
  const current = parseSemver(currentVersion);
  if (current.isPrerelease) {
    throw new Error(
      `Cannot auto-bump from prerelease version "${currentVersion}"; pass an explicit release version.`,
    );
  }
  if (!Array.isArray(commits) || commits.length === 0) {
    throw new Error('At least one commit message is required to compute the next SemVer version.');
  }

  let bump = 'patch';
  for (const rawCommit of commits) {
    if (typeof rawCommit !== 'string') {
      continue;
    }
    const trimmed = rawCommit.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const [firstLine, ...rest] = trimmed.split(/\r?\n/u);
    const body = rest.join('\n');
    const header = COMMIT_HEADER_RE.exec(firstLine);
    const hasBreakingFooter = /^BREAKING[ -]CHANGE:\s*\S/mu.test(body);
    if (header?.groups?.bang === '!' || hasBreakingFooter) {
      bump = 'major';
      break;
    }
    if (header?.groups?.type === 'feat') {
      bump = 'minor';
    }
  }

  // SemVer 2.0 0.y.z convention: breaking changes bump minor while in 0.x unless major >= 1;
  // callers graduating to 1.0.0 explicitly set v1.0.0.
  let next;
  if (bump === 'major') {
    next =
      current.major === 0
        ? `${current.major}.${current.minor + 1}.0`
        : `${current.major + 1}.0.0`;
  } else if (bump === 'minor') {
    next = `${current.major}.${current.minor + 1}.0`;
  } else {
    next = `${current.major}.${current.minor}.${current.patch + 1}`;
  }

  return {
    current: current.version,
    bump,
    next,
    nextTag: `v${next}`,
  };
}

export function extractChangelogSection(markdown, version) {
  parseSemver(version);
  if (typeof markdown !== 'string') {
    throw new Error('CHANGELOG content must be a string.');
  }

  const lines = markdown.replace(/\r\n/gu, '\n').split('\n');
  const escapedVersion = version.replaceAll('.', '\\.').replaceAll('-', '\\-');
  const headerRe = new RegExp(`^##\\s+\\[${escapedVersion}\\](?:\\s+-\\s+\\S.*|\\s*)$`, 'u');

  let startIdx = -1;
  for (let i = 0; i < lines.length; i += 1) {
    if (headerRe.test(lines[i])) {
      startIdx = i;
      break;
    }
  }
  if (startIdx === -1) {
    throw new Error(
      `CHANGELOG.md is missing a "## [${version}]" section header. Add release notes before tagging v${version}.`,
    );
  }

  let endIdx = lines.length;
  for (let i = startIdx + 1; i < lines.length; i += 1) {
    if (/^##\s+/u.test(lines[i])) {
      endIdx = i;
      break;
    }
  }

  const bodyLines = lines.slice(startIdx + 1, endIdx);
  const body = bodyLines.join('\n').trim();
  if (body.length === 0) {
    throw new Error(`CHANGELOG.md section "## [${version}]" is empty.`);
  }
  return `${lines[startIdx].trim()}\n\n${body}\n`;
}

function readGitCommitsSince(dir, fromRef) {
  const range = fromRef ? `${fromRef}..HEAD` : 'HEAD';
  const raw = execFileSync('git', ['-C', dir, 'log', '--format=%B%x1e', range], {
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
  return raw
    .split('\x1e')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function parseFlags(argv) {
  const flags = new Map();
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) {
        flags.set(key, true);
      } else {
        flags.set(key, next);
        i += 1;
      }
    } else {
      positional.push(arg);
    }
  }
  return { flags, positional };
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
  try {
    const [subcommand, ...rest] = process.argv.slice(2);
    const { flags, positional } = parseFlags(rest);

    if (subcommand === 'validate-tag') {
      const tag = flags.get('tag') ?? positional[0];
      const prefix = typeof flags.get('prefix') === 'string' ? flags.get('prefix') : 'v';
      const parsed = parseSemverTag(tag, prefix);
      if (flags.get('json')) {
        console.log(JSON.stringify(parsed));
      } else {
        console.log(`version=${parsed.version}`);
        console.log(`prerelease=${parsed.isPrerelease}`);
      }
    } else if (subcommand === 'next-version') {
      const current = flags.get('current');
      const dir = typeof flags.get('dir') === 'string' ? flags.get('dir') : '.';
      const fromRef = typeof flags.get('from-ref') === 'string' ? flags.get('from-ref') : null;
      const commits = readGitCommitsSince(dir, fromRef);
      const result = computeNextVersion(current, commits);
      console.log(JSON.stringify(result, null, 2));
    } else if (subcommand === 'extract-notes') {
      const changelogPath = flags.get('changelog');
      const version = flags.get('version');
      const outPath = flags.get('out');
      if (typeof changelogPath !== 'string' || typeof version !== 'string') {
        throw new Error(
          'Usage: semver-release.mjs extract-notes --changelog <CHANGELOG.md> --version <X.Y.Z> [--out <file>]',
        );
      }
      const markdown = readFileSync(changelogPath, 'utf8');
      const section = extractChangelogSection(markdown, version);
      if (typeof outPath === 'string') {
        writeFileSync(outPath, section, 'utf8');
        console.log(`Wrote release notes for ${version} to ${outPath}`);
      } else {
        process.stdout.write(section);
      }
    } else {
      throw new Error(
        'Usage: semver-release.mjs <validate-tag|next-version|extract-notes> [options]',
      );
    }
  } catch (error) {
    console.error(`::error::${error.message}`);
    process.exitCode = 1;
  }
}
