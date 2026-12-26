#!/usr/bin/env node
// Deterministic SemVer 2.0 release helper for loyut-labs repositories:
// - validate-tag: enforces strict SemVer 2.0 git tags (vX.Y.Z or vX.Y.Z-prerelease)
// - next-version: computes the next SemVer version from Conventional Commits
// - extract-notes: extracts the exact CHANGELOG.md section for a release version (fail-closed)
import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const SEMVER_CORE_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?$/u;

const COMMIT_HEADER_RE =
  /^(?<type>feat|fix|perf|refactor|docs|ci|chore|ops|test|build|revert)(?:\([a-z0-9][a-z0-9._/-]*(?:,[a-z0-9][a-z0-9._/-]*)*\))?(?<bang>!)?:\s+\S/u;

const REF_UNSAFE_RE = /[\x00-\x20\x7f~^:?*[\]\\]/u;

function escapeGhaData(value) {
  return String(value).replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
}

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
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    throw new Error(`SemVer numeric component exceeds MAX_SAFE_INTEGER in "${version}".`);
  }
  return {
    version,
    major,
    minor,
    patch,
    prerelease: match[4] ?? null,
    isPrerelease: Boolean(match[4]),
  };
}

export function parseSemverTag(tag, prefix = 'v') {
  if (typeof tag !== 'string' || typeof prefix !== 'string' || tag.length === 0) {
    throw new Error('Tag and prefix must be non-empty strings.');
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

function hasBreakingFooterInBody(body) {
  const normalized = body.replace(/\r\n?/gu, '\n');
  const lines = normalized.split('\n');
  let inFence = false;
  let fenceChar = '';
  let fenceLen = 0;

  for (const line of lines) {
    const fenceMatch = /^(`{3,}|~{3,})/u.exec(line);
    if (fenceMatch) {
      const token = fenceMatch[1];
      if (!inFence) {
        inFence = true;
        fenceChar = token[0];
        fenceLen = token.length;
      } else if (token[0] === fenceChar && token.length >= fenceLen && line.trim() === token) {
        inFence = false;
      }
      continue;
    }
    if (!inFence && /^BREAKING[ -]CHANGE:[ \t]+\S/u.test(line)) {
      return true;
    }
  }
  return false;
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

  let validCommits = 0;
  let breaking = false;
  let hasFeat = false;

  for (const rawCommit of commits) {
    if (typeof rawCommit !== 'string') {
      continue;
    }
    const trimmed = rawCommit.trim();
    if (trimmed.length === 0) {
      continue;
    }
    validCommits += 1;
    const [firstLine, ...rest] = trimmed.split(/\r\n?|\n/u);
    const body = rest.join('\n');
    const header = COMMIT_HEADER_RE.exec(firstLine);
    if (header?.groups?.bang === '!' || hasBreakingFooterInBody(body)) {
      breaking = true;
      break;
    }
    if (header?.groups?.type === 'feat') {
      hasFeat = true;
    }
  }

  if (validCommits === 0) {
    throw new Error('At least one non-empty commit message is required to compute the next SemVer version.');
  }

  // SemVer 2.0 0.y.z convention: breaking changes bump minor while in 0.x;
  // graduating to 1.0.0 is always an explicit release decision.
  let bump;
  let next;
  if (breaking) {
    if (current.major === 0) {
      bump = 'minor';
      next = `${current.major}.${current.minor + 1}.0`;
    } else {
      bump = 'major';
      next = `${current.major + 1}.0.0`;
    }
  } else if (hasFeat) {
    bump = 'minor';
    next = `${current.major}.${current.minor + 1}.0`;
  } else {
    bump = 'patch';
    next = `${current.major}.${current.minor}.${current.patch + 1}`;
  }

  return {
    current: current.version,
    bump,
    breaking,
    next,
    nextTag: `v${next}`,
  };
}

export function extractChangelogSection(markdown, version) {
  parseSemver(version);
  if (typeof markdown !== 'string') {
    throw new Error('CHANGELOG content must be a string.');
  }

  const normalized = markdown.replace(/^\ufeff/u, '').replace(/\r\n?/gu, '\n');
  const lines = normalized.split('\n');
  const escapedVersion = escapeRegExp(version);
  const headerRe = new RegExp(`^##[ \\t]+\\[${escapedVersion}\\](?:[ \\t]+-[ \\t]+\\S.*|[ \\t]*)$`, 'u');

  let startIdx = -1;
  let duplicateIdx = -1;
  let endIdx = lines.length;
  let inFence = false;
  let fenceChar = '';
  let fenceLen = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const fenceMatch = /^(`{3,}|~{3,})/u.exec(line);
    if (fenceMatch) {
      const token = fenceMatch[1];
      if (!inFence) {
        inFence = true;
        fenceChar = token[0];
        fenceLen = token.length;
      } else if (token[0] === fenceChar && token.length >= fenceLen && line.trim() === token) {
        inFence = false;
      }
      continue;
    }
    if (inFence) {
      continue;
    }

    if (headerRe.test(line)) {
      if (startIdx === -1) {
        startIdx = i;
      } else {
        duplicateIdx = i;
        break;
      }
    } else if (startIdx !== -1 && endIdx === lines.length && /^##[ \t]+/u.test(line)) {
      endIdx = i;
    }
  }

  if (startIdx === -1) {
    throw new Error(
      `CHANGELOG.md is missing a "## [${version}]" section header. Add release notes before tagging v${version}.`,
    );
  }
  if (duplicateIdx !== -1) {
    throw new Error(`CHANGELOG.md contains duplicate "## [${version}]" section headers.`);
  }

  // Strip trailing Keep-a-Changelog reference link definitions ([0.1.0]: https://...) at EOF.
  const bodyLines = lines.slice(startIdx + 1, endIdx);
  while (bodyLines.length > 0) {
    const tail = bodyLines[bodyLines.length - 1].trim();
    if (tail === '' || /^\[[^\]]+\]:[ \t]+\S+/u.test(tail)) {
      bodyLines.pop();
    } else {
      break;
    }
  }

  const body = bodyLines.join('\n').trim();
  if (body.length === 0) {
    throw new Error(`CHANGELOG.md section "## [${version}]" is empty.`);
  }
  return `${lines[startIdx].trim()}\n\n${body}\n`;
}

function validateGitRef(ref) {
  if (
    typeof ref !== 'string' ||
    ref.length === 0 ||
    ref.startsWith('-') ||
    ref.includes('..') ||
    REF_UNSAFE_RE.test(ref)
  ) {
    throw new Error(`Unsafe or malformed git ref "${String(ref)}".`);
  }
}

function readGitCommitsSince(dir, fromRef) {
  let range = 'HEAD';
  if (fromRef !== undefined) {
    validateGitRef(fromRef);
    execFileSync(
      'git',
      ['-C', dir, 'rev-parse', '--verify', '--end-of-options', `${fromRef}^{commit}`],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
    );
    range = `${fromRef}..HEAD`;
  }
  const raw = execFileSync(
    'git',
    ['-C', dir, 'log', '--format=%B%x1e', '--end-of-options', range, '--'],
    {
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
    },
  );
  return raw
    .split('\x1e')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function assertNotSymlinkIfExists(targetPath) {
  if (existsSync(targetPath) && lstatSync(targetPath).isSymbolicLink()) {
    throw new Error(`Refusing to write to symbolic link: ${targetPath}`);
  }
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

    if (subcommand === 'validate-tag') {
      const { values, positionals } = parseArgs({
        args: rest,
        strict: true,
        allowPositionals: true,
        options: {
          tag: { type: 'string' },
          prefix: { type: 'string', default: 'v' },
          json: { type: 'boolean', default: false },
        },
      });
      if (positionals.length > 1 || (values.tag !== undefined && positionals.length > 0)) {
        throw new Error('Pass either --tag <tag> or a single positional <tag>, not both.');
      }
      const tag = values.tag ?? positionals[0];
      if (typeof tag !== 'string' || tag.length === 0) {
        throw new Error('Missing required tag. Usage: semver-release.mjs validate-tag --tag <vX.Y.Z>');
      }
      const parsed = parseSemverTag(tag, values.prefix);
      if (values.json) {
        console.log(JSON.stringify(parsed));
      } else {
        console.log(`version=${parsed.version}`);
        console.log(`prerelease=${parsed.isPrerelease}`);
      }
    } else if (subcommand === 'next-version') {
      const { values } = parseArgs({
        args: rest,
        strict: true,
        allowPositionals: false,
        options: {
          current: { type: 'string' },
          dir: { type: 'string', default: '.' },
          'from-ref': { type: 'string' },
        },
      });
      if (typeof values.current !== 'string' || values.current.length === 0) {
        throw new Error(
          'Missing required --current <X.Y.Z>. Usage: semver-release.mjs next-version --current <X.Y.Z> [--from-ref <ref>] [--dir <dir>]',
        );
      }
      if (values['from-ref'] !== undefined && values['from-ref'].length === 0) {
        throw new Error('--from-ref cannot be empty.');
      }
      const commits = readGitCommitsSince(values.dir, values['from-ref']);
      const result = computeNextVersion(values.current, commits);
      console.log(JSON.stringify(result, null, 2));
    } else if (subcommand === 'extract-notes') {
      const { values } = parseArgs({
        args: rest,
        strict: true,
        allowPositionals: false,
        options: {
          changelog: { type: 'string' },
          version: { type: 'string' },
          out: { type: 'string' },
        },
      });
      if (
        typeof values.changelog !== 'string' ||
        values.changelog.length === 0 ||
        typeof values.version !== 'string' ||
        values.version.length === 0
      ) {
        throw new Error(
          'Usage: semver-release.mjs extract-notes --changelog <CHANGELOG.md> --version <X.Y.Z> [--out <file>]',
        );
      }
      const markdown = readFileSync(values.changelog, 'utf8');
      const section = extractChangelogSection(markdown, values.version);
      if (values.out !== undefined) {
        if (values.out.length === 0) {
          throw new Error('--out cannot be empty.');
        }
        assertNotSymlinkIfExists(values.out);
        writeFileSync(values.out, section, 'utf8');
        console.log(`Wrote release notes for ${values.version} to ${values.out}`);
      } else {
        process.stdout.write(section);
      }
    } else {
      throw new Error(
        'Usage: semver-release.mjs <validate-tag|next-version|extract-notes> [options]',
      );
    }
  } catch (error) {
    console.error(`::error::${escapeGhaData(error instanceof Error ? error.message : String(error))}`);
    process.exitCode = 1;
  }
}
