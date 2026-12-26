#!/usr/bin/env node
// Enforces Conventional Commits PR titles across loyut-labs repositories so
// squash-merge commit history drives deterministic Semantic Versioning (SemVer 2.0).
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const CONVENTIONAL_PR_TITLE_RE =
  /^(?:feat|fix|perf|refactor|docs|ci|chore|ops|test|build|revert)(?:\([a-z0-9][a-z0-9._/-]*(?:,[a-z0-9][a-z0-9._/-]*)*\))?!?: \S.*$/u;
const GITHUB_REVERT_TITLE_RE = /^Revert ".*\S.*"$/u;
const CONTROL_OR_LINE_SEP_RE = /[\x00-\x1f\x7f\u2028\u2029]/u;

function escapeGhaData(value) {
  return String(value).replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
}

export function checkPrTitle(title) {
  if (typeof title !== 'string') {
    throw new Error('PR title must be a non-empty string.');
  }
  const trimmed = title.trim();
  if (trimmed.length === 0 || trimmed !== title) {
    throw new Error('PR title must not be empty or contain leading/trailing whitespace.');
  }
  if (CONTROL_OR_LINE_SEP_RE.test(trimmed)) {
    throw new Error('PR title must be a single line with no control characters.');
  }
  if (!(CONVENTIONAL_PR_TITLE_RE.test(trimmed) || GITHUB_REVERT_TITLE_RE.test(trimmed))) {
    throw new Error(
      'PR title must follow Conventional Commits (<type>[(<scope>[,<scope>...])][!]: <summary>), ' +
        'e.g. "feat(compiler,schema): add WCAG dual-surface solver" or "fix(handoff)!: require strict cart token". ' +
        'Allowed types: feat, fix, perf, refactor, docs, ci, chore, ops, test, build, revert.',
    );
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
    checkPrTitle(process.env.GITHUB_PR_TITLE);
    console.log(`PR title OK: ${process.env.GITHUB_PR_TITLE}`);
  } catch (error) {
    console.error(`::error::${escapeGhaData(error.message)}`);
    process.exitCode = 1;
  }
}
