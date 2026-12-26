import assert from 'node:assert/strict';
import test from 'node:test';

import { checkPrTitle } from './check-pr-title.mjs';
import {
  computeNextVersion,
  extractChangelogSection,
  parseSemver,
  parseSemverTag,
} from './semver-release.mjs';

test('checkPrTitle accepts Conventional Commits and GitHub revert titles', () => {
  for (const title of [
    'feat(compiler): add WCAG dual-surface solver',
    'fix!: reject malformed Cart-Token payloads',
    'ci(release): publish multi-platform binaries',
    'chore(deps): bump vitest to 4.1.0',
    'docs: align CSS gzip ceiling',
    'Revert "feat(compiler): experimental flag"',
  ]) {
    assert.doesNotThrow(() => checkPrTitle(title));
  }
});

test('checkPrTitle rejects non-conventional, multiline, or padded titles', () => {
  for (const title of [
    '',
    '   ',
    ' feat: leading space',
    'update readme',
    'Feat: uppercase type',
    'feat(BadScope): uppercase scope',
    'feat:',
    'feat: line1\nline2',
    'wip: not allowed',
  ]) {
    assert.throws(() => checkPrTitle(title));
  }
});

test('parseSemver and parseSemverTag strictly enforce SemVer 2.0', () => {
  const stable = parseSemverTag('v0.1.3');
  assert.equal(stable.version, '0.1.3');
  assert.equal(stable.major, 0);
  assert.equal(stable.minor, 1);
  assert.equal(stable.patch, 3);
  assert.equal(stable.isPrerelease, false);

  const pre = parseSemverTag('loyut-schema-v1.2.0-rc.1', 'loyut-schema-v');
  assert.equal(pre.version, '1.2.0-rc.1');
  assert.equal(pre.prerelease, 'rc.1');
  assert.equal(pre.isPrerelease, true);

  for (const bad of ['0.1.3', 'v01.1.3', 'v1.2', 'v1.2.3+build.1', 'v1.2.3-01', 'v1.2.3 ']) {
    assert.throws(() => parseSemverTag(bad));
  }
  assert.throws(() => parseSemver('1.0.0.0'));
});

test('computeNextVersion maps Conventional Commits to SemVer bumps', () => {
  assert.equal(
    computeNextVersion('0.1.2', ['fix(gmc): handle KWD 3-decimal prices', 'ci: add lock']).next,
    '0.1.3',
  );
  assert.equal(
    computeNextVersion('0.1.2', ['fix: bug', 'feat(cli): add release card']).next,
    '0.2.0',
  );
  // 0.x breaking change bumps minor rather than auto-graduating to 1.0.0
  assert.equal(
    computeNextVersion('0.1.2', ['feat(schema)!: remove deprecated field']).next,
    '0.2.0',
  );
  // 1.x breaking change bumps major
  assert.equal(
    computeNextVersion('1.4.2', ['fix: small', 'refactor(api)!: change payload']).next,
    '2.0.0',
  );
  assert.equal(
    computeNextVersion('1.4.2', ['chore: migrate\n\nBREAKING CHANGE: drop legacy flag']).next,
    '2.0.0',
  );
  assert.throws(() => computeNextVersion('1.0.0-rc.1', ['fix: x']));
  assert.throws(() => computeNextVersion('1.0.0', []));
});

test('extractChangelogSection extracts exact version notes and fails closed on missing/empty', () => {
  const md = `# Changelog

## [0.1.3] - 2026-12-26

### Added
- Automated multi-platform GitHub Releases.

## [0.1.2] - 2026-12-26

### Fixed
- GMC parity checks.

## [0.1.1] - 2026-12-25
`;

  const notes = extractChangelogSection(md, '0.1.3');
  assert.match(notes, /^## \[0\.1\.3\] - 2026-12-26/u);
  assert.match(notes, /Automated multi-platform GitHub Releases\./u);
  assert.doesNotMatch(notes, /GMC parity checks/u);

  assert.throws(() => extractChangelogSection(md, '0.9.9'));
  assert.throws(() => extractChangelogSection(md, '0.1.1'));
});
