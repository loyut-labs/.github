import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { checkPrTitle } from './check-pr-title.mjs';
import {
  computeNextVersion,
  extractChangelogSection,
  parseSemver,
  parseSemverTag,
} from './semver-release.mjs';

const SCRIPT_PATH = join(fileURLToPath(new URL('.', import.meta.url)), 'semver-release.mjs');

test('checkPrTitle accepts single-scope, multi-scope, breaking, and GitHub revert titles', () => {
  for (const title of [
    'feat(compiler): add WCAG dual-surface solver',
    'feat(compiler,schema): add storefront-config.json',
    'fix(parity,doctor): resolve GMC parity & N-1 upgrade',
    'fix!: reject malformed Cart-Token payloads',
    'ci(release): publish multi-platform binaries',
    'chore(deps): bump vitest to 4.1.0',
    'docs: align CSS gzip ceiling',
    'Revert "feat(compiler): experimental flag"',
  ]) {
    assert.doesNotThrow(() => checkPrTitle(title));
  }
});

test('checkPrTitle rejects non-conventional, multiline, tab/control, empty-scope, or whitespace-revert titles', () => {
  for (const title of [
    '',
    '   ',
    ' feat: leading space',
    'update readme',
    'Feat: uppercase type',
    'feat(BadScope): uppercase scope',
    'feat(a,): trailing comma in scope',
    'feat(,a): leading comma in scope',
    'feat:\ttab separator',
    'feat: \u2028line separator',
    'feat:',
    'feat: line1\nline2',
    'Revert "   "',
    'wip: not allowed',
  ]) {
    assert.throws(() => checkPrTitle(title), `Expected rejection for: ${JSON.stringify(title)}`);
  }
});

test('parseSemver and parseSemverTag strictly enforce SemVer 2.0 and safe integer bounds', () => {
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

  for (const bad of [
    '',
    '0.1.3',
    'v01.1.3',
    'v1.2',
    'v1.2.3+build.1',
    'v1.2.3-01',
    'v1.2.3 ',
    'v999999999999999999999.0.0',
  ]) {
    assert.throws(() => parseSemverTag(bad), `Expected rejection for: ${JSON.stringify(bad)}`);
  }
  assert.throws(() => parseSemver('1.0.0.0'));
});

test('computeNextVersion handles multi-scope commits, breaking footers outside fences, and rejects blank arrays', () => {
  assert.equal(
    computeNextVersion('0.1.2', ['fix(parity,doctor): handle KWD 3-decimal prices', 'ci: add lock'])
      .next,
    '0.1.3',
  );
  assert.equal(
    computeNextVersion('0.1.2', ['fix: bug', 'feat(compiler,schema): add storefront-config']).next,
    '0.2.0',
  );

  // 0.x breaking change bumps minor and flags breaking: true
  const zeroBreaking = computeNextVersion('0.1.2', [
    'feat(compiler,schema)!: remove deprecated field',
  ]);
  assert.equal(zeroBreaking.next, '0.2.0');
  assert.equal(zeroBreaking.bump, 'minor');
  assert.equal(zeroBreaking.breaking, true);

  // 1.x breaking change bumps major
  const oneBreaking = computeNextVersion('1.4.2', [
    'fix: small',
    'refactor(api,core)!: change payload',
  ]);
  assert.equal(oneBreaking.next, '2.0.0');
  assert.equal(oneBreaking.bump, 'major');
  assert.equal(oneBreaking.breaking, true);

  assert.equal(
    computeNextVersion('1.4.2', ['chore: migrate\n\nBREAKING CHANGE: drop legacy flag']).next,
    '2.0.0',
  );

  // BREAKING CHANGE inside a fenced code block does not trigger major bump
  assert.equal(
    computeNextVersion('1.4.2', ['docs: example\n\n```txt\nBREAKING CHANGE: example only\n```'])
      .next,
    '1.4.3',
  );

  assert.throws(() => computeNextVersion('1.0.0-rc.1', ['fix: x']));
  assert.throws(() => computeNextVersion('1.0.0', []));
  assert.throws(() => computeNextVersion('1.0.0', ['', '   ']));
});

test('extractChangelogSection handles prereleases, BOM, fenced headings, trailing links, and duplicates', () => {
  const md = `\ufeff# Changelog

## [1.2.0-rc.1] - 2026-12-26

### Added
- Prerelease candidate.
\`\`\`md
## Not a real release heading
\`\`\`
- Still part of 1.2.0-rc.1.

## [0.1.2] - 2026-12-26

### Fixed
- GMC parity checks.

## [0.1.1] - 2026-12-25

[0.1.1]: https://example.com/releases/tag/v0.1.1
`;

  const preNotes = extractChangelogSection(md, '1.2.0-rc.1');
  assert.match(preNotes, /^## \[1\.2\.0-rc\.1\] - 2026-12-26/u);
  assert.match(preNotes, /Still part of 1\.2\.0-rc\.1\./u);
  assert.doesNotMatch(preNotes, /GMC parity checks/u);

  const stableNotes = extractChangelogSection(md, '0.1.2');
  assert.match(stableNotes, /GMC parity checks\./u);

  // Missing section, empty section with only trailing link-def, and duplicate headings fail closed
  assert.throws(() => extractChangelogSection(md, '0.9.9'));
  assert.throws(() => extractChangelogSection(md, '0.1.1'));
  assert.throws(() =>
    extractChangelogSection('## [1.0.0]\n- a\n## [1.0.0]\n- b\n', '1.0.0'),
  );
});

test('CLI strict argument parsing rejects unknown flags, missing values, and option-injected git refs', () => {
  // --json before positional arg works cleanly with parseArgs
  const out = execFileSync(process.execPath, [SCRIPT_PATH, 'validate-tag', '--json', 'v1.2.3-rc.1'], {
    encoding: 'utf8',
  });
  const parsed = JSON.parse(out);
  assert.equal(parsed.version, '1.2.3-rc.1');
  assert.equal(parsed.isPrerelease, true);

  // Unknown flag fails closed
  assert.throws(() =>
    execFileSync(process.execPath, [SCRIPT_PATH, 'validate-tag', '--unknown', 'v1.0.0'], {
      stdio: 'pipe',
    }),
  );

  // Missing flag value fails closed
  assert.throws(() =>
    execFileSync(
      process.execPath,
      [SCRIPT_PATH, 'next-version', '--current', '0.1.0', '--from-ref'],
      { stdio: 'pipe' },
    ),
  );

  // Git option injection via --from-ref fails closed
  assert.throws(() =>
    execFileSync(
      process.execPath,
      [SCRIPT_PATH, 'next-version', '--current', '0.1.0', '--from-ref', '-n1'],
      { stdio: 'pipe' },
    ),
  );
});
