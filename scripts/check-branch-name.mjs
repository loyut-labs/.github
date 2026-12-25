#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const validBranch = /^(?:feat|fix|ops|docs|chore|refactor|ci|test)\/(?:[1-9]\d*-)?[a-z0-9]+(?:-[a-z0-9]+)*$/u;
const exemptBranch = /^(?:dependabot\/[A-Za-z0-9._/-]+|revert-[1-9]\d*-[A-Za-z0-9._/-]+)$/u;

export function checkBranchName(name) {
  if (
    typeof name !== 'string' ||
    name.includes('..') ||
    name.includes('//') ||
    !(validBranch.test(name) || exemptBranch.test(name))
  ) {
    throw new Error(
      'PR branch must match <type>/<slug> or <type>/<issue>-<slug> (lowercase kebab-case), e.g. feat/12-design-spec. ' +
        'Allowed types: feat, fix, ops, docs, chore, refactor, ci, test.',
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
    checkBranchName(process.env.GITHUB_HEAD_REF);
    console.log(`Branch name OK: ${process.env.GITHUB_HEAD_REF}`);
  } catch (error) {
    console.error(`::error::${error.message}`);
    process.exitCode = 1;
  }
}
