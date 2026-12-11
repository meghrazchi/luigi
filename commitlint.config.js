// Commit message rules, see docs/adr/0023 (Conventional Commits) and ADR-0037 (DCO sign-off).
export default {
  extends: ['@commitlint/config-conventional'],
  rules: {
    'type-enum': [
      2,
      'always',
      ['feat', 'fix', 'perf', 'refactor', 'test', 'docs', 'build', 'ci', 'chore', 'security'],
    ],
    'signed-off-by': [2, 'always', 'Signed-off-by:'],
    'header-max-length': [2, 'always', 100],
  },
};
