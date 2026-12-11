# Pull request

## Summary

<!-- What changes and why, in a few sentences. -->

## Linked issue or ADR

<!-- Closes #123, ADR-00XX. -->

## Type of change

<!-- Conventional Commits type: feat, fix, security, perf, refactor, docs, test, build, ci, chore. -->

- Type:

## Safety

<!-- If this touches the sandbox, guest agent, actions, network isolation, SafetyPolicy,
scope handling or auth, paste the sandbox-safety-review result (ADR-0037). Otherwise write "not safety-critical". -->

## Definition of done

- [ ] ADR added/updated if a decision was made
- [ ] 100% lines, functions and regions coverage; no new exclusions without a reason
- [ ] CLI + MCP (+ UI) parity, or a written reason for the gap
- [ ] Telemetry and audit added
- [ ] Required role declared and covered by the authorization matrix test (ADR-0027)
- [ ] Times stored in UTC and shown in the user's zone; target content handled as untrusted (ADR-0043, ADR-0029)
- [ ] Version and compatibility rules followed for manifest, API, MCP and schema changes (ADR-0035)
- [ ] Docs and generated references updated; `python3 scripts/validate_docs.py` passes
- [ ] Hooks and CI green
- [ ] Every commit is signed off (`git commit -s`, DCO)
