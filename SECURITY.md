# Security policy

See [ADR-0040](docs/adr/0040-vulnerability-disclosure-policy.md) for the decision behind this policy.

## Supported versions

| Version | Supported |
| --- | --- |
| Latest minor release | Yes |
| Previous minor release | Security fixes for 90 days after the next release |
| Older | No |

Before 1.0.0, only the latest release is supported.

## Reporting a vulnerability

Please **do not** open a public issue. Report privately through GitHub's private vulnerability reporting
("Security" tab → "Report a vulnerability"). If that is not available, use the security contact listed in the
repository description.

Please include:

- the affected version and component (sandbox, live mode, API, MCP, UI, CLI, guest agent);
- steps to reproduce it, and the impact;
- whether the issue could let Luigi affect a system outside its sandbox or outside the scope file. We treat these as Critical.

## Our commitments

| Step | Target |
| --- | --- |
| Acknowledge your report | 3 business days |
| Triage and severity assessment | 10 business days |
| Fix for Critical issues | 30 days |
| Fix for High issues | 60 days |

We coordinate disclosure with you, publish a GitHub security advisory (and a CVE where it applies), and credit you
unless you ask us not to.

## Safe harbor

We will not take legal action against good-faith research on **Luigi itself** that:

- avoids privacy violations, data destruction and service disruption;
- tests only your own installation of Luigi;
- gives us reasonable time to fix the issue before you disclose it.

This safe harbor covers Luigi only. It does not authorize testing of any system that Luigi is used against.
