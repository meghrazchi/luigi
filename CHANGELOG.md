# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
## [Unreleased]

### Bug Fixes

- **engine:** Store NUL characters from targets as U+FFFD so jsonb appends never fail

### Build and CI

- **ci:** Load workflow for the phase 3 exit criterion and a benchmark compile check

### Documentation

- CLI reference, ADR-0056 and phase 3 roadmap status
- CLI reference for run, abort, demo and init, and ADR-0058

### Features

- **cli:** Db migrate and database checks in doctor, with a required role on every command
- **cli:** Run-plan builder and `luigi run` on the loopback fixtures, with live progress, Ctrl-C abort and headline rates
- **cli:** `luigi abort`, `luigi demo` and `luigi init`
- **store:** Append-only abort requests table
- **core:** Grouped attempt matrix, so each scenario runs only on its own targets

### Testing

- **engine:** Load and chaos tests for phase 3 exit criteria

## [0.2.0] - 2026-12-11

### Build and CI

- Phase 0 foundation workspace, quality gate and CI

### Documentation

- Initial knowledge base and Luigi engine plan
- **roadmap:** Mark git setup done in phase 0
- Rewrite README with banner, usage and architecture; add logo assets

### Features

- **core,catalog:** Phase 1 core domain, plan catalog and AI probe model

