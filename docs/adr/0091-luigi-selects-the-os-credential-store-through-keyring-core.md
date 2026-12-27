# ADR-0091: Luigi selects the OS credential store itself through keyring-core (zbus 6 on Linux)

[← ADR index](README.md)

- **Status:** Proposed
- **Date:** 2026-12-27
- **Decider:** Engineering proposal: needs owner approval

## Context

[ADR-0061](0061-phase-4b-live-llm-app-runs.md) (f) reads `keychain:<service>/<account>` credentials from the macOS
Keychain or the Linux Secret Service. It was implemented with the `keyring` 4 crate and its default `v1` feature,
which picks a store per platform and sets it as the `keyring-core` default. Reads and writes already go through
`keyring-core`, so tests use its in-memory mock store.

On Linux, `v1` pulls in `zbus-secret-service-keyring-store` 1, then `secret-service` 5, then `zbus` 5.
RUSTSEC-2026-0724 reports that zbus 5 stops reading a D-Bus connection when a message header has an unknown field.
Only zbus 6 has the fix; there is no patched zbus 5. `cargo deny check` fails on every branch, `develop` included.
`zbus-secret-service-keyring-store` 2 uses `secret-service` 6 and `zbus` 6, but `keyring` 4 still asks for the 1.x
store, and `keyring` 5 is only an alpha. The `keyring` documentation itself says applications should depend on
`keyring-core` and the stores they need, not on `keyring`.

## Decision

- `luigi-live` does not depend on the `keyring` crate. It depends on `keyring-core` 1 and one store per supported
  platform, each as a target-specific dependency:
  - macOS: `apple-native-keyring-store` 1 with only the `keychain` feature;
  - Linux and other Unix systems except macOS, iOS and Android: `zbus-secret-service-keyring-store` 2 with
    `default-features = false` and the features `rt-default` (the zbus built-in runtime) and `crypto-rust`.
- The store dependencies stay pure Rust: no `libdbus-sys`, no `openssl-sys`. `cargo tree -i libdbus-sys` and
  `cargo tree -i openssl-sys` find nothing, and `cargo tree -i zbus` shows only 6.x.
- `OsKeychain` builds the platform store once per process (a `LazyLock`) and sets it with
  `keyring_core::set_default_store`, as `keyring` did. Every read and write then fetches the default store and goes
  through `keyring_core::Entry::new_in_store`, unchanged.
- Errors are `keyring_core::Error` (which `keyring::Error` re-exported) and map to `KeychainError` exactly as before.
  A store that cannot be built maps through the same function; for example, no Secret Service session gives
  `KeychainError::Unavailable`.
- Other platforms, Windows included ([ADR-0028](0028-target-platform-coverage.md)), get no store and report
  `KeychainError::NoStore`. `env:` references keep working there.
- The step that turns a newly built store, or its error, into the shared store is a small generic function, so the
  100% coverage gate is met with the mock store on a CI runner that has no Secret Service.

## Alternatives considered

- **Ignore RUSTSEC-2026-0724 in `deny.toml`.** Rejected: Linux users reading credentials over D-Bus would keep a
  known denial-of-service bug, and an ignore needs a patched version to return to.
- **Wait for `keyring` 5.** Rejected: only alphas exist, and `cargo deny` fails on every branch meanwhile.
- **Keep `keyring` with `default-features = false` and add the stores ourselves.** Rejected: `keyring` refuses to
  build unless `v1` or `cli` is on, and both pull in the vulnerable 1.x store. With the store set up by Luigi,
  `keyring` would add nothing.
- **`dbus-secret-service-keyring-store` (libdbus).** Rejected: it needs the C libdbus library (or a vendored build),
  which ADR-0061 (f) avoided on purpose.
- **The `rt-tokio` feature for zbus.** Not chosen: the calls block and run on `spawn_blocking`, and the built-in
  runtime is what the store uses by default. Either keeps the tree free of C libraries.

## Consequences

- `cargo deny check` passes again. Linux credential reads use zbus 6, which keeps reading after an unknown header
  field.
- The dependency tree is smaller: `keyring`, `windows-native-keyring-store` and the `async-io` family that zbus 5
  used are gone; zbus 6 brings `zruntime`, `zocket` and `zbus_utils`.
- Luigi now owns the per-platform store choice (about 40 lines). A new platform store, such as Windows when ADR-0028
  is revisited, is one more target-specific dependency and one more `cfg` branch.
- Behaviour on macOS and Linux is unchanged. Windows builds no longer reach the Windows Credential Manager; they
  were never supported (ADR-0028).
- `zbus-secret-service-keyring-store` 2 needs Rust 1.89 or later; the workspace toolchain is newer.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-27: Created.
