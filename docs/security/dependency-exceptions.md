# Dependency audit exceptions

Last reviewed: 2026-12-03

Kamori treats every new RustSec advisory as a CI failure. The explicit
exceptions in `scripts/cargo-audit.sh` cover crates for which no stable upstream
fix exists yet; they are not silent global waivers.

An exception applies to the whole advisory ID, not to one package version. When
reviewing one, check every version of the package in `Cargo.lock`.

## OPAQUE elliptic-curve dependencies

Both crates arrive through `opaque-ke 4.0.1`, the latest stable release, and its
`voprf 0.5.0` dependency. Releases built on newer curve crates are still
pre-releases.

- `RUSTSEC-2026-0387`, `crypto-bigint 0.5.5`, through `elliptic-curve 0.13`. The
  affected arithmetic serves the NIST curves. The Kamori server and every OPAQUE
  client use only `Ristretto255`, and `Cargo.lock` contains no `p256`, `p384`, or
  `p521`. This conclusion comes from reading the source, not from a timing test.
- `RUSTSEC-2026-0620`, `curve25519-dalek 4.1.3`. Versions 4.0.0 through 4.1.3 are
  affected only when the AVX-512 backend is compiled in, which requires a
  nightly compiler. Kamori builds with the pinned stable toolchain. The separate
  `curve25519-dalek 5` dependency is at 5.1.0, which contains the fix.

Remove both exceptions when a stable `opaque-ke` moves to fixed versions, and
review them again when the new end-to-end encryption protocol is designed. Until
then, do not add a NIST-curve OPAQUE suite or a nightly build.

## Unmaintained crates

The advisories report no vulnerability in these crates, only that they are no
longer maintained.

- `RUSTSEC-2026-0543`, `chrono`, and `RUSTSEC-2026-0555`, `chrono-tz`. Used by
  `kamori-pim` for calendar time zones; `object_store 0.14.2` also uses
  `chrono`. Choose a replacement in the planned calendar time-zone work. The
  `chrono` exception can go only after `object_store` drops it too.
- `RUSTSEC-2026-0542`, `humantime`. Used only by `object_store 0.14.2`. Remove
  the exception when `object_store` drops it.

Dependabot checks the Cargo graph weekly. Every dependency update must run
`bash scripts/cargo-audit.sh`; adding or extending an exception requires a new
dated review in this file.
