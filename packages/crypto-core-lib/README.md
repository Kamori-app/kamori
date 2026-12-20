# crypto-core-lib

Thin binding crate over the Kamori core. The library keeps the name
`crypto_core_lib`; the logic lives in three crates beside it:

| Crate | What it holds | Used by |
|---|---|---|
| `kamori-crypto` | primitives (`CryptoEngine`), signed operation envelopes, account keys, secret vault, recovery, space metadata, read and rotation bounds | server, engine, bindings |
| `kamori-pim` | PIM model, lossless iCalendar/vCard materialization | engine |
| `kamori-engine` | sync engine: SQLCipher cache, outbox, cloud transport, space catalog; the desktop's CalDAV/CardDAV bridge under `dav` | desktop (`dav`), bindings |

Dependencies go only downward: `kamori-crypto` and `kamori-pim` ← `kamori-engine`
← `crypto-core-lib`. The server depends on `kamori-crypto` alone, and the
desktop on the three crates directly, not on this one.

This crate holds only the bindings:
- `frb_api*` and the generated `src/frb_generated.rs`: the Flutter Rust Bridge
  surface of `kamori-mobile` (feature `frb`). It does not export raw crypto
  functions. A digest of the generated Dart bindings is kept in a Rust and a
  Dart constant; a test compares them, and the app refuses a native library
  built for other bindings.
- `wasm_bindings.rs`: the crypto module of the web sign-in and portal pages
  (feature `wasm`).
- `web_api.rs`: the engine module that runs in the web engine worker
  (feature `web-runner`).

It re-exports the old paths (`crate::pim`, `crate::operation_envelope`, and
`crate::local_bridge_runner`, an alias for `kamori_engine`) so the bindings did
not change when the crates were split.

Token contract implemented in the engine (`kamori-engine`):
- `access_token` is used for authenticated cloud operations.
- `refresh_token` is opaque and used only for `POST /auth/refresh`.
- The engine retries once on `401`, rotates the refresh token, then retries the
  original request with the new access token.
- The SQLCipher runtime commits a random token-scoped rotation request id before
  network I/O and commits the replacement credentials before retrying the
  protected request.
- Mobile FRB exposes refresh-token and rotation-id runtime controls for atomic
  platform secure-storage wiring, plus explicit clear behavior.

## Cargo Features

- `default = []`: an empty build; nothing builds this crate without a feature.
- `frb`: the Flutter bridge exports, with `kamori-engine` (no DAV). cargokit
  builds it as `--no-default-features --features frb`.
- `wasm-base`: what both web modules share (`wasm-bindgen`, the browser
  random source); nothing builds it alone.
- `wasm`: the web crypto module (OPAQUE helpers, QR rendering); no engine.
- `web-runner`: `wasm-base` plus the engine for the browser worker; it leaves
  out the page functions of `wasm`.

`kamori-engine` features:
- `dav`: the desktop's local DAV bridge (`src/dav/`). Mobile and web builds
  leave it off.
- `test-support`: the fake cloud server and HTTPS policy check for this
  crate's tests. Only a dev-dependency enables it; no release build has it.

The banned calls in `packages/clippy.toml` (system clock, `tokio::spawn`,
`rusqlite::Connection::open` and others) apply to all four crates.

## WASM OPAQUE Exports (Web)

When built with `--features wasm --no-default-features`, the library exports browser-usable OPAQUE helpers:

- `opaque_signup_start(password)`
- `opaque_signup_finish(flow_id, password, opaque_server_message)`
- `opaque_signin_start(password)`
- `opaque_signin_finish(flow_id, password, opaque_server_message)`
- `generate_qr_svg(payload)` for local QR rendering (used by web TOTP setup).

These OPAQUE helpers are reused by web flows for:
- sign-up/sign-in,
- authenticated password change,
- account recovery password reset (server-side recovery-code verification).

The web frontend consumes these bindings via:
- `apps/web-frontend/src/lib/opaqueClient.ts`
- `apps/web-frontend/src/lib/wasm/crypto-core-lib/*` (generated)

## Local Development

Run the core tests:

```bash
cargo test -p kamori-crypto -p kamori-pim
cargo test -p kamori-engine --features dav
cargo test -p kamori-engine
cargo test -p crypto-core-lib --features frb
```

`cargo test -p kamori-engine` checks the engine without DAV, as mobile and web
build it. With `dav`, the run includes `tests/dav_conformance.rs`, a black-box
suite that starts the embedded listener on an operating-system-assigned
loopback port and exercises it through HTTP. It covers dedicated Basic Auth,
discovery, CalDAV/CardDAV resource lifecycle, conditional writes and deletes,
query and multiget reports, RFC 6578 sync tokens/tombstones, request-size
limits, and same-ETag concurrent-write exclusion. Existing resources require a
matching strong `If-Match`; creation is guarded by `If-None-Match: *`. The
suite does not replace the release compatibility matrix against real
third-party DAV clients.

Run only that suite:

```bash
cargo test -p kamori-engine --features dav --test dav_conformance
```

Passkey enrollment/login uses the trusted web origin; desktop delegates through
external-browser device authorization. Native mobile passkey plumbing is
post-MVP, so the FRB client currently exposes password plus optional TOTP.

Lint:

```bash
bun run --filter crypto-core-lib lint
```

Fast local loop:

```bash
bun run --filter crypto-core-lib fast
```

This runs `cargo check --tests` for the three core crates (engine with `dav`)
and for `crypto-core-lib --features frb`. `lint` and `test` cover the same
crates; the new crates have no `package.json` of their own.

Format:

```bash
cargo fmt --all -- --check
```

## Build

Debug:

```bash
bun run --filter crypto-core-lib build
```

FRB build path (the one cargokit uses):

```bash
cargo build -p crypto-core-lib --no-default-features --features frb
```

WASM modules: build both with `bun run wasm:build` (pinned image) after any
change to a `.rs` file of any crate under `packages/*`, and check them with
`bun run wasm:check`. See `AGENTS.md` for the details.

## Production / Deployment Notes

`crypto-core-lib` is not deployed as a standalone network service.
It is shipped inside the mobile app (FRB) and the web app (WASM). The desktop
links `kamori-crypto`, `kamori-pim` and `kamori-engine` with `dav` directly.

For release discipline:
1. Regenerate FRB bindings when FRB API changes.
2. Run `cargo test -p crypto-core-lib --features frb`.
3. Rebuild dependent apps (`kamori-desktop`, `kamori-mobile`) before shipping.
