# Repository Guidelines

## Project Structure & Module Organization
Kamori is a monorepo using Bun workspaces + Turborepo and a Rust Cargo workspace.
- `apps/cloud-server/`: Rust Axum backend (`src/`, SQL migrations in `migrations/`).
- `apps/kamori-desktop/`: Tauri desktop app: control center and local DAV bridge (`src-tauri/`).
- `apps/kamori-mobile/`: Flutter Android/iOS PIM client (`lib/`, tests in `test/`).
- `packages/kamori-crypto/`: primitives, signed operation envelopes, account keys, recovery, space metadata and the shared read/rotation bounds. The server depends only on this crate.
- `packages/kamori-pim/`: PIM model and lossless iCalendar/vCard materialization.
- `packages/kamori-engine/`: sync engine (`kamori_engine`): SQLCipher cache, outbox, cloud transport and the space catalog. The desktop's local CalDAV/CardDAV bridge lives in `src/dav/` behind the `dav` feature; `test-support` serves only the tests of the bindings.
- `packages/crypto-core-lib/`: thin binding crate (library name `crypto_core_lib`): the FRB surface for mobile (`frb`), and the web WASM modules (`wasm`, `web-runner`).
- `packages/clippy.toml`: one set of banned calls (system clock, `rusqlite::Connection::open`, `tokio::spawn` and others) for all four core crates.
- `SPEC.md`: consolidated specification and historical iteration notes.

## Product Constraints (Current)
- Registration is web-portal only. Desktop and mobile clients are sign-in-only.
- Sharing uses short-lived invite codes (generate + redeem), not direct member id input in UI.
- Invite expiry is user-selectable from 15 minutes through 7 days.
- API transport is MessagePack for active endpoints; binary payload fields should stay bytes-oriented (`serde_bytes`/`ByteBuf`) instead of `Vec<u8>` JSON arrays.
- Local SQLite cache paths are fixed:
  - Desktop: `.kamori/local-cache.sqlite3`
    Relative to the app's local data folder (`app_local_data_dir()`, identifier
    `org.oddbench.kamori`), never the working directory. Its key is the keychain
    account `local-cache-key`; `.kamori/desktop.lock` next to it lets only one
    Kamori window open the cache.
  - Mobile: `.kamori/mobile-cache.sqlite3`
    On the phone this is relative to Application Support (iOS) or the app's
    internal files folder (Android), resolved at runtime, and excluded from
    backups.
  - Web: `kamori-web/<scope>/<generation>/cache.sqlite3`
    In the origin's private file system (OPFS): `<scope>` is the account's
    hash (`cryptoVault.accountScope`, never the username), the database lives
    in the `opfs-sahpool` pool of that directory, and the file
    `kamori-web/<scope>/generation` names the current generation. Its key is
    derived from the account's master key. An unreadable cache is set aside by
    moving to the next generation; the app never deletes the old one. Only one
    tab per account opens it: the tab whose engine worker holds the Web Lock
    `kamori-web-engine:<scope>`; the account's other tabs send their calls over
    the BroadcastChannel of the same name, and a rotated access token travels over
    it too, from a follower to the owner. Only the explicit deletion of the
    account removes `kamori-web/<scope>`.
- Mobile target platforms are Android + iOS only.
- Web and mobile are first-party offline PIM clients for calendars, tasks, and
  contacts. Desktop is the CalDAV/CardDAV bridge and control center. Web runs
  the core's sync engine (`kamori_engine`) in a dedicated worker; it works
  without a network only while a page is open, since a start without a network
  after a reload is not supported yet (W4, stage 5).
- Mobile clients do not run a localhost DAV server. Android/iOS system
  calendar/contact integration is explicit opt-in per collection.
- The canonical cloud model is a signed encrypted operation log. DAV is a
  local desktop projection, not the server data model.

## Build, Test, and Development Commands
From repo root:
- `bun install`: install JS workspace dependencies.
- `bun run dev`: run all `dev` tasks via Turbo.
- `bun run build`: run workspace build pipeline.
- `bun run fast`: quick local Rust loop for `cloud-server` + `crypto-core-lib` (`cargo check --tests` path).
- `bun run verify`: full strict workspace verification (`bun run lint && bun run test`).
- `bun run lint`: run workspace lint pipeline.
- `bun run test`: run workspace test pipeline.
- Tooling baseline: `bun@1.5.0` (root `packageManager` pin). The WASM builder image (`scripts/wasm-builder/Containerfile`) pins its own Bun, which only runs the build script and does not reach the modules' bytes: raise it together with the next change that rebuilds the image.

Rust-focused commands:
- `cargo fmt --all -- --check`: formatting check (CI-enforced).
- `cargo test --workspace`: full Rust test sweep.
- `cargo clippy --workspace --all-targets -- -D warnings`: strict Rust lint gate.
- `cargo test -p crypto-core-lib --features frb`: verify FRB-enabled core build path.
- `cargo test -p kamori-engine --features dav`: engine tests with the DAV bridge; `cargo test -p kamori-engine` checks the engine without DAV (as the mobile and web builds use it).
- `cargo test -p kamori-crypto -p kamori-pim --features kamori-crypto/vectors-account`: crypto and PIM crates; without the feature the four account vector files (password policy, invite secret, kit words, master key wrap) are only checked to be refused, as in the web engine module.
- `bun run --filter cloud-server fast`: quick compile/tests-check loop for backend.
- `bun run --filter crypto-core-lib fast`: quick compile/tests-check loop for the four core crates (`kamori-crypto`, `kamori-pim`, `kamori-engine` with `dav`, and `crypto-core-lib` with `frb`); its `lint` and `test` scripts cover the same crates, which have no `package.json` of their own.

Flutter:
- `cd apps/kamori-mobile && flutter pub get`
- `node scripts/gen-vector-fixtures.mjs`: writes `apps/kamori-mobile/integration_test/crypto_vectors.g.dart` (not committed) from `packages/kamori-crypto/vectors/v2`; run it before `flutter analyze`, which reads the integration test that imports it.
- `cd apps/kamori-mobile && flutter analyze`
- The stage 4 crypto vectors run through FRB in CI (`android-vectors` on an x86_64 emulator with `flutter drive --profile`, `ios-vectors` on a simulator); the simulator runs Flutter's debug mode, so `KAMORI_RUST_CONFIGURATION=release` makes cargokit (`rust_builder/cargokit/build_pod.sh`) build the Rust library in its release profile anyway.
- `cd apps/kamori-mobile && flutter test`
- `cd apps/kamori-mobile && flutter create . --platforms=android,ios --overwrite` (only when regenerating platform scaffolding)

Web frontend (targeted):
- `bun run --filter web-frontend check`
- `bun run --filter web-frontend test:unit`
- `bun run --filter web-frontend build`

Web WASM modules (generated, committed with their `manifest.json`):
- `apps/web-frontend/src/lib/wasm/crypto-core-lib/`: crypto module of the sign-in and portal pages (`--features wasm`, profile `wasm-crypto`).
- `apps/web-frontend/src/lib/wasm/kamori-engine/`: sync engine module (`kamori_engine`), loaded only by the engine worker `apps/web-frontend/src/lib/engine/worker.ts` (`--features web-runner`, profile `wasm-engine`). The service worker does not precache it.
- Neither module ships the WASM `name` section (`wasm-bindgen --remove-name-section`): a browser stack trace shows `wasm-function[N]` instead of Rust names. To read one, build the same commit locally without that flag; the functions keep their numbers.
- `bun run wasm:check`: verify both manifests against the sources, without a compiler. It also fails if a generated file holds a home path (`/Users/`, `/home/`); the build maps the repository, Cargo home and Rust sysroot to `/kamori`, `/cargo` and `/rustc` (`--remap-path-prefix`, `-ffile-prefix-map`).
- `bun run wasm:build`: rebuild both in the pinned builder image `scripts/wasm-builder/Containerfile` after any change to a build input (the `.rs` files, `build.rs` and `data/` files of every crate under `packages/*`, any workspace `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/config*`, `scripts/web-crypto-wasm.mjs`, `scripts/wasm-builder/*`), then commit the generated files and both manifests. It runs `podman` (else `docker`; `KAMORI_CONTAINER_ENGINE` picks one) with `--platform linux/amd64`, the repository at `/kamori`, `CARGO_HOME=/cargo` and its own target volume. The canonical bytes are the image's on linux/amd64; the manifests record `builder.platform` and the `Containerfile`'s SHA-256, so `wasm:check` fails when the `Containerfile` changes without a rebuild.
- `bun run wasm:build:native`: the same build on the host, recorded as `builder.platform: "native"`; `wasm:check` accepts it, but use it only for intermediate commits. It needs `wasm-bindgen` at the `Cargo.lock` version, and LLVM clang with the wasm32 target at the version pinned in `scripts/web-crypto-wasm.mjs` (`engineClang`, recorded in the engine manifest); Apple clang cannot target wasm32. The script takes `CC_wasm32_unknown_unknown` and `AR_wasm32_unknown_unknown`, or else `clang` from `PATH` and the `llvm-ar` beside it. On macOS: `CC_wasm32_unknown_unknown=/opt/homebrew/opt/llvm/bin/clang AR_wasm32_unknown_unknown=/opt/homebrew/opt/llvm/bin/llvm-ar bun run wasm:build:native`.
- The CI `wasm` job rebuilds both modules in the image whenever an input, `packages/*` or a committed module changes (and weekly without cache), and fails when the bytes differ from the commit. Only the image's bytes reach `main`. If a machine cannot run linux/amd64 containers (no emulation, too little memory), push the native bytes: the failing job uploads the image's modules as the artifact `wasm-modules-<head sha>`; commit those files to the same pull request, from a run on its head commit only, and the job checks them again.
- `bun run --cwd tests/acceptance engine`: the web engine stand (`tests/acceptance/web-engine.config.ts`) in Chromium, Firefox and WebKit. Install the browsers once with `bun run --cwd tests/acceptance playwright install chromium firefox webkit`.
- The web acceptance suite (`tests/acceptance/specs/web-sync.spec.ts`, run by `bash scripts/acceptance.sh web`) puts each device in its own browser context behind its own forward proxy (`tests/acceptance/support/apiProxy.ts`, `newContext({ proxy })`). The app keeps the real API origin of its build, so the production page and worker CSP and the cross-origin CORS stay under test. It runs in Chromium and WebKit (the `webkit` project of `tests/acceptance/playwright.config.ts`); on macOS WebKit is `fixme` because of Playwright #44444. Install both with `bun run --cwd tests/acceptance playwright install chromium webkit`, and never set `bypass` in the context proxy.
- `node --test scripts/frontend-server.test.mjs` runs against the built web app (`bun run --filter web-frontend build`) and needs the Playwright browsers installed from `tests/acceptance`.

Server tests need a throwaway PostgreSQL 18 (`DATABASE_URL`) and a separate Valkey (`KAMORI_TEST_VALKEY_URL`, for example `valkey://127.0.0.1:56379/0`); a missing address fails the tests with a message, it does not skip them. Tests write under their own random key prefix and check only their own connection, never server-wide state, so they run in parallel on one container:
- `podman run -d --name kamori-stage3-test-valkey -p 127.0.0.1:56379:6379 docker.io/valkey/valkey:9-alpine@sha256:ee91f7a174ac4d6a6b0685b3a60e321f0a9dbbb691f9b0e285be2ba1d1be8328 valkey-server --save "" --appendonly no`
- `DATABASE_URL=postgres://... KAMORI_TEST_VALKEY_URL=valkey://127.0.0.1:56379/0 cargo test -p cloud-server`
- The Cargo feature `log-v2` of `cloud-server` (off by default) is a stand of the next sync protocol, never for a release or real data. Its server starts only with `KAMORI_LOG_V2_STAND=1` and creates the PostgreSQL schema `log_v2` itself, outside `migrations/`; a changed `schema.sql` does not update tables that exist: drop the schema first. Check it, with the same two addresses and a database user that may create databases, by `cargo clippy -p cloud-server --all-targets --features log-v2 -- -D warnings` and `cargo test -p cloud-server --features log-v2`.
- Never stop, start, reconfigure or recreate the Podman machine (`podman machine stop`, `start`, `set`, `rm`, `init`): containers of other projects run on it. Remove only your own containers. If the machine lacks memory or amd64 emulation for `bun run wasm:build`, use `bun run wasm:build:native` and the CI artifact described above.

FRB codegen:
- `flutter_rust_bridge_codegen generate` (from repo root with current config)
- Regenerated bindings in `apps/kamori-mobile/lib/src/rust/gen/` and `packages/crypto-core-lib/src/frb_generated.rs` are committed.
- CI checks them: the `mobile-checks` job installs `flutter_rust_bridge_codegen` 2.13.0, runs `flutter_rust_bridge_codegen generate` and `cargo fmt -p crypto-core-lib` from the repository root, and fails if `git status --porcelain -- packages/crypto-core-lib/src apps/kamori-mobile/lib/src/rust/gen` is not empty. Run the same two commands before committing an FRB surface change.

## Coding Style & Naming Conventions
- Rust: follow `rustfmt` defaults (4-space indentation), keep clippy warnings at zero.
- Flutter/Dart: use `flutter_lints`; prefer single quotes and `const` constructors/literals where possible.
- Naming:
  - Rust modules/files: `snake_case`
  - Dart types: `PascalCase`
  - SQL migrations: `YYYYMMDDNNNN_description.sql` (SQLx treats the numeric prefix
    before the first underscore as the migration version, so it must be unique).

## Testing Guidelines
- Add Rust unit tests near implementation with `#[cfg(test)]` and explicit names (for example, `rejects_invalid_nonce`).
- Prefer API model round-trip tests for transport changes (JSON/MessagePack).
- For mobile changes, run both `flutter analyze` and `flutter test`.
- For FRB surface changes, ensure `cargo test -p crypto-core-lib --features frb` passes.
- For invite-code flow changes, test both server-side normalization/TTL validation and mobile controller redeem/create paths.

## Mobile Workflow Guardrails
- Do not run `flutter create` in repository root.
- Run `flutter create` only in `apps/kamori-mobile`.
- Use `--platforms=android,ios` to avoid generating unsupported platform directories.
- Re-check `pubspec.yaml`, `lib/main.dart`, and `test/widget_test.dart` after `flutter create` because Flutter can overwrite app-specific files.
- Flutter debug builds default to mock Rust bridge unless overridden. For real FRB runtime in debug, pass:
  - `flutter run --dart-define=KAMORI_USE_MOCK_RUST=false`
- Production and integration builds must use the real packaged Rust bridge and
  must never fall back to the mock runtime.
- Do not add a mobile localhost CalDAV/CardDAV server. Use Android
  Calendar/Contacts providers and iOS EventKit/Contacts for optional system
  projection.

## Commit & Pull Request Guidelines
Use clear imperative commit messages, scoped by component, for example:
- `cloud-server: enforce jwt secret fail-fast`
- `mobile: replace unsupported frb methods with real transport`

PRs should include:
- concise behavioral summary,
- linked issue/spec when available,
- commands executed and outcomes,
- screenshots/logs for UI/runtime-impacting changes.
