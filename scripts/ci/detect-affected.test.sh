#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
detector="$script_dir/detect-affected.sh"

assert_case() {
  local label=$1
  local expected=$2
  shift 2

  local actual
  actual=$(bash "$detector" -- "$@")
  if [[ "$actual" != "$expected" ]]; then
    echo "case failed: $label" >&2
    diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >&2 || true
    exit 1
  fi
}

none=$(printf '%s\n' \
  'rust=false' \
  'frontend=false' \
  'mobile=false' \
  'android=false' \
  'ios=false' \
  'server=false' \
  'infrastructure=false' \
  'wasm=false' \
  'web_engine=false')

web=$(printf '%s\n' \
  'rust=false' \
  'frontend=true' \
  'mobile=false' \
  'android=false' \
  'ios=false' \
  'server=true' \
  'infrastructure=false' \
  'wasm=false' \
  'web_engine=false')

mobile_shared=$(printf '%s\n' \
  'rust=false' \
  'frontend=false' \
  'mobile=true' \
  'android=true' \
  'ios=true' \
  'server=false' \
  'infrastructure=false' \
  'wasm=false' \
  'web_engine=false')

ios_only=$(printf '%s\n' \
  'rust=false' \
  'frontend=false' \
  'mobile=false' \
  'android=false' \
  'ios=true' \
  'server=false' \
  'infrastructure=false' \
  'wasm=false' \
  'web_engine=false')

cloud=$(printf '%s\n' \
  'rust=true' \
  'frontend=false' \
  'mobile=false' \
  'android=false' \
  'ios=false' \
  'server=true' \
  'infrastructure=false' \
  'wasm=false' \
  'web_engine=false')

host_config=$(printf '%s\n' \
  'rust=false' \
  'frontend=false' \
  'mobile=false' \
  'android=false' \
  'ios=false' \
  'server=false' \
  'infrastructure=true' \
  'wasm=false' \
  'web_engine=false')

all=$(printf '%s\n' \
  'rust=true' \
  'frontend=true' \
  'mobile=true' \
  'android=true' \
  'ios=true' \
  'server=true' \
  'infrastructure=true' \
  'wasm=true' \
  'web_engine=true')

assert_case "documentation only" "$none" docs/README.md
assert_case "frontend server launcher" "$web" scripts/frontend-server.mjs
assert_case "frontend server contracts" "$web" scripts/frontend-server.test.mjs
# The web app's files feed the web sync suites of the acceptance stack.
web_app=${web/web_engine=false/web_engine=true}
assert_case "web application" "$web_app" apps/web-frontend/src/routes/+page.svelte
assert_case "web engine client" "$web_app" apps/web-frontend/src/lib/engine/client.ts

# These external inputs drive the desktop/admin default browser gates. A PR
# changing only one must select frontend CI, rather than only acceptance smoke.
for ui_input in \
  tests/acceptance/ui-gates.config.ts \
  tests/acceptance/specs/uiHost.ts \
  tests/acceptance/specs/desktop-ui.spec.ts \
  tests/acceptance/specs/admin-ui.spec.ts \
  tests/acceptance/specs/invite-ui.spec.ts \
  tests/acceptance/fixtures/uiGates.bundle.mjs \
  tests/acceptance/fixtures/desktopUi.js \
  tests/acceptance/fixtures/adminUi.js \
  tests/acceptance/fixtures/inviteUi.js \
  tests/acceptance/specs/two-factor-ui.spec.ts \
  tests/acceptance/fixtures/twoFactorUi.js \
  tests/acceptance/fixtures/twoFactorOpaqueUi.js \
  tests/acceptance/specs/pim-recurrence.spec.ts \
  tests/acceptance/fixtures/calendarCorpus.js \
  tests/acceptance/fixtures/taskEditor.bundle.mjs \
  tests/acceptance/web-engine.config.ts \
  tests/acceptance/specs/web-engine.spec.ts \
  tests/acceptance/fixtures/webEngine.bundle.mjs \
  tests/acceptance/fixtures/webEngine.html \
  tests/acceptance/fixtures/webEngine.ts \
  tests/acceptance/fixtures/webEnginePim.ts \
  tests/acceptance/fixtures/webEngineTabs.ts \
  tests/acceptance/fixtures/webEngineWorker.ts \
  tests/acceptance/fixtures/opfsHelper.ts; do
  assert_case "frontend UI input: $ui_input" "$web" "$ui_input"
done

acceptance_only=$(printf '%s\n' \
  'rust=false' \
  'frontend=false' \
  'mobile=false' \
  'android=false' \
  'ios=false' \
  'server=true' \
  'infrastructure=false' \
  'wasm=false' \
  'web_engine=false')
assert_case "unrelated acceptance spec" "$acceptance_only" tests/acceptance/specs/smoke.spec.ts
assert_case "unrelated acceptance fixture" "$acceptance_only" tests/acceptance/fixtures/taskEditor.js

# The web sync suites (`bun run --cwd tests/acceptance web`) and their inputs.
web_suites=${acceptance_only/web_engine=false/web_engine=true}
for web_suite_input in \
  tests/acceptance/specs/web-sync.spec.ts \
  tests/acceptance/specs/browser-durability.spec.ts \
  tests/acceptance/support/apiProxy.ts \
  tests/acceptance/fixtures/browserDurability.js \
  tests/acceptance/fixtures/browserDurability.bundle.mjs; do
  assert_case "web sync suite input: $web_suite_input" "$web_suites" "$web_suite_input"
done

# `bun run --cwd tests/acceptance check` runs in server-image (and frontend):
# every file it type-checks must select server, or a type error goes unchecked.
for typed_input in \
  tests/acceptance/tsconfig.json \
  tests/acceptance/package.json \
  tests/acceptance/playwright.config.ts \
  tests/acceptance/ui-gates.config.ts \
  tests/acceptance/web-engine.config.ts \
  tests/acceptance/specs/helpers.ts \
  tests/acceptance/specs/smoke.spec.ts \
  tests/acceptance/specs/web-sync.spec.ts \
  tests/acceptance/support/apiProxy.ts; do
  if ! bash "$detector" -- "$typed_input" | grep -qx 'server=true'; then
    echo "case failed: type-checked acceptance input selects no server: $typed_input" >&2
    exit 1
  fi
done
assert_case "shared mobile Dart" "$mobile_shared" apps/kamori-mobile/lib/main.dart
assert_case "mobile integration test" "$mobile_shared" apps/kamori-mobile/integration_test/crypto_vectors_test.dart
assert_case "mobile integration driver" "$mobile_shared" apps/kamori-mobile/test_driver/integration_test.dart
assert_case "crypto vector fixtures generator" "$mobile_shared" scripts/gen-vector-fixtures.mjs
assert_case "iOS platform" "$ios_only" apps/kamori-mobile/ios/Runner/Info.plist
assert_case "cloud server" "$cloud" apps/cloud-server/src/main.rs
assert_case "host configuration" "$host_config" deploy/host-config/kamori-install-host-config
assert_case "CI definition" "$all" .github/workflows/ci.yml

actual_all=$(bash "$detector" --all)
if [[ "$actual_all" != "$all" ]]; then
  echo "case failed: explicit full run" >&2
  diff -u <(printf '%s\n' "$all") <(printf '%s\n' "$actual_all") >&2 || true
  exit 1
fi

# Shared authored corpus is consumed by Rust, web and Flutter unit tests only.
corpus=$(printf '%s\n' \
  'rust=true' \
  'frontend=true' \
  'mobile=true' \
  'android=false' \
  'ios=false' \
  'server=false' \
  'infrastructure=false' \
  'wasm=false' \
  'web_engine=false')
for corpus_input in tests/fixtures/pim/zoned-exceptions.ics tests/fixtures/pim/custom-contact.vcf tests/fixtures/pim/corpus.json; do
  assert_case "shared PIM corpus: $corpus_input" "$corpus" "$corpus_input"
done

# Browser crypto artifacts depend on the Rust graph and generator inputs.
crypto_shared=$(printf '%s\n' \
  'rust=true' \
  'frontend=true' \
  'mobile=false' \
  'android=true' \
  'ios=true' \
  'server=true' \
  'infrastructure=false' \
  'wasm=true' \
  'web_engine=false')
for crypto_input in Cargo.toml rust-toolchain.toml; do
  assert_case "browser WASM input: $crypto_input" "$crypto_shared" "$crypto_input"
done
assert_case "browser WASM input: Cargo.lock" "${crypto_shared/web_engine=false/web_engine=true}" Cargo.lock

# The core feeds the FRB bindings (mobile drift check) and the web sync suites.
core=${crypto_shared/mobile=false/mobile=true}
core=${core/web_engine=false/web_engine=true}
for core_input in packages/crypto-core-lib/src/recovery.rs packages/crypto-core-lib/build.rs packages/crypto-core-lib/src/frb_api/invites.rs; do
  assert_case "core input: $core_input" "$core" "$core_input"
done
assert_case "FRB configuration" "$mobile_shared" flutter_rust_bridge.yaml
assert_case "browser WASM generator" "${web/wasm=false/wasm=true}" scripts/web-crypto-wasm.mjs
assert_case "browser WASM generator tests" "$web" scripts/web-crypto-wasm.test.mjs
member_manifest=${cloud/frontend=false/frontend=true}
member_manifest=${member_manifest/wasm=false/wasm=true}
assert_case "cloud manifest also affects WASM graph" "$member_manifest" apps/cloud-server/Cargo.toml
assert_case "Cargo configuration" "$crypto_shared" .cargo/config.toml
assert_case "desktop workspace manifest" "$member_manifest" apps/kamori-desktop/src-tauri/Cargo.toml

# The CI wasm job rebuilds both modules in the pinned image when an input of
# the build, a core package, the builder image or a committed module changes.
assert_case "committed WASM module" "${web_app/wasm=false/wasm=true}" apps/web-frontend/src/lib/wasm/kamori-engine/kamori_engine_bg.wasm
package_change='rust=true
frontend=true
mobile=true
android=true
ios=true
server=true
infrastructure=false
wasm=true
web_engine=true'
assert_case "pim package" "$package_change" packages/kamori-pim/src/lib.rs
assert_case "crypto package" "$package_change" packages/kamori-crypto/src/crypto.rs
assert_case "engine package" "$package_change" packages/kamori-engine/src/lib.rs
assert_case "WASM builder image" "${none/wasm=false/wasm=true}" scripts/wasm-builder/Containerfile
