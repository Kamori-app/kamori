#!/usr/bin/env bash
set -euo pipefail

# Maps changed repository paths to CI areas. Keep dependency fan-out here so
# pull requests, pushes, and local tests use one reviewable source of truth.

output_file=""
run_all=false

while (($# > 0)); do
  case "$1" in
    --output)
      if (($# < 2)); then
        echo "--output requires a path" >&2
        exit 2
      fi
      output_file=$2
      shift 2
      ;;
    --all)
      run_all=true
      shift
      ;;
    --)
      shift
      break
      ;;
    *)
      echo "unknown option: $1" >&2
      exit 2
      ;;
  esac
done

rust=false
frontend=false
mobile=false
android=false
ios=false
server=false
infrastructure=false
wasm=false
web_engine=false

mark_all() {
  rust=true
  frontend=true
  mobile=true
  android=true
  ios=true
  server=true
  infrastructure=true
  wasm=true
  web_engine=true
}

if [[ "$run_all" == "true" ]]; then
  mark_all
else
  for file in "$@"; do
    case "$file" in
      .github/workflows/*|scripts/ci/*)
        mark_all
        ;;
    esac

    case "$file" in
      Cargo.toml|Cargo.lock|rust-toolchain.toml|.cargo/config|.cargo/config.toml|apps/cloud-server/*|packages/*|apps/kamori-desktop/src-tauri/*|scripts/cargo-*.sh)
        rust=true
        ;;
    esac

    case "$file" in
      Cargo.toml|Cargo.lock|rust-toolchain.toml|.cargo/config|.cargo/config.toml|packages/*|apps/*/Cargo.toml|apps/*/*/Cargo.toml|packages/*/Cargo.toml|scripts/web-crypto-wasm.mjs|scripts/web-crypto-wasm.test.mjs|scripts/frontend-server.mjs|scripts/frontend-server.test.mjs|package.json|bun.lock|bunfig.toml|turbo.json|apps/*/package.json|packages/*/package.json|tests/*/package.json|apps/web-frontend/*|apps/admin-frontend/*|apps/kamori-desktop/*)
        frontend=true
        ;;
      tests/acceptance/ui-gates.config.ts|tests/acceptance/specs/uiHost.ts|tests/acceptance/specs/*-ui.spec.ts|tests/acceptance/fixtures/uiGates.bundle.mjs|tests/acceptance/fixtures/*Ui.js|tests/acceptance/specs/pim-recurrence.spec.ts|tests/acceptance/fixtures/calendarCorpus.js|tests/acceptance/fixtures/taskEditor.bundle.mjs|tests/acceptance/web-engine.config.ts|tests/acceptance/specs/web-engine.spec.ts|tests/acceptance/fixtures/webEngine*|tests/acceptance/fixtures/opfsHelper.ts)
        # Default frontend package tests and the web engine stand consume these
        # shared UI inputs. The acceptance PR smoke subset alone does not
        # execute these gates.
        frontend=true
        ;;
    esac

    case "$file" in
      apps/kamori-mobile/lib/*|apps/kamori-mobile/test/*|apps/kamori-mobile/integration_test/*|apps/kamori-mobile/test_driver/*|scripts/gen-vector-fixtures.mjs|apps/kamori-mobile/pubspec.yaml|apps/kamori-mobile/pubspec.lock|apps/kamori-mobile/analysis_options.yaml)
        mobile=true
        android=true
        ios=true
        ;;
      apps/kamori-mobile/rust_builder/*|packages/*|flutter_rust_bridge.yaml|Cargo.toml|Cargo.lock|rust-toolchain.toml|.cargo/config|.cargo/config.toml)
        android=true
        ios=true
        ;;
      apps/kamori-mobile/android/*)
        android=true
        ;;
      apps/kamori-mobile/ios/*)
        ios=true
        ;;
    esac

    case "$file" in
      apps/*/Cargo.toml|apps/*/*/Cargo.toml|packages/*/Cargo.toml|scripts/web-crypto-wasm.mjs|scripts/web-crypto-wasm.test.mjs|scripts/frontend-server.mjs|scripts/frontend-server.test.mjs|package.json|bun.lock|bunfig.toml|apps/*/package.json|packages/*/package.json|tests/*/package.json|Cargo.toml|Cargo.lock|rust-toolchain.toml|.cargo/config|.cargo/config.toml|apps/cloud-server/*|apps/web-frontend/*|apps/admin-frontend/*|packages/*|deploy/cloud-server/*|deploy/edge/*|tests/acceptance/*|scripts/acceptance.sh)
        server=true
        ;;
    esac

    case "$file" in
      tests/fixtures/pim/*)
        # Test-only shared corpus: no native or container rebuild is required.
        rust=true
        frontend=true
        mobile=true
        ;;
    esac

    case "$file" in
      Cargo.toml|Cargo.lock|rust-toolchain.toml|.cargo/config|.cargo/config.toml|apps/*/Cargo.toml|apps/*/*/Cargo.toml|packages/*|scripts/web-crypto-wasm.mjs|scripts/wasm-builder/*|apps/web-frontend/src/lib/wasm/*)
        # Inputs of both WASM modules (every workspace manifest, the core and
        # its build script, the generator and the builder image) and the
        # committed modules themselves: the CI wasm job rebuilds and compares.
        wasm=true
        ;;
    esac

    case "$file" in
      packages/*|flutter_rust_bridge.yaml)
        # The FRB bindings are generated from the core: mobile-checks
        # regenerates them and fails on drift from the committed files.
        mobile=true
        ;;
    esac

    case "$file" in
      apps/web-frontend/*|packages/*|Cargo.lock|tests/acceptance/specs/web-sync.spec.ts|tests/acceptance/specs/browser-durability.spec.ts|tests/acceptance/support/*|tests/acceptance/fixtures/browserDurability*)
        # The web sync suites of the acceptance stack (`scripts/acceptance.sh
        # web`, pull requests only). They run in server-image, which runs only
        # when server=true: every change under packages/* marks server, so
        # no package is left out.
        web_engine=true
        ;;
    esac

    case "$file" in
      infra/*|deploy/*)
        infrastructure=true
        ;;
    esac
  done
fi

result=$(printf '%s\n' \
  "rust=$rust" \
  "frontend=$frontend" \
  "mobile=$mobile" \
  "android=$android" \
  "ios=$ios" \
  "server=$server" \
  "infrastructure=$infrastructure" \
  "wasm=$wasm" \
  "web_engine=$web_engine")

printf '%s\n' "$result"
if [[ -n "$output_file" ]]; then
  printf '%s\n' "$result" >> "$output_file"
fi
