#!/usr/bin/env bash
set -euo pipefail

# Every exception needs a dated review in docs/security/dependency-exceptions.md.
exec cargo audit --deny warnings \
  --ignore RUSTSEC-2026-0387 \
  --ignore RUSTSEC-2026-0542 \
  --ignore RUSTSEC-2026-0543 \
  --ignore RUSTSEC-2026-0555 \
  --ignore RUSTSEC-2026-0620
