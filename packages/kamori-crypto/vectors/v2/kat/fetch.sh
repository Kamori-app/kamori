#!/bin/sh
# Downloads the known-answer files listed in SOURCES.md, each at a fixed commit, checks their SHA-256 and builds compact.json.
set -e
cd "$(dirname "$0")"
acvp=https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files
for n in ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203 ML-DSA-keyGen-FIPS204 ML-DSA-sigGen-FIPS204 ML-DSA-sigVer-FIPS204; do
  [ -f "$n.json" ] || curl -sfL -o "$n.json" "$acvp/$n/internalProjection.json"
done
[ -f xwing-test-vectors.json ] || curl -sfL -o xwing-test-vectors.json https://raw.githubusercontent.com/dconnolly/draft-connolly-cfrg-xwing-kem/5cb311dc7c7761c2b82d2f4a0037da2c2c7af8f3/spec/test-vectors.json
[ -f hpke-pq-test-vectors.json ] || curl -sfL -o hpke-pq-test-vectors.json https://raw.githubusercontent.com/hpkewg/hpke-pq/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json
[ -f hpke-pq-04-test-vectors.json ] || curl -sfL -o hpke-pq-04-test-vectors.json https://raw.githubusercontent.com/hpkewg/hpke-pq/0eb81b088a12a1ff9b6379cff52cc12f9ffd9021/test-vectors.json
sed -n 's/^| `\([^`]*\.json\)` | http[^|]* | `\([0-9a-f]\{64\}\)` |$/\2  \1/p' SOURCES.md | sha256sum -c -
python3 -I compact.py
