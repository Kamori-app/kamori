# Known-answer test sources

Downloaded 2026-12-17, each by the commit it was read at, so a later upstream
change cannot alter the evidence. The source files are not committed (see `.gitignore`);
`./fetch.sh` downloads them, checks the SHA-256 below and builds `compact.json`
with `python3 -I compact.py`. `tests/kat_v2.rs` runs `compact.json` against the
crates `kamori-crypto` uses, after checking `compact.json`'s SHA-256 against the
last row below. It keeps
ML-KEM-768, ML-DSA-65 (pure external interface with context, and internal
interface; no pre-hash, no external mu), the three X-Wing vectors and the HPKE
cases of drafts -05 and -04 for kem 0x647A (X-Wing) / kdf 1 (HKDF-SHA256) / aead 3 (ChaCha20-Poly1305).

| File | Source | SHA-256 |
|---|---|---|
| `ML-DSA-keyGen-FIPS204.json` | https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` |
| `ML-DSA-sigGen-FIPS204.json` | https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json | `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6` |
| `ML-DSA-sigVer-FIPS204.json` | https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |
| `ML-KEM-encapDecap-FIPS203.json` | https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |
| `ML-KEM-keyGen-FIPS203.json` | https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `hpke-pq-test-vectors.json` | https://raw.githubusercontent.com/hpkewg/hpke-pq/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json (tag draft-ietf-hpke-pq-05) | `35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c` |
| `hpke-pq-04-test-vectors.json` | https://raw.githubusercontent.com/hpkewg/hpke-pq/0eb81b088a12a1ff9b6379cff52cc12f9ffd9021/test-vectors.json (tag draft-ietf-hpke-pq-04) | `ba1f90672903e0df25610a1eef84b5f157e44d34849c0a72a2f9b164f3213888` |
| `xwing-test-vectors.json` | https://raw.githubusercontent.com/dconnolly/draft-connolly-cfrg-xwing-kem/5cb311dc7c7761c2b82d2f4a0037da2c2c7af8f3/spec/test-vectors.json | `409efe197550b22985b4a0419418a0c5f2c2b193426c55bd998399ec8d3e614d` |
| `compact.json` | derived | `d183340e5e5e7398390abcb1a3138e1099305dee18be145471868a5ff18258d5` |

HPKE-PQ draft: the X-Wing case of draft-ietf-hpke-pq-04 (tag commit 0eb81b088a)
and of -05 (6433c8fce0) differ only in their random inputs (`ikmE`, `ikmR`) and
the values derived from them; `hpke` 0.15.2 passes both (key derivation incl.
`skRm`, receiver, exporter and sender with fixed `ikmE`), with `XWing` and with
`XWingRejectNonContrib`, so its bytes are those of -04 and -05. Draft -03 has an
X-Wing case with HKDF-SHA256 only for AES-128-GCM, not for ChaCha20-Poly1305;
compatibility with -03 was not checked.
