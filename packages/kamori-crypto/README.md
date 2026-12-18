# kamori-crypto

Cryptography and protocol primitives of the Kamori core. It has no async
runtime, no SQLite and no HTTP client, so the server can depend on it alone.

- `CryptoEngine`: X25519 key exchange, AES-256-GCM / XChaCha20-Poly1305
  payload encryption, group key wrapping.
- `operation_envelope`: canonical signatures and authenticated encryption of
  the operation log.
- `account_keys`: wrapping of the account master key with the OPAQUE export
  key.
- `secret_vault`: encryption of account-local secrets and opaque metadata.
- `recovery`: the master key as a 24-word BIP-39 recovery phrase.
- `space_metadata`: the plaintext metadata of a space as the protocol sends it.
- `read_bounds`, `rotation_bounds`: limits the clients and the server share.

```bash
cargo test -p kamori-crypto
```
