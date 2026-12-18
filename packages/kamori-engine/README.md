# kamori-engine

The Kamori sync engine (`kamori_engine`): the SQLCipher local cache, the
durable outbox, cloud sync over MessagePack, and the space catalog that the
desktop and the phone share (`catalog`). Native and browser code is chosen by
`target_arch`; the web engine worker runs it as WASM.

Features:
- `dav`: the desktop's local CalDAV/CardDAV bridge (`src/dav/`). Mobile and web
  builds leave it off.
- `test-support`: test helpers for `crypto-core-lib`'s binding tests. Only a
  dev-dependency enables it.

```bash
cargo test -p kamori-engine --features dav   # with the DAV bridge and tests/dav_conformance.rs
cargo test -p kamori-engine                  # without DAV, as mobile and web build it
```

The banned calls in `packages/clippy.toml` apply here: use `rt::now_unix_ms`,
`rt::spawn_blocking`, `rt::sleep` and `sqlite::open_connection`.
