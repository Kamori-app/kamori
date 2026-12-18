# kamori-pim

Versioned PIM operations of Kamori (calendars, tasks, contacts) and their
lossless iCalendar/vCard materialization. It does not depend on the rest of
the core. `tests/pim_corpus.rs` runs the shared corpus in
`tests/fixtures/pim` at the repository root (not under this crate).

```bash
cargo test -p kamori-pim
```
