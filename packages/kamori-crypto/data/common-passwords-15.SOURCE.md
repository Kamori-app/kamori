# common-passwords-15.bin

The list of rule 4 of the password threshold (document 1, «Порог стойкости пароля»):
the 10 000 most frequent passwords of at least 15 characters, as the first 6 bytes
of SHA-256, sorted ascending, 60 000 bytes.

- Source: SecLists, `Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt`
  at commit `2c7167351fd21706c6ea1cace7aef56d2b09361e`:
  https://raw.githubusercontent.com/danielmiessler/SecLists/2c7167351fd21706c6ea1cace7aef56d2b09361e/Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt
- License: MIT (SecLists).
- Source SHA-256: `424a3e03a17df0a2bc2b3ca749d81b04e79d59cb7aeec8876a5a3f308d0caf51`
- Taken: 2026-12-17.
- Result SHA-256: `872a2059ac6a348daae5c56442474bf590ca06d9a82f4bcbb73b26bd244d5a16`

Each entry: the password in NFC with ASCII letters lower-cased, SHA-256, first 6 bytes.
Passwords are taken in the order of the list, of at least 15 Unicode scalar values after NFC,
the first 10 000 distinct ones.

Rebuild:

```
curl -fLo xato.txt <source URL above>
node scripts/gen-common-passwords.mjs xato.txt
```
