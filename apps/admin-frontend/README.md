# Kamori Operator Console

This is a separately built operator application for `admin.kamori.oddbench.org`. It does
not reuse consumer identities or sessions and cannot read encrypted content,
content keys, or impersonate users.

## Local development

```bash
bun --filter admin-frontend dev
```

Set `VITE_KAMORI_API_BASE_URL` to the cloud API origin. The cloud server must
set `KAMORI_ADMIN_WEBAUTHN_RP_ORIGIN` to the exact console origin.

## First operator

After migrations, run this only inside the cloud container on a trusted app
host:

```bash
cloud-server admin-bootstrap <username>
```

The command prints a 15-minute one-time enrollment token and a TOTP secret.
Store TOTP in a separate authenticator, open the console, expand first-time
enrollment, and register a passkey. Never put bootstrap output in shell history,
CI logs, tickets, or chat. The browser presents the available authenticators and
the operator chooses between a password manager, a platform passkey, a physical
security key, or another WebAuthn provider. Kamori does not request vendor
attestation or force an authenticator attachment; WebAuthn user verification is
still required.

After first sign-in, a second passkey from an independent authenticator or
provider is recommended for recovery, but it is optional and does not block
opening registration. A second credential in the same synchronized vault does
not protect against losing access to that vault. The console allows existing
passkeys to be renamed; names are unique per operator and every rename is
audited. The final passkey cannot be removed because doing so would lock the
operator out.

The server checks the passkey first and names a refused code only after it.
Without a valid passkey the answer is always the same, also for a username that
does not exist: the browser is then asked for a passkey nobody has, and the
console suggests checking the username. Five wrong codes block the passkey for
15 minutes; another passkey of the operator still works.

Every mutation requires another passkey assertion, current TOTP, a reason,
and exact typed confirmation. A code works once, so a change right after the
sign-in or another change needs the next one. Operator session and reauthentication tokens are
memory-only. TOTP seeds are encrypted at rest with the independent
`KAMORI_ADMIN_TOTP_KEK`; losing that deployment secret locks operator TOTP
authentication.

The audit log shows the last 200 events to every operator. An enrollment, a
sign-in and a reauthentication have the IP address and the user agent, a change
made in the console has the IP address. Both are erased 90 days after the event; the entry
stays. The only failure in the log is `operator_code_refused`: the passkey was
right and the code was not, so unless the operator mistyped it, the passkey may
be stolen. It has the id of the passkey, the IP address and the user agent, and
an operator gets at most ten such entries a day. Other failed sign-ins are only counted in the
server's `/metrics`.
