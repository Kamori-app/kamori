# cloud-server

Axum backend for Kamori zero-knowledge sync and sharing.

## What This Service Does

`cloud-server` is the remote API used by desktop, mobile, and web clients.
It stores encrypted data and protocol metadata, but does not decrypt user payloads.

Main responsibilities:
- OPAQUE sign-up/sign-in protocol endpoints.
- TOTP setup/status/disable endpoints for enrolled users.
- One-time TOTP backup-code regeneration and 24-word data-kit account recovery endpoints.
- Optional passkey (WebAuthn) login and management endpoints.
- Access/refresh session lifecycle endpoints (refresh, logout, revoke).
- Space-scoped encrypted blob storage with integrity and hard quota admission.
- Signed idempotent operation-log append/read endpoints for sync.
- Invite-code creation/redeem endpoints for security-space sharing.
- Workspace primitives (personal/team workspaces and member listing).
- Explicit workspace/security-space ownership transfer with recipient acceptance.
- Isolated security-key + TOTP operator control plane with audited mutations.

## Architecture

High-level components:
- HTTP layer: bootstrap/router wiring in [`src/app`](./src/app), feature routers/handlers in [`src/features`](./src/features).
- Auth/session layer: OPAQUE + JWT + optional TOTP and passkey helpers.
- State store: Valkey/Redis-backed short-lived protocol/session state.
- Persistence: PostgreSQL via `sqlx`, schema in [`migrations`](./migrations).
- Transport format: MessagePack (`application/msgpack`) for active API payloads.

Current auth storage model:
- `users` stores identity and OPAQUE profile metadata.
- `workspaces` and `workspace_members` store workspace ownership and membership roles.
- `account_recovery_codes` stores only SHA-256 hashes of one-time TOTP backup
  codes (`code_hash`, `used_at`); despite the legacy table name, these are not
  the 24-word data recovery kit.
- `user_passkeys` stores WebAuthn credentials (`credential_id`, serialized passkey data, and `encrypted_name`).
- `security_spaces` and `security_space_members` define the crypto and authorization boundary.
- `security_space_invites` stores hash-only invite records (no plaintext invite code).
- `refresh_tokens` stores refresh-session records (`token_hash`, `expires_at`, `revoked_at`, `replaced_by_token_id`). A live session also has the client IP address and user agent of its last sign-in or renewal, for `GET /auth/sessions`; renewing or ending the session erases them, and the cleanup erases them from expired sessions and from any ended session that still has them.
- `operation_log` stores signed encrypted envelopes and server-assigned per-space cursors.
- `space_blobs` and `blob_egress_reservations` enforce storage and download budgets.

## API Surface (Current)

Core routes:
- `GET /health`
- `GET /metrics` (requires the operational metrics bearer token)
- `POST /auth/signup/start`
- `POST /auth/signup/finish`
- `POST /auth/password/change/start`
- `POST /auth/password/change/finish`
- `POST /auth/account-recovery/start`
- `POST /auth/account-recovery/finish`
- `POST /auth/signin/start`
- `POST /auth/signin/finish`
- `POST /auth/signin/totp`
- `POST /auth/reauth/start`
- `POST /auth/reauth/finish`
- `POST /auth/refresh`
- `POST /auth/csrf`
- `POST /auth/logout`
- `POST /auth/device-authorization/start`
- `POST /auth/device-authorization/inspect`
- `POST /auth/device-authorization/approve`
- `POST /auth/device-authorization/token`
- `POST /auth/revoke`
- `GET /auth/sessions`
- `POST /auth/totp/status`
- `POST /auth/totp/setup/start`
- `POST /auth/totp/setup/finish`
- `POST /auth/totp/disable`
- `POST /auth/account-recovery/codes/regenerate`
- `POST /auth/passkey/add/start`
- `POST /auth/passkey/add/finish`
- `GET /auth/passkeys`
- `POST /auth/passkey/update`
- `POST /auth/passkey/delete`
- `POST /auth/passkey/login/start`
- `POST /auth/passkey/login/finish`
- `POST /devices`
- `GET /devices`
- `POST /devices/{device_id}/revoke`
- `GET /users/me/deletion-status`
- `POST /users/me/delete`
- `GET /users/me/consents`
- `POST /users/me/consents`
- `POST /spaces`
- `GET /spaces` and `GET /spaces/trash` (each space carries the caller's
  device key packages of its current key epoch only; older epochs stay in
  the database until stage 4 pruning)
- `DELETE /spaces/{space_id}`
- `POST /spaces/{space_id}/restore`
- `GET /spaces/{space_id}/members`
- `GET /spaces/{space_id}/devices`
- `GET /spaces/recovery-key-packages`
- `POST /spaces/{space_id}/device-key-packages` (a device key package is at
  most 8 KiB here, in `POST /spaces`, in rotations and in invites; larger is
  400 `invalid_request`)
- `POST /spaces/{space_id}/recovery-key-package`
- `POST /spaces/{space_id}/rotate-key`
- `POST /spaces/{space_id}/members/{user_id}/revoke`
- `POST /spaces/{space_id}/blobs`
- `GET /spaces/{space_id}/blobs/{blob_id}`
- `POST /operations`
- `GET /operations?space_id=...&since=...`
- `POST /invite-codes`
- `POST /invite-codes/redeem`
- `POST /workspaces`
- `POST /workspaces/list`
- `POST /workspaces/members`
- `POST /workspaces/members/role`
- `POST /workspaces/members/revoke`
- `POST /ownership-transfers`
- `GET /ownership-transfers/incoming`
- `GET /ownership-transfers/outgoing`
- `POST /ownership-transfers/{transfer_id}/accept`
- `DELETE /ownership-transfers/{transfer_id}`

Operator routes use a separate identity/session namespace under `/admin-api`:
- bootstrap enrollment, security-key + TOTP login, reauthentication, and logout.
  The passkey is checked before the code. Without a valid passkey every refusal
  is the same, and a login starts for any name: one that is no operator's gets
  decoy passkeys. A code works once; a passkey, or an enrollment token, has five
  attempts at a code in 15 minutes, then 429 (`docs/CAVEATS.md`, C64);
- aggregate dashboard and job heartbeats;
- versioned runtime quota/registration settings;
- account suspension and the operator audit: the server only adds entries, and
  after 90 days erases the IP address and user agent of each. The only failed
  login in it is `operator_code_refused`, a right passkey with a refused code,
  at most ten a day per operator;
- enrollment of additional directly attested roaming security keys.

The operator API has no content, key-recovery, or impersonation route.

Direct member-id invites are intentionally removed. Sharing is invite-code-only.

Workspace primitives contract:
- `POST /workspaces` (authenticated): creates a team workspace with caller as `owner`.
- `POST /workspaces/list` (authenticated): lists active workspaces for caller.
- `POST /workspaces/members` (authenticated): lists active members for a workspace (caller must be an active member).
- `POST /workspaces/members/role` (authenticated): updates non-owner roles with management rules (`owner/admin` only); ownership moves only through an accepted transfer.
- `POST /workspaces/members/revoke` (authenticated): revokes target member (`owner/admin` only, owner protected).
- On signup, server provisions a personal workspace (`kind=personal`) for the new user.

Operation-log contract:
- clients append signed, encrypted, idempotent envelopes to a security space;
- the server assigns monotonic `space_seq`; this cursor is transport order, not CRDT causality;
- caller device, space membership, role, key epoch, signature, and payload limits are validated.

Invite-code contract:
- client sends `invite_code_hash` (domain-separated SHA-256, 32 bytes), not plaintext code;
- only the space owner may create an invite;
- the client first commits an idempotent current-state key rotation and binds
  the invite to its `rotation_id`;
- server stores the hash, encrypted key package, role, optional encrypted note,
  TTL metadata, and a canonical request hash for exact retry handling;
- TTL is validated server-side (`15..10080` minutes);
- redeem adds one active security-space membership without broadening access to
  other spaces, and returns distinct membership-history and current-state sync
  boundaries. New members receive current state rather than old epoch keys.

Key-rotation contract:
- the owner supplies a stable `rotation_id`, expected/new epoch, and exact
  `base_space_seq`;
- the request must cover every remaining active device, every remaining
  member recovery identity, and every known stream with either a signed
  snapshot-v2 envelope or an explicit quarantined-stream id;
- PostgreSQL validates the unchanged base cursor and commits packages,
  metadata, snapshots, optional member revocation, and the epoch atomically;
- an exact request retry returns the committed epoch; a changed or stale retry
  conflicts.
- rotation/revocation request bodies are capped at 32 MiB (413
  `payload_too_large`); decoded snapshot ciphertext is capped at 25 MiB in
  aggregate and at 10,000 snapshots: past either, 400 `rotation_too_large`,
  never `invalid_request`, so a client does not take it for a conflict. The
  bounds are shared with the clients (`kamori_crypto::rotation_bounds`),
  which check them before they send: a removal past them goes without
  snapshots at once, an invite is refused.

Passkey login contract:
- User passkey enrollment requires a discoverable credential; `POST /auth/passkey/login/start` starts username-less discoverable authentication and returns `flow_id`.
- `POST /auth/passkey/login/finish` accepts `flow_id` + `credential`.

Passkey management contract:
- `POST /auth/passkey/add/start` starts authenticated passkey registration and returns `flow_id`.
- `POST /auth/passkey/add/finish` completes registration and stores `encrypted_name` (client-encrypted label bytes).
- `GET /auth/passkeys` lists user passkeys (`id`, `credential_id`, `encrypted_name`).
- `POST /auth/passkey/update` updates `encrypted_name` for a passkey id.
- `POST /auth/passkey/delete` deletes a passkey by id.

Auth policy:
- account registration is OPAQUE-only (`/auth/signup/*`).
- password change is OPAQUE-only (`/auth/password/change/*`) and requires authenticated access token.
- password change finish revokes all refresh sessions for the user.

TOTP management contract:
- `POST /auth/totp/status` (authenticated) returns:
  - `available`: whether TOTP feature is enabled in server config,
  - `enabled`: whether current user has TOTP enrolled.
  - `recovery_codes_remaining`: number of unused one-time TOTP backup codes.
- `POST /auth/totp/setup/start` (authenticated):
  - requires `KAMORI_ENABLE_TOTP=true`,
  - consumes a one-time `security_settings` reauthentication proof,
  - rejects when TOTP already enabled for the user,
  - returns a one-time `flow_id`, `manual_entry_key`, and `otpauth_uri`.
  - server does not return QR image payload (`qr_svg`); clients render QR locally from `otpauth_uri`.
- `POST /auth/totp/setup/finish` (authenticated):
  - requires the one-time `flow_id` + current TOTP `code`,
  - retrieves the pending secret from server-side short-lived state and consumes it,
  - verifies code with RFC6238 (HMAC-SHA1, 6 digits, 30s step),
  - stores secret to `users.totp_secret` only after successful verification,
  - generates 8 one-time TOTP backup codes and returns them once.
- `POST /auth/totp/disable` (authenticated):
  - idempotent when already disabled,
  - consumes a one-time `security_settings` reauthentication proof, which already
    stands for the password and a TOTP or backup code, and asks for no other code.
- Password signin finish (`POST /auth/signin/finish`) supports `totp_code` only when TOTP is enabled.

Two-factor code contract (`signin/finish`, `signin/totp`, `reauth/finish`; always
after the password was verified):
- A TOTP code works once: a sign-in or a reauthentication uses it up. Used codes
  are remembered in Valkey for two minutes, longer than a code is valid.
- An account has ten attempts an hour for the two sign-in endpoints and ten for
  the reauthentication, counted in Valkey from the first of them.
  Someone who knows only the password blocks only the sign-in: in an open session
  the owner still changes the password with an ordinary code. An accepted code
  starts its own count over, and both start over with whatever raises
  `users.auth_generation`: a new password, an account recovery, a new TOTP secret.
- A backup code also works while the codes are blocked. It is limited by the
  per-minute limits of these endpoints only.
- Each refusal has its own code and its own status, for clients that see only
  the status; none is a 401, which clients take for an expired session:
  - 403 `two_factor_code_wrong`,
  - 409 `two_factor_code_used`,
  - 423 `two_factor_code_blocked`, with `Retry-After` in seconds.

Account recovery contract:
- `POST /auth/account-recovery/codes/regenerate` (authenticated):
  - consumes a one-time `recovery_settings` reauthentication proof,
  - revokes all previous unused TOTP backup codes,
  - generates and returns a new set of 8 one-time TOTP backup codes.
- `POST /auth/account-recovery/start` (unauthenticated):
  - requires `username`, the domain-separated verifier derived locally from
    the 24-word data recovery kit, and an OPAQUE registration start request for
    the new password,
  - compares only the stored verifier hash and never receives the words,
  - returns `opaque_server_message` + short-lived `recovery_token`.
- `POST /auth/account-recovery/finish` (unauthenticated):
  - consumes `recovery_token` exactly once and accepts the OPAQUE finish plus
    a newly client-wrapped account master key,
  - updates user password file (`users.opaque_record`),
  - disables TOTP (`users.totp_secret = NULL`),
  - revokes all refresh sessions, passkeys, devices, and old device packages,
  - returns the caller's current HPKE recovery space-key packages for local
    decryption.

Token model (current):
- Access token (`access_token`) is a JWT for authenticated requests.
  - Access JWT embeds `username` claim (in addition to `sub`/`kind`) so auth services can avoid repeated `SELECT username` in hot paths.
  - Authenticated request context is modeled as `principal` (`user_id + username`) extracted from access JWT.
  - Missing/blank `username` claim is treated as invalid token (`401`).
- `AccountRecovery` JWTs also include `username`; account-recovery finish requires this claim.
- When TOTP is enabled and no code is supplied with the OPAQUE finish, the
  server returns a random, one-time five-minute continuation. It is stored only
  as a SHA-256-derived Valkey key, allows at most five attempts, and completes
  TOTP without repeating the password exchange. It is not a JWT or an access
  token.
- Refresh token is opaque random bytes (URL-safe base64); server stores only `sha256(refresh_token)` as `token_hash`.
- Refresh transport is selected via `X-Kamori-Refresh-Transport` header:
  - `body` (default): refresh token is returned/accepted in MessagePack body.
  - `cookie`: refresh token is stored/read via HTTP-only cookie; body omits refresh token.
- Cookie mode CSRF protection (web-only):
  - server sets host-only, `HttpOnly` refresh and CSRF cookies (`__Host-*` by
    default); no parent-domain cookie is required,
  - successful password/passkey login returns the CSRF token in the
    CORS-protected response as well as setting its cookie,
  - `POST /auth/csrf` restores the in-memory token after reload only when a
    valid refresh cookie and allowed `Origin`/`Referer` are present,
  - `POST /auth/refresh` and `POST /auth/logout` require `X-Kamori-Csrf-Token` header matching CSRF cookie,
  - every successful cookie refresh rotates both the refresh and CSRF cookies;
    the response returns the next CSRF value to the allowed web origin.
  - cookie-mode `POST /auth/refresh` and `POST /auth/logout` also validate request `Origin` (or `Referer`) against the separate exact-origin allowlist `KAMORI_WEB_COOKIE_ORIGINS`.
- On successful password/passkey login server returns `access_token` and sets/returns refresh according to transport mode.
- `POST /auth/refresh` rotates refresh token in one transaction (one-time use):
  - old token gets `revoked_at=now` and `replaced_by_token_id=<new_id>`;
  - new refresh token row is created and returned/set with a new access token.
- Refresh responses include the authoritative username so restored browser and
  desktop sessions do not trust stale local identity labels.
- A random, client-persisted `rotation_request_id` makes an exact network retry
  return the same replacement while that replacement remains active. A retry
  with a different id is treated as token reuse, revokes every refresh session
  for the account, records a security event, and returns unauthorized.
- Invalid or expired refresh tokens return unauthorized.
- `POST /auth/logout` revokes current refresh session (idempotent) and clears refresh cookie in cookie mode.
- `POST /auth/revoke` revokes another refresh session by `refresh_token_id` for same owner (idempotent).
- Client contract: refresh tokens must be stored in platform secure storage (Keychain/Keystore/secure enclave equivalent), not plaintext local storage.

## Runtime Configuration

Required for production:
- `KAMORI_JWT_SECRET` (must be non-empty and not placeholder `change-me`).
- `KAMORI_OPAQUE_SERVER_SETUP_FILE` (persistent standard-base64 setup generated
  once with `cloud-server opaque-setup generate`).
- `KAMORI_REFRESH_ROTATION_KEY_FILE` (persistent standard-base64 32-byte key).

Important settings:
- `KAMORI_DATABASE_URL` (Postgres URL)
- `KAMORI_DATABASE_MAX_CONNECTIONS`
- `KAMORI_BIND_ADDR` (default `127.0.0.1:8080`)
- `KAMORI_VALKEY_URL`
- `KAMORI_VALKEY_KEY_PREFIX`
- `KAMORI_VALKEY_TTL_SECONDS`
- `KAMORI_SHUTDOWN_GRACE_SECONDS` (default `20`, allowed `1` to `120`; how long
  a node that got SIGTERM or Ctrl-C waits for requests in flight. At once it
  answers `/health/ready` with 503 `{"status":"draining"}` and stops accepting
  connections. Keep the container's `stop_grace_period` above this value: the
  compose file uses `30s` for the default.)
- `KAMORI_TRUSTED_PROXY_CIDRS` (comma-separated proxy source CIDRs; forwarding
  headers are ignored for every other peer)
- `KAMORI_REGISTRATION_ENABLED` (default `false`)
- `KAMORI_BETA_ACCOUNT_LIMIT` (default `1000`)
- `KAMORI_MAX_OPERATION_BYTES` (default `1048576`, at most `1048576`: the
  append route's body limit is built for it, 1 MiB plus 64 KiB of envelope;
  a larger value stops the server at start)
- `KAMORI_MAX_OPERATION_PAGE_BYTES` (default `8388608`; a page is bounded by
  both this encoded-byte budget and the item limit)
- `KAMORI_SPACE_OPERATION_STORAGE_BYTES` (default `250000000`)
- `KAMORI_ACCOUNT_OPERATION_STORAGE_BYTES` (default `1000000000`)
  These are hard limits: an append that would pass one gets 429
  `quota_exceeded`. The soft limit is 90 % of each, rounded down. Append and
  list responses and space summaries carry `storage` (the space's usage and
  limits, and the owner account's state `ok`/`soft`/`hard`; the account's
  numbers go to the owner only). A key rotation for an invite (no member
  removed) that would take the log past either soft limit gets 429
  `quota_exceeded` and writes nothing. Removing a member is not limited
  below the hard limits; a removal that would take the space or the account
  past its hard limit gets 429 `removal_too_large` and writes nothing if its
  snapshots are charged more than twice the space's log plus 64 KiB, and
  a removal whose snapshots would take the space or the account past twice
  its hard limit gets the same answer. A removal without snapshots, every
  stream of the log named in `quarantined_streams`, is never refused for
  storage, so a member can always be removed; the client repeats a
  `removal_too_large` removal that way. Lowering a storage limit lowers the
  ceiling too: lowering it below half of a space's current usage means
  removals there carry no snapshots until the limit is raised again.
  The operation size limit may not exceed the page limit
  (`KAMORI_MAX_OPERATION_BYTES` <= `KAMORI_MAX_OPERATION_PAGE_BYTES`).
- `KAMORI_MAX_SPACES_PER_ACCOUNT` (default `500`, from `1` to `100000`): the
  most spaces one account may own, those in the trash included until they
  are purged. A create past it gets 429 `space_limit_reached` and writes
  nothing; restoring from the trash is not a create. Accepting an ownership
  transfer at the limit gets the same answer, and the offer stays pending.
- `KAMORI_MAX_CONCURRENT_LARGE_REQUESTS` (default `64` per process)
- `KAMORI_MAX_INFLIGHT_REQUEST_BYTES` (default `134217728` per process,
  counted by declared `Content-Length` in 64 KiB units)
- `KAMORI_MAX_LARGE_REQUESTS_PER_SESSION` (default `2`),
  `KAMORI_MAX_LARGE_REQUESTS_PER_ACCOUNT` (default `8`, all the account's
  sessions together) and `KAMORI_MAX_ACCOUNT_INFLIGHT_REQUEST_BYTES` (default
  `41943040`, 40 MiB: one rotation body and room for appends). Appends, blob
  uploads, key rotations and member removals count against them from
  admission until the request ends; past one of them the request is refused
  before its body with 503 `server_busy` and `Retry-After: 5`, and so is a
  request past one of the process limits above. They must be ordered
  per session <= per account <= `KAMORI_MAX_CONCURRENT_LARGE_REQUESTS`, and
  the account's bytes must hold the largest request body (32 MiB) and not
  exceed `KAMORI_MAX_INFLIGHT_REQUEST_BYTES`.
- `KAMORI_MAX_INFLIGHT_RESPONSE_BYTES` (default `100663296`, 96 MiB per
  process), `KAMORI_MAX_READS_PER_SESSION` (default `4`) and
  `KAMORI_MAX_ACCOUNT_INFLIGHT_RESPONSE_BYTES` (default `41943040`, 40 MiB):
  the response budget of `GET /operations`, `GET /spaces`,
  `GET /spaces/trash`, and of the lists without a count limit:
  `GET /spaces/recovery-key-packages`, `GET /spaces/{id}/members`,
  `GET /spaces/{id}/devices`, `GET /devices`, `GET /auth/passkeys` and
  `GET /ownership-transfers/incoming` and `/outgoing` (`GET /auth/sessions`
  lists at most 100 sessions, each with a user agent of at most 512 bytes).
  `KAMORI_MAX_READS_PER_SESSION` counts only `GET /operations`,
  `GET /spaces` and `GET /spaces/trash`; the other lists are limited by
  bytes only. A read takes a place of its session before its
  query; once the sizes of its rows are known, and before their payloads are
  read, it takes exactly that many bytes of its account's share and of the
  process's budget, in 64 KiB units. Past one of them it is answered 503
  `server_busy` with `Retry-After: 5`. An empty page or list takes nothing,
  and is served even beside its account's over-share response. An account
  that holds no other response bytes may take one response above its share,
  up to the process's budget less the largest single page (one 25 MiB
  rotation snapshot row with its encoding, 401 units): 70.9 MiB at the
  defaults, so that page always fits beside it. A larger response is
  refused. The clients read no more than this cap at the defaults,
  74 383 360 bytes (1 135 units; `kamori_crypto::read_bounds`, tied to the
  server's number by a test): an announced length past it, or a body that
  runs past it, is not read on and counts as the server being unavailable.
  The cap is built into the clients and does not follow this setting: with a
  larger `KAMORI_MAX_INFLIGHT_RESPONSE_BYTES` the server may answer a page or
  list above 70.9 MiB, and every client refuses it, for good, as an
  unavailable server (CAVEATS C54).
  The body is sent in 64 KiB frames and
  the bytes go back when the last frame is taken or the client goes away. A
  reader that takes no frame for `KAMORI_BODY_IDLE_TIMEOUT_SECONDS`, or not
  the whole body within 90 s plus its size at 40 000 bytes per second (at
  most `KAMORI_MAX_BODY_TIMEOUT_SECONDS`; about 318 kbit/s on average for
  the largest row, a 25 MiB rotation snapshot of at most 26 216 024 bytes
  with its encoding), is cut: the body ends with an
  error, never as a short page. The clients wait for a read as long as the
  server gives it (20 s for the headers, then the same body deadline and
  idle time), retry `server_busy` after `Retry-After` (5 to 30 s, plus up to
  2 s at random, three attempts), and halve their page of the log after a cut
  (`docs/CAVEATS.md`, C54). The account's share must hold the largest
  page (one 25 MiB rotation snapshot, or a full
  `KAMORI_MAX_OPERATION_PAGE_BYTES` page, with their encoding) and not
  exceed the process's budget. While a page is built it takes about twice
  its size in memory (its operations, then its encoding), and about its size
  while it is sent.
- `KAMORI_MAX_CONCURRENT_ROTATIONS` (default `2` per process, at most
  `KAMORI_MAX_CONCURRENT_LARGE_REQUESTS`; key rotations and member removals
  being processed. A rotation takes its slot once its body has been read, so
  a slow upload holds only its share of the request budget. One rotation per
  session at a time: a second one of the same session is refused at once. A
  rotation that finds both slots taken waits up to 10 s for one, then gets
  503 `server_busy` and `Retry-After: 5`, after its upload; the client
  repeats the same request. A rotation keeps its slot until its transaction
  and its CPU work end, even after its request timed out or its client went
  away.)
- `KAMORI_BODY_IDLE_TIMEOUT_SECONDS` (default `30`; the longest pause between
  two parts of any request body)
- `KAMORI_SMALL_BODY_TIMEOUT_SECONDS` (default `30`; the whole body of a route
  other than the large ones, and of a request on a large route that declares
  at most 256 KiB)
- `KAMORI_MAX_BODY_TIMEOUT_SECONDS` (default `660`; the ceiling of a large
  route's whole-body deadline, which is 90 s plus `Content-Length` / 125 000
  bytes per second for a body above 256 KiB). The three must be ordered idle <= small <= max. A body
  past its deadline is answered 408 `request_timeout`; a body over a route's
  size limit 413 `payload_too_large`, and a declared `Content-Length` over it
  is refused with 413 before the body is read. So at the defaults the longest
  deadlines are about 358 s for a key rotation (32 MiB route limit), 308 s for
  a blob upload (26 MiB) and 99 s for an append; 660 s is only the ceiling.
  Caddy's `read_body` (12 minutes) must stay above the maximum.
- `KAMORI_IDLE_WRITE_TIMEOUT_SECONDS` (default `30`, from `5` to `300`): a
  connection whose socket takes no byte of a pending write for this long is
  closed. It bounds what a client that stops reading leaves outside the
  response budget: hyper's write buffer (about 408 KiB), one 64 KiB frame
  and the kernel's send buffer of that connection. A client that keeps
  reading, however slowly, is never cut by it; only the response deadlines
  above apply to it.
- `KAMORI_MAX_SNAPSHOT_BYTES` is gone: the server takes snapshots only inside
  a key rotation, which allows at most 10 000 snapshots of at most 25 MiB each
  (fixed, not configurable). A value left in the environment is ignored.
- `KAMORI_MAX_BLOB_BYTES` (default `26214400`)
- `KAMORI_ACCOUNT_STORAGE_BYTES` (default `5000000000`)
- `KAMORI_OWNER_MONTHLY_EGRESS_BYTES` (default `10000000000`)
- `KAMORI_OWNER_ROLLING_24H_EGRESS_BYTES` (default `2000000000`)
- `KAMORI_OWNER_CONCURRENT_BLOB_DOWNLOADS` (default `2`)
- `KAMORI_GLOBAL_CONCURRENT_BLOB_DOWNLOADS` (default `64`)
- `KAMORI_BLOB_DOWNLOAD_BYTES_PER_SECOND` (default `1250000` per stream)
- `KAMORI_GLOBAL_NONESSENTIAL_EGRESS_STOP_BYTES` (default `16000000000000`)
- `KAMORI_GLOBAL_EMERGENCY_EGRESS_BREAKER_BYTES` (default `19000000000000`)
- `KAMORI_OBJECT_STORE_ENDPOINT` (required; include `https://` for B2/S3)
- `KAMORI_OBJECT_STORE_REGION` (required)
- `KAMORI_OBJECT_STORE_BUCKET` (required; private ciphertext bucket)
- `KAMORI_OBJECT_STORE_ACCESS_KEY_ID` (required secret)
- `KAMORI_OBJECT_STORE_SECRET_ACCESS_KEY` (required secret)
- `KAMORI_OBJECT_STORE_ALLOW_HTTP` (default `false`; local MinIO only)
- `KAMORI_OBJECT_STORE_VIRTUAL_HOSTED_STYLE` (default `false`; path-style by default)
- `KAMORI_METRICS_BEARER_TOKEN` (required, at least 32 bytes)
- `KAMORI_ENABLE_TOTP` (allows new TOTP enrollment; already-enrolled accounts
  always require their second factor even if this flag is later disabled)
- `KAMORI_WEBAUTHN_RP_ID`
- `KAMORI_WEBAUTHN_RP_ORIGIN`
- `KAMORI_WEBAUTHN_RP_NAME`
- `KAMORI_ADMIN_WEBAUTHN_RP_ORIGIN` (exact operator-console origin)
- `KAMORI_ADMIN_WEBAUTHN_RP_NAME`
- `KAMORI_ADMIN_TOTP_KEK` (standard-base64 encoding of exactly 32 random bytes)
- `KAMORI_AUTH_TOTP_KEK` (a different standard-base64 32-byte key for consumer TOTP seeds)
- `KAMORI_JWT_ISSUER`
- `KAMORI_JWT_AUDIENCE`
- `KAMORI_ACCESS_TOKEN_TTL_SECONDS` (default `300`, i.e. 5 minutes)
- `KAMORI_REFRESH_TOKEN_TTL_SECONDS` (default `7776000`, i.e. 90 days)
- `KAMORI_JWT_ACCOUNT_RECOVERY_TTL_SECONDS` (default `600`)
- Web refresh-cookie settings:
  - `KAMORI_WEB_REFRESH_COOKIE_NAME` (default `__Host-kamori_rt`)
  - `KAMORI_WEB_REFRESH_COOKIE_PATH` (default `/`)
  - `KAMORI_WEB_REFRESH_COOKIE_DOMAIN` (optional, default unset)
  - `KAMORI_WEB_REFRESH_COOKIE_SECURE` (default `true`)
  - `KAMORI_WEB_REFRESH_COOKIE_SAMESITE` (`lax`/`strict`/`none`, default `lax`)
  - `KAMORI_WEB_CSRF_COOKIE_NAME` (default `__Host-kamori_csrf`)
  - Note: `__Host-` cookie names require `Secure=true`, `Path=/`, and no `Domain`.
  - Local HTTP dev note:
    - set `KAMORI_WEB_REFRESH_COOKIE_SECURE=false`,
    - set non-`__Host-` names, for example:
      - `KAMORI_WEB_REFRESH_COOKIE_NAME=kamori_rt`
      - `KAMORI_WEB_CSRF_COOKIE_NAME=kamori_csrf`
    - or use `apps/cloud-server/.env.web-dev.example` as a baseline.

The large routes (`POST /operations`, `POST /spaces/{id}/blobs`,
`POST /spaces/{id}/rotate-key` and `POST /spaces/{id}/members/{user}/revoke`)
check the access token and the session once, before the body is read. After
the body, the server re-checks only the session row, its device and the
account block in the database (and membership in the transaction): an access
token that expires during a long upload does not refuse it (`docs/CAVEATS.md`,
C53).

CORS:
- `KAMORI_CORS_ALLOW_ORIGINS` (consumer API only)
- `KAMORI_ADMIN_CORS_ALLOW_ORIGINS` (`/admin-api` only; never inherited by
  consumer endpoints)
- `KAMORI_WEB_COOKIE_ORIGINS` (exact HTTP(S) browser origins allowed to use
  refresh/CSRF cookies; wildcards are rejected)
- `KAMORI_CORS_ALLOW_METHODS`
- `KAMORI_CORS_ALLOW_HEADERS` (default includes `x-kamori-refresh-transport`, `x-kamori-csrf-token`)
- `KAMORI_CORS_ALLOW_CREDENTIALS` (default `true`)

CORS safety rule:
- `KAMORI_CORS_ALLOW_CREDENTIALS=true` cannot be combined with wildcard origin (`*`).

Rate limiting uses a high coarse source-IP ceiling plus an independent weighted
per-session budget (`KAMORI_SESSION_RATE_LIMIT_UNITS_PER_MINUTE`, default
`6000`). Credential endpoints additionally use strict source-IP and normalized
credential limits. This avoids turning a shared NAT into one user account while
keeping online guessing controls independent of session traffic.

## Local Development

Prerequisites:
- Rust toolchain pinned by root `rust-toolchain.toml`
- PostgreSQL
- Valkey/Redis-compatible server
- Optional: `sqlx-cli` for migrations

Install `sqlx-cli`:

```bash
cargo install sqlx-cli --no-default-features --features postgres,rustls
```

Apply migrations:

```bash
cd apps/cloud-server
export KAMORI_DATABASE_URL="postgres://user:pass@localhost:5432/kamori"
cargo run -p cloud-server -- migrate
```

Current migration chain:
- `202603010001_init.sql` contains account, session, workspace, and recovery primitives;
- `202608160002_signed_oplog.sql` adds devices, security spaces, invites, and the signed operation log;
- `202608160003_space_blobs_and_quotas.sql` adds space-scoped blob metadata and egress reservations;
- `202608160004_user_consents.sql` adds independent, default-off consent choices and their audit trail;
- `202608160005_ownership_transfers.sql` through
  `202608170001_security_protocol.sql` add ownership, admin, data-recovery,
  reauthentication, and session-security primitives;
- `202608220001_scope_blob_ids_to_spaces.sql` scopes blob identity to the
  authorization boundary;
- `202608230001_rotation_idempotency.sql` adds canonical rotation retries;
- `202608230002_blob_egress_ledger.sql` adds bounded transactional quota buckets;
- `202608230003_membership_history_start.sql` separates membership history
  from current-state invite handoff;
- `202608230004_invite_idempotency.sql` adds exact invite-request retries;
- `202608230005_current_state_cursor.sql` persists the current-epoch start
  cursor so space listings and invite redemption do not scan the operation log.
- `202608230006_bind_sessions_to_devices.sql` binds refresh sessions to active
  device identities;
- `202608230007_durable_account_recovery.sql` makes account-recovery attempts
  durable and exact-retry safe across server nodes;
- `202608230008_blob_upload_leases.sql` adds expiring upload leases and
  race-safe object cleanup.
- `202608230009_anonymize_deleted_users.sql` removes authentication and
  recovery material from soft-deleted account rows while preserving
  pseudonymous references required by shared encrypted history and quota
  ledgers.
- `202612070001_statement_level_usage_triggers.sql` charges operation storage
  once per statement (`REFERENCING NEW TABLE` / `OLD TABLE`), so a key rotation
  updates its space and account rows a fixed number of times.
- `202612240001_ended_session_addresses.sql` indexes the sessions that have a
  client IP address and user agent by the time they ended or expire. The first
  cleanups after it erase them from the sessions that already ended.
- `202612240002_devices_of_deleted_accounts.sql`,
  `202612240003_revoked_devices_index.sql`, and
  `202612240004_session_device_index.sql` index the devices of deleted accounts:
  only those whose operations stay in other people's spaces are kept, until the
  last of these operations is gone.
- `202612240005_operator_log_user_agent.sql` adds the user agent to the
  operators' log, which now has the address of each sign-in and
  reauthentication.
- `202612240006_operator_session_addresses.sql` erases the IP address and
  user agent of operator sessions; the server no longer writes them. The next
  release drops both columns of `admin_sessions`: until it is updated, the
  previous server still names them when an operator signs in.
- `202612240007_operator_log_address_index.sql` indexes the log entries that
  still have an address, for the cleanup that erases it.

Run in dev:

```bash
cd /path/to/repo
export KAMORI_DATABASE_URL="postgres://user:pass@localhost:5432/kamori"
export KAMORI_VALKEY_URL="valkey://127.0.0.1:6379/0"
export KAMORI_JWT_SECRET="replace-with-strong-secret"
export KAMORI_OBJECT_STORE_ENDPOINT="http://127.0.0.1:9000"
export KAMORI_OBJECT_STORE_REGION="us-east-1"
export KAMORI_OBJECT_STORE_BUCKET="kamori-local"
export KAMORI_OBJECT_STORE_ACCESS_KEY_ID="local-minio-key"
export KAMORI_OBJECT_STORE_SECRET_ACCESS_KEY="local-minio-secret"
export KAMORI_OBJECT_STORE_ALLOW_HTTP="true"
export KAMORI_METRICS_BEARER_TOKEN="replace-with-at-least-32-random-bytes"
bun run --filter cloud-server dev
```

## Quality and Test Commands

```bash
bun run --filter cloud-server fast
bun run --filter cloud-server lint
bun run --filter cloud-server test
```

Where:
- `fast` = `cargo check -p cloud-server --tests` (quick local feedback).
- `lint` = strict clippy gate (`-D warnings`).
- `test` = full `cargo test -p cloud-server` (first cold run can be slow).

The full suite requires a **dedicated PostgreSQL 18 test database**. Set a
nonempty `KAMORI_DATABASE_URL`, or `DATABASE_URL` as a fallback, before running
`test`, `bun run verify`, or `cargo test --workspace`. Empty and whitespace-only
values are treated as missing. Missing configuration fails database tests with
an actionable message instead of silently passing them. The root Turbo test
pipeline passes both URL variables through its strict environment. The
`cloud-server#test` task always executes against PostgreSQL, including repeated
runs with the same URL, because its results depend on external database state;
other packages retain their existing test caching.

```bash
export KAMORI_DATABASE_URL='postgres://test_user:test_password@localhost:5432/kamori_test'
cargo test -p cloud-server
# Root Turbo path, with the same database prerequisite:
bun run test --filter=cloud-server
```

Use a disposable database: tests apply the current migrations, write fixtures,
and create/drop isolated schemas. The database user must have those permissions.
The Valkey tests need a separate Valkey: set a nonempty `KAMORI_TEST_VALKEY_URL`
(for example `valkey://127.0.0.1:56379/0`); a missing value fails them with an
actionable message. Each test writes under its own random key prefix and checks
only its own connection (`CLIENT ID`, `CLIENT LIST ID`), so the tests run in
parallel on one container and never use `FLUSHDB`, `INFO` or `CLIENT KILL TYPE`.
A throwaway container:

```bash
podman run -d --name kamori-stage3-test-valkey -p 127.0.0.1:56379:6379 \
  docker.io/valkey/valkey:9-alpine@sha256:ee91f7a174ac4d6a6b0685b3a60e321f0a9dbbb691f9b0e285be2ba1d1be8328 \
  valkey-server --save "" --appendonly no
export KAMORI_TEST_VALKEY_URL='valkey://127.0.0.1:56379/0'
```

Two measurements decide the key-rotation limits; they are ignored by default
and each runs alone, in release mode:

```bash
cargo test -p cloud-server --release -- --ignored --nocapture --exact --test-threads=1 \
  features::operations::integration_tests::final_lock_regressions::rotation_bench::rotation_at_the_limits_fits_the_client_timeout
cargo test -p cloud-server --release -- --ignored --nocapture --exact --test-threads=1 \
  features::operations::integration_tests::final_lock_regressions::rotation_bench::append_throughput_with_the_statement_trigger
```

The first sends a rotation at both limits (10 000 snapshots of 2 621 bytes, one
snapshot of 25 MiB) through the router and prints the time, the body size, the
margin to 30 s and 90 s and the process's peak RSS; the second prints appends
per second for one writer and for 16.

No object store is needed for these tests. Pure unit tests can still
run without PostgreSQL by selecting them, for example:

```bash
cargo test -p cloud-server features::invites::services::tests
```

Transport note:
- Active API endpoints use MessagePack (`application/msgpack`). UUIDs use
  canonical lowercase hyphenated strings, while byte fields remain MessagePack
  `bin` values. Rust clients must use matching human-readable `rmp-serde`
  serializer and deserializer configuration.

## The v2 Log Stand

The Cargo feature `log-v2` adds the routes of the next sync protocol, under
`/v2/spaces/{space_id}`. It is a test stand, not a service: **never build a
release with it and never put real data in it**. The formats may still change,
and what a stand holds is not carried over. The feature is off by default; CI
checks that the shipped server has neither the feature nor the routes.

- A server built with it starts only with `KAMORI_LOG_V2_STAND=1`.
- At its start it creates what is missing of the PostgreSQL schema `log_v2`, in
  the database it is given; use a disposable one. The tables are not release
  migrations, and **a changed schema does not reach tables that are there**: drop
  it with `DROP SCHEMA log_v2 CASCADE` and start again. This deletes the
  stand's data.

```bash
cargo clippy -p cloud-server --all-targets --features log-v2 -- -D warnings
cargo test -p cloud-server --features log-v2
```

The tests need the same PostgreSQL and Valkey as the others, and a user that may
create databases: each test makes one of its own. Three measurements of a long
log, of a large space and of the memory are ignored by default:

```bash
cargo test --release -p cloud-server --features log-v2 -- --ignored --nocapture --test-threads=1 \
  features::log_v2::race_tests
```

## Build

Binary:

```bash
cargo build -p cloud-server --release
```

Docker image:

```bash
docker build -f apps/cloud-server/Dockerfile -t kamori/cloud-server:local .
```

The Dockerfile keeps the locked third-party Cargo graph in a manifest-only
layer. Source-only backend changes rebuild the two Kamori crates without
recompiling or redownloading the complete dependency graph.

## Production Deployment

### Local container smoke test

```bash
docker run --rm -p 8080:8080 \
  -e KAMORI_BIND_ADDR=0.0.0.0:8080 \
  -e KAMORI_DATABASE_URL='postgres://user:pass@db:5432/kamori' \
  -e KAMORI_VALKEY_URL='valkey://valkey:6379/0' \
  -e KAMORI_JWT_SECRET='replace-with-strong-secret' \
  -e KAMORI_ADMIN_TOTP_KEK='replace-with-standard-base64-32-byte-key' \
  -e KAMORI_OBJECT_STORE_ENDPOINT='https://s3.eu-central-003.backblazeb2.com' \
  -e KAMORI_OBJECT_STORE_REGION='eu-central-003' \
  -e KAMORI_OBJECT_STORE_BUCKET='kamori-primary' \
  -e KAMORI_OBJECT_STORE_ACCESS_KEY_ID='replace-with-b2-key-id' \
  -e KAMORI_OBJECT_STORE_SECRET_ACCESS_KEY='replace-with-b2-application-key' \
  -e KAMORI_METRICS_BEARER_TOKEN='replace-with-at-least-32-random-bytes' \
  -e KAMORI_CORS_ALLOW_ORIGINS='https://app.example.com' \
  kamori/cloud-server:local
```

### Native binary

- Ship `target/release/cloud-server`.
- Provide env vars via systemd/unit secrets manager.
- Run migrations before rolling out new binary.
- Put the service behind reverse proxy/TLS.

The hosted beta does not use a standalone API container command. The release
workflow publishes API, user web, operator console, and edge images once, pins
each by digest, and activates one selected app node per approved dispatch using
`deploy/cloud-server/compose.yaml`. Run backward-compatible migrations with the
app-1 canary, let the external monitoring service and an operator evaluate it,
then promote the same digests to app-2. CI/CD performs no availability probe.

## Operational Notes

- Service fails fast on insecure/missing JWT secret in non-test runs.
- Schema migrations are operator-controlled (not auto-run on startup).
- The production image supports `cloud-server migrate`; the operator enables it once on the app-1 canary for backward-compatible expand migrations.
- The production image supports `cloud-server healthcheck` for an internal readiness probe without adding HTTP tools to the runtime image.
- PostgreSQL stores blob authorization, integrity, and quota metadata only; ciphertext bytes live in the configured private S3-compatible bucket.
- Blob downloads are served through the authenticated API so strict owner and global egress reservations happen before delivery.
- The server keeps one shared Valkey connection that reconnects by itself
  (connect timeout 1 s, reply timeout 500 ms); a failed connection attempt is
  remembered for 2 s, so calls fail at once instead of queuing. A credential
  request counts its IP counters in one script call.
- `/health/ready` depends on PostgreSQL only (`SELECT 1`, 2 s limit): without
  Valkey a node stays in rotation, because sync and token refresh still work.
  `/metrics` reports `kamori_valkey_up` (0 or 1; one `PING`, 1 s limit), and the
  `KamoriValkeyUnavailable` alert fires after 2 minutes of `max(...) == 0`.
- `/health/ready` is public, so the readiness result is cached in the process
  for about 1 s and only one `SELECT 1` runs at a time; probes cost at most one
  database round trip per second whatever the request rate.
- One dropped Valkey connection gives 2 s of 503 on sign-in paths and 2 s with
  no rate limiting on the rest (accepted).
- Credential endpoints fail closed when the shared Valkey request guard is
  unavailable, except `/auth/refresh`: it is bound to an existing session and a
  single-use rotation token, so it keeps working and an outage does not sign
  everyone out. Authenticated sync fails open only at the rate-limit layer; its
  PostgreSQL authorization, device signatures, payload bounds, and blob quota
  checks continue to apply. This keeps an ephemeral guard outage from taking
  offline-first synchronization down while never removing password/TOTP/passkey
  guessing protection.
- `/metrics` exposes aggregate process counters only, has no user/content labels, and requires a separate bearer secret.
- `kamori_operator_sign_in_failures_total` in `/metrics` counts refused operator
  logins and reauthentications by `step`, its only label and the only one in
  `/metrics`: `name` (no active operator with this name, or not with this
  passkey), `passkey` (not proven, or the attempt was spent) and `code` (the
  passkey was right; the code was wrong, already used or blocked). A login under
  an unknown name counts as `name` when it starts and as `passkey` when it ends.
  `KamoriOperatorPasskeyWithoutCode` alerts on `code`; see the [runbook](../../docs/runbooks/hosted-beta.md#when-an-operator-sign-in-alert-fires).
- Invite codes are owner-created, rotation-bound, exact-retry idempotent,
  transactionally redeemed, and usable only while valid.
- A key rotation (`rotate-key`, `/revoke`) checks snapshot signatures before
  its transaction, then writes the device and recovery packages and the
  snapshots with one statement each. Its transaction waits at most 5 s for a
  lock (`lock_timeout`) and 30 s per statement (`statement_timeout`), and the
  work after the body is read is bounded to 60 s. Past any of these, the answer
  is 503 `server_busy` with `Retry-After: 5`, the transaction rolls back, and
  the client repeats the same bytes with the same `rotation_id`.
- `operation_bytes` on spaces and accounts is kept by statement-level triggers
  on `operation_log`. If a counter ever differs from the log, the operator
  sets it back with `cloud-server storage recount [--space <id>]`: each space
  is recounted in its own transaction, locking the space and then its owner as
  writes do, so it runs beside live traffic. A space's counter becomes the sum
  of its log, its owner's the sum of the owner's spaces; without `--space`,
  every space is recounted and accounts left with a charge but no space are
  set to zero. The command connects only to the database (like `migrate`),
  reads `KAMORI_DATABASE_URL` or `DATABASE_URL`, and starts neither the server
  nor maintenance.
