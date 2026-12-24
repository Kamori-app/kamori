# Kamori MVP specification

Status: implementation-aligned contract
Last updated: 2026-08-28

This file describes the product implemented by this repository and the exact
boundary of the first hosted beta. Architecture rationale lives in `docs/adr`;
future work lives only in `docs/ROADMAP.md`.

## 1. Product boundary

Kamori is an end-to-end encrypted operation platform. The MVP is a personal
information manager for calendars, tasks, and contacts. DAV is an optional
desktop adapter, not the storage model.

- Web and mobile are first-party PIM clients.
- Desktop is a sign-in/collection control surface and a loopback-only
  CalDAV/CardDAV bridge.
- Android and iOS may project Kamori calendars and contacts into system stores
  only after explicit opt-in. Mobile never runs a localhost DAV server.
- The hosted service is the first deployment target. Self-host packaging is
  post-MVP, while storage and configuration boundaries remain portable.

Realtime documents, mail, federation, SSO/SCIM, a general drive, large
attachments, and enterprise policy are not MVP features.

## 2. Accounts and authentication

- Registration exists only in the web portal. Desktop and mobile sign in to an
  existing account.
- The login identifier is a canonical lowercase username, not an email
  address. The MVP has no email verification or email reset path.
- Password registration, login, password change, reauthentication, and data
  recovery use OPAQUE. Concurrent OPAQUE exchanges have independent random
  flow handles.
- Passkeys are implemented on the trusted web origin. Desktop passkey sign-in
  uses an expiring external-browser device-authorization flow; the Tauri
  WebView never performs a WebAuthn ceremony for `kamori.oddbench.org`. Native mobile
  passkey plumbing is explicitly deferred; mobile exposes password plus
  optional TOTP sign-in.
- TOTP is optional. A code is accepted once, and ten wrong codes within an hour
  block the codes of the account until that hour ends: those of a sign-in and
  those of an open session apart, so that someone who knows only the password
  cannot keep the owner from changing it. Its one-time backup codes are distinct
  from the data recovery kit, are atomically consumed, and also work while the
  codes are blocked.
- Sensitive account changes consume a short-lived, single-scope OPAQUE
  reauthentication proof. When a password sign-in needs TOTP, the second
  factor completes the same one-time server-held continuation instead of
  repeating the password exchange.
- Access tokens are short-lived. Refresh tokens rotate, detect reuse, and can
  be listed and revoked. Web refresh transport uses HttpOnly cookies plus CSRF
  and Origin/Referer validation; native clients use body transport. Every
  client persists a random per-generation rotation request id before sending a
  refresh. An exact retry returns the same still-active replacement for its
  lifetime; a different reuse id revokes the account's refresh sessions. Web
  refresh also rotates its host-only CSRF cookie so a lost response cannot
  accidentally advance the replacement session again.
- Registration is disabled by default and additionally protected by a strict,
  operator-configurable active-account cap.

All active application endpoints use MessagePack with human-readable Serde
semantics for cross-language types. UUIDs are canonical lowercase hyphenated
strings; binary protocol values stay MessagePack `bin` values rather than JSON
number arrays.

## 3. Devices, keys, and recovery

Every device has an Ed25519 signing key and an X25519 HPKE key. Device private
keys stay in browser encrypted IndexedDB or the platform secret store. A
successful sign-in issues a five-minute enrollment grant that can bind to one
exact device-registration request; a changed request cannot reuse it. The
client then unwraps the caller's current account-recovery packages and uploads
the new device packages. Authentication alone never returns plaintext space
keys from the server.

The web client provides device listing, approval, naming metadata, and
revocation. A revoked device cannot append new operations. Historical signing
keys remain discoverable when needed to verify existing log entries.

At web registration Kamori creates a 24-word BIP39 data recovery kit. It
deterministically derives an account master key and a separate X25519 account-
recovery identity. The server receives only a domain-separated kit verifier,
the recovery public bundle, and HPKE-wrapped current space keys. The browser
may also generate a plaintext `kamori-recovery-<random>.txt` copy entirely
client-side. Neither that file nor its name is uploaded; the UI warns the user
to move it out of Downloads and keep it separately from the password and daily
device. Recovery:

1. proves possession of the 24 words;
2. creates a new OPAQUE password record;
3. returns only the caller's current recovery-wrapped space keys;
4. disables TOTP and deletes its backup codes;
5. revokes every refresh session, passkey, device, and old device package;
6. consumes the short-lived recovery token exactly once.

The recovering web client preserves recovered space keys but creates a new
device identity on the next sign-in. There is no support bypass and no
recovery without the kit or a still-approved device.

## 4. Authorization and sharing

The hierarchy is:

`account -> workspace -> security space -> stream -> operation`

A workspace is an organizational container. A security space is the smallest
independently shared cryptographic and authorization boundary. Roles are
`owner`, `editor`, and `reader`; the server admits writes only from active
owner/editor devices at the current key epoch.

Sharing uses single-use invite codes, never direct member-id entry in client
UI. Only the space owner may issue one. Before issuing, the client completes a
current-state key rotation and binds the invite to that committed rotation.
The issuer chooses an expiry from 15 minutes through 7 days and a reader or
editor role. Codes are normalized, hashed, rate-limited, atomically redeemed,
and exactly idempotent for network retries. The recipient installs both a
device package and a recovery package and receives current state, not prior
epoch history.

Invite preparation and member removal require complete new-epoch packages for
every remaining active device and member recovery identity. The owner submits
a stable rotation id, the exact base sequence, signed encrypted snapshots for
every materialized stream, and explicit quarantined-stream identifiers. The
server validates full coverage and commits packages, snapshots, membership,
metadata, and epoch atomically. Exact retries return the committed epoch;
stale or different requests conflict. Removed parties keep anything they
previously decrypted; Kamori does not claim retroactive erasure. Ownership
transfer requires explicit offer and acceptance. Spaces enter a 30-day trash
before purge, and account deletion cannot orphan shared assets. It deletes the
account's device and recovery key packages, which only this account could open,
and its devices, except those whose operations stay in other people's spaces:
members verify these operations with the device's public key.

A rotation for an invite is refused with 429 `quota_exceeded` when its
snapshots would take the space or the owner's account past the soft log limit
(§10); the client checks the limit before it builds the snapshots and again
before it sends them, so nothing is uploaded. A member removal never fails for
storage. When its snapshots do not fit (§10), the server answers 429
`removal_too_large` and the client at once repeats the removal without
snapshots, as a new body with a new rotation id that lists every stream of the
log as quarantined. Such a removal sets a marker (`unsnapshotted`: the base
sequence and the key epoch) in the space's encrypted metadata, every client
shows a standing notice for the space, and the next rotation that quarantines
nothing clears it. Until stage 4, a device that starts or returns after such a
removal does not read the space's earlier records and cannot rotate its keys,
and account recovery reads only the current epoch; nothing is deleted on the
server (`docs/CAVEATS.md`, C41 and C57). The marker names its reason:
`no_room` (the server had no room for the snapshots; the operator lifts it by
raising a limit) or `too_large` (past the bounds of one rotation, below; only
stage 4 lifts it), and the notice says which.

Key rotation bounds (invites and removals alike):

- One rotation carries at most 10,000 snapshots and at most 25 MiB of
  snapshot ciphertext; the route's body limit is 32 MiB. Past the first two
  the server answers 400 `rotation_too_large`, past the body limit 413
  `payload_too_large`; neither is a conflict. The clients check the same
  bounds before they send (`kamori_crypto::rotation_bounds`): a removal past
  them goes without snapshots at once (the marker's reason `too_large`), and an
  invite is refused with its own phrase ("this space is too large for a new
  member to be added in this version"). The same answer from the server does
  the same. Such a space stays that way until the staged rotation protocol of
  stage 4 (`docs/ROADMAP.md`, Post-MVP 2; `docs/CAVEATS.md`, C41).
- The client refreshes its access token right before the first send. Each
  attempt may take 90 s plus one second per 125,000 bytes of body, at most
  10 minutes; this assumes an upload link of at least 1 Mbit/s. The whole
  operation takes at most 15 minutes from the moment its first body is built
  (a rebuild counts against them); a send is started only when what is left
  holds its whole time.
- The client sends the same bytes with the same `rotation_id` again: once
  after its own timeout or a 408; after a dropped connection, a 5xx,
  `server_busy` or `rate_limited`, after `Retry-After` and at least 5 s. It
  sends the body at most three times. `quota_exceeded` and the other 4xx
  answers are not sent again.
- A 409 (another device wrote, or the epoch moved) or a 400 `invalid_request`
  (the stream list no longer covers the log) gets one sync and one rebuild
  with new snapshots and a new rotation id; a second one is shown as "the
  space changed during the key change".
- When no answer settles the outcome, or the answer names another epoch than
  the one sent, the client reads `/spaces` and checks the epoch (it does not
  sync). The rotation counts as done only if the space is at the new epoch and
  its metadata opens with the new key; otherwise the client shows "not
  confirmed" and registers no new key.
- The server checks the access token and the session once, at admission,
  before the body: a token that expires during a long upload does not refuse
  it. After the body it re-checks the session, its device and the account
  block, and membership in the transaction (C53).
- The server reads the body within 90 s plus `Content-Length` at
  125,000 bytes per second (at most 660 s by default) and with no pause over
  30 s. It processes at most two rotations per process
  (`KAMORI_MAX_CONCURRENT_ROTATIONS`) and one per session, waits up to 10 s for
  a slot, and bounds the work after the body to 60 s (`lock_timeout` 5 s,
  `statement_timeout` 30 s). Past any of these it answers 503 `server_busy`
  with `Retry-After: 5` and rolls back. On a developer machine a rotation at
  both limits takes 0.83 s of server work; stage 7 repeats the measurement on
  the real server.

## 5. Encrypted operation transport

The canonical envelope v1 contains `space_id`, `stream_id`, and `client_op_id`;
`author_device_id`; `key_epoch`; envelope kind; cipher suite; nonce;
ciphertext; and an Ed25519 signature. AEAD associated data and the signature
bind every public client field and ciphertext using a domain-separated
canonical encoding.

`space_id` and `client_op_id` are random. `stream_id` names one item. Mobile
makes a random one; web derives it from the random `client_op_id` of the item's
first operation; the DAV bridge derives it from `space_id` and the DAV resource
name (UUIDv5), so a server that guesses the name can confirm it (ADR 0003).

The server validates membership, write role, active device, current epoch,
size, nonce, and signature. PostgreSQL transactionally allocates a monotonic
per-space `space_seq`. Identical retries return the original sequence;
reusing a `client_op_id` for different bytes is rejected.

`POST /operations` checks in a fixed order and answers each refusal with its
own `code` in the usual `{code, message, request_id}` body:

1. The session, then the limits for large authenticated writes such as this
   one: a missing `Content-Length` is `length_required` (411), a body above the
   process budget is `payload_too_large` (413), and an exhausted concurrency
   or memory budget is `server_busy` (503, temporary).
2. The shape of the envelope: `invalid_request` (400) for a nil
   id, a `key_epoch` of zero or beyond 2^31-1, a nonce that does not fit the
   cipher suite, a signature that is not 64 bytes, an empty ciphertext or one
   above the configured operation size, and for a snapshot envelope:
   snapshots are accepted only as part of a key rotation.
3. Before the signature is verified: a user who is not and never was a member,
   an unknown space and a device of another account all get `forbidden` (403),
   so an outsider learns nothing about the space. Then `space_membership_ended`
   (403), `space_trashed` (403) and `device_revoked` (403). A bad signature is
   `invalid_request`.
4. Under the space lock the same checks run again, then an exact retry: the
   original `space_seq` is returned (`duplicate: true`) even if the role, the
   epoch or the quota has changed since, as long as membership, space and
   device are still active; other bytes under the same `client_op_id` are
   `operation_id_conflict` (409).
5. Then the write role: `space_read_only` (403); the epoch: `stale_key_epoch`
   (409); the log quota of the space and its owner: `quota_exceeded` (429).

An exact retry compares the whole envelope, not only its id. A client
therefore stores the signed envelope when it saves an edit and, after a lost
answer, sends the same bytes again; it never encrypts the edit a second time.

Only new `code` values were added, so a client that reads the status and
`message` keeps working. A 429 with `rate_limited` comes from the request
limiter, not from a space. Older servers answered a missing access and a
read-only role with `forbidden` (403), and a stale epoch, a reused id and a
changed authorization alike with `conflict` (409); clients treat `conflict` as
a blocked edit that they retry themselves.

`space_seq` is a catch-up cursor, not CRDT causality or a client timestamp.
The server cannot parse operation plaintext. Current clients emit versioned
field-oriented PIM upsert/delete payloads. The stable operation envelope type
has zero or one semantic parent; its current field schema is version 2, while
schema-1 payloads remain readable. Snapshot v2 is a signed, encrypted full per-stream checkpoint
that preserves every explicit conflict branch. Epoch rotation requires one for
every materialized stream before old keys are superseded; an authenticated
stream that could not be decoded must instead be listed as quarantined so it
cannot permanently block revocation. Unsupported mandatory key-control
envelopes still stop sync. General background compaction remains deferred; the
hosted beta retains its operation log instead of promising a 90-day window.

A rotation snapshot is built only from versions the server has confirmed, so
held edits are not part of any snapshot. The phone sends its pending edits
before it rotates and refuses to rotate while some are still unsent; held
edits do not hinder a rotation, and afterwards the next attempt to send them
is answered with `stale_key_epoch`, so they wait for new keys. An item that
the device knows only in part (an operation of it is in quarantine, or part of
the log was skipped after the last snapshot of the item) is listed as
quarantined instead of being sent: its partial state would otherwise erase
newer versions on other devices. The server requires every stream of the log
to be either a snapshot or listed, so a device that does not know every stream
cannot rotate the space: the server answers `invalid_request` until a device
that knows the full history rotates it.

Applying a snapshot follows these rules:

- A snapshot or an operation that an already applied snapshot of the item
  covers changes nothing, except that an own edit which is still queued counts
  as accepted.
- The confirmed versions of the item up to the position the snapshot covers
  are removed, except the snapshot's own heads, which become the confirmed
  versions.
- An unsent edit of the item stays. If its parent was removed it becomes a
  root, that is a visible conflict copy; an unsent deletion hides
  nothing, because the snapshot's version remains.
- An own edit that is a head of the snapshot, or whose position the snapshot
  covers, leaves the queue, because the server has it. A head stays as a
  confirmed version; the version of any other covered edit is dropped, and its
  unsent descendants follow the rule above.
- The item keeps the name of the snapshot branch that has the default name of
  the item; otherwise the alphabetically first branch name without
  `.conflict-`. An item created through DAV therefore keeps its name on every
  device.
- An unsent edit whose parent was replaced and which is encrypted with the
  snapshot's key or a newer one waits for new keys, because devices without
  the old history could not apply it. One with an older key is still sent and
  gets its answer: a sequence number or `stale_key_epoch`.
- A snapshot that cannot be read stops its space (`InvalidHistory`) and not
  the others.

Future encrypted documents may introduce a benchmarked CRDT payload codec
without changing this envelope or tying durable history to MLS messages.

## 6. Offline state and conflicts

- Web runs the same Rust sync engine as the other clients, compiled to
  WebAssembly, in a dedicated worker. Its encrypted SQLCipher cache (items,
  history and the queue of unsent edits) lives in the origin's private file
  system (OPFS) under `kamori-web/<scope>/<generation>/cache.sqlite3`, where
  `<scope>` is a hash of the account, not its username. The cache key is
  derived from the account's master key, so the file is readable only after
  that account signs in. Device and space keys stay in the encrypted IndexedDB
  vault. A cache that cannot be read is set aside, not deleted: only when its
  files refuse two reads (a fault of the storage itself, such as a full disk
  or an I/O error, is `storage_unavailable` and sets nothing aside), the
  account moves to a new generation, the old files stay as they were, and
  every tab of the account shows a notice, kept in `localStorage` until the
  user hides it, that edits not sent yet may stay in the set-aside copy. A
  storage fault shows its own message in place of the data, and the page asks
  the engine again every 5 s until the storage works. A service worker
  caches the shell; it does not precache the engine module, which the browser
  caches when it first loads it.
- Web asks the browser for persistent storage. While the browser refuses it,
  the page warns that the browser may delete Kamori data, including edits not
  sent yet, when it runs short of space; the warning stays after a save (the
  user can hide it for that page). A window that gives the engine no
  storage, such as some private windows, shows a message instead of the data
  and does not fall back to memory. A private window that does give storage
  keeps the data only until it closes.
- One tab per account owns the engine; the account's other tabs forward their
  calls to it and receive its change events. When the owner tab closes, is
  frozen or goes into the back-forward cache, another tab of the account takes
  the engine over, and a call left without an answer is sent again to the new
  owner without creating a second edit. A tab whose calls the owner has not
  taken for 10 s says so and asks for the engine. Keys never travel between
  tabs: the owner tab registers keys from its own list of spaces, and a key
  change started in another tab first moves the engine to that tab. Tabs of
  different accounts never share an engine, a cache or a request. Signing out
  in any tab stops the account's engine in every tab.
- Saving in web ends after the local write in the engine; nothing a tab saves
  waits for a network request, its own or another tab's. Sending and receiving
  run in the background, with a 20 s timeout on every request, both in the
  engine and in the page's own requests for the list of spaces.
- Web works without a network only while a page is open: edits are saved and
  wait in the queue. Starting Kamori without a network after a reload is not
  supported yet.
- The worker opens the engine only for the API origin of its build (a build
  for a loopback API also accepts loopback origins, for development and the
  test stands); any other `cloudBaseUrl` is refused with `api_origin_refused`.
- A sign-out is kept in `localStorage` (`kamori-web-engine:signed-out`: the
  scope and an id), announced on the account's channel whatever the state of
  the page's engine client, and cleared by the next sign-in. A tab that misses
  the message stops on the storage event; no page restores a session from the
  cookie while it is set. A page going into the back-forward cache ends its
  engine client and locks its vault; brought back, it restores the session
  only through the cookie and local unlock. Log out forgets the local-unlock
  record and says that the next sign-in needs the password or the Data
  Recovery Kit, and whether unsent edits stay on the device. A logout the
  server does not confirm signs out locally, says so, and is sent again
  (`kamori-web-engine:logout-pending`) for the same account only, without
  keeping the refreshed token.
- Signing out keeps the account's encrypted cache and its unsent edits for the
  next sign-in. Before an own sign-out ends, the page waits up to 5 s for saves
  already under way; if an edit might not have reached the cache because the
  session ended, the page says so ("An edit may not have been saved because the
  session ended"). Deleting the account in Settings also removes the account's
  engine files in this browser. A removal that fails (for example, because
  another tab still holds the files) is retried at the next start of Kamori,
  and never for an account that is signed in.
- Mobile persists its SQLCipher cache, runtime hydration data, and durable
  outbox at `.kamori/mobile-cache.sqlite3`; background sync reconstructs that
  state before work.
  On the phone the path is relative to Application Support (iOS) or the app's
  internal files folder (Android), resolved at every launch; the cache is
  excluded from device backups and transfers.
- Desktop uses `.kamori/local-cache.sqlite3` under the application's local data
  folder (never the working directory, so a launch from Finder or a shortcut
  finds the same cache), protected by a key held in the operating-system
  credential store under the account `local-cache-key`. Only one Kamori
  instance opens the cache: a lock file `.kamori/desktop.lock` next to it is
  taken at launch, and a second instance reports that Kamori is already
  running and leaves the cache untouched.
- A desktop that was signed in before starts without a network: it shows the
  cached spaces with the reason "offline", the DAV bridge listens again if it
  was on, and edits made through DAV wait in the queue until the network
  returns. A network fault, a timeout, a server error, 429 or a captive-portal
  page never signs the user out. The desktop signs the user out, and revokes
  the server session, only when the server says the session has ended (a 401
  with a Kamori error body on the token refresh or on the request after it), or
  when the keychain answers that it no longer has what the session needs: the
  device identity, the account key or the DAV credentials. A locked or refused
  keychain signs nobody out. Sign-out keeps the encrypted cache, with its key
  in the keychain, and the queue of unsent edits; it removes the session's
  tokens from the keychain and the spaces it remembered, with their keys, from
  the cache.
- A cache whose key is lost, or that cannot be opened with its key, is never
  deleted and never gets a new key next to it. If the credential store itself
  is unavailable, nothing is offered or changed. Otherwise the user can confirm
  a reset, which sets the cache file, its `-wal` and `-shm` files and its key
  aside as `<name>.unreadable-<unix ms>`; Kamori does not delete them.
- The desktop and web show the state of every space (receiving, waiting for
  keys, stopped and why) and the edits that are stuck, with retry and delete
  for blocked edits; an edit that waits for new keys cannot be deleted.

Local writes are materialized immediately and queued before upload. On the
phone, in web and in the DAV bridge saving ends after the local write, and the
edits are sent afterwards without making the caller wait; on the phone a save
still waits while a full sync holds the session. A cloud ack of the same operation
is idempotent. Causally valid cloud operations
replace local provisional projections even though wall-clock time and server
sequence are different units. Concurrent upserts with an unobserved head are
materialized as visibly marked conflict copies. The MVP does not claim a full
field-by-field conflict editor or CRDT convergence for PIM data.

Each queued edit is in one of three states. An edit without a hold waits for
its turn. A blocked edit was refused by the server for one of the reasons
below, and a `waiting_for_keys` edit was refused with `stale_key_epoch`. A hold
covers the refused edit and every queued edit made from it, and a new edit
made from a held item inherits the hold, because the server would accept a
child that other devices cannot apply; independent edits of the same space
still go out. Edits are sent per space, so a space that stops (no key, damaged
history, server trouble) does not stop the others.

A client classifies each answer to a send like this:

- 2xx whose body has `accepted: true` and a `space_seq` above zero: the edit is
  accepted, also when the server recognised a retry (`duplicate: true`), and
  leaves the queue.
- A Kamori error body has `code`, `message` and `request_id`, all three. An
  error status without such a body, a 2xx that does not confirm the edit (for
  example a captive portal's page), a timeout, and every 5xx even with such a
  body are temporary: the queue is unchanged and only this space stops.
- 401 with a Kamori error body: the access token is replaced and the request is
  sent once more. A 401 on that second attempt, or on the replacement itself,
  ends the session, and the pass ends with the queue unchanged. A 5xx on the
  replacement is temporary, and a `rate_limited` on it ends the pass. A sending
  pass replaces the token at most once: if a later request needs another
  replacement, that is temporary too, and the space stops with the queue
  unchanged.
- No connection, 429 `rate_limited` and an ended session end the whole pass,
  because every other space would meet the same obstacle.
- 403 `space_read_only`, `space_membership_ended`, `space_trashed`,
  `forbidden`; 429 `quota_exceeded`; 409 `conflict`: blocked, and the client
  retries them itself.
- 403 `device_revoked`; 409 `operation_id_conflict`; any other 4xx with a
  Kamori error body (`invalid_request`, `payload_too_large`, `length_required`, an
  unknown code): blocked, retried only by hand.
- 409 `stale_key_epoch`: waits for new keys.

A refused edit never stops its space: the independent edits go on.

One pass over a space receives it first if it was not received completely with
its current key, because an edit made from a replaced version would be
accepted by the server and rejected by other devices. Then the pending edits
go out, oldest first. In a full sync the client then retries, for each reason
that can go away by itself (in the order `space_read_only`,
`space_membership_ended`, `space_trashed`, `forbidden`, `quota_exceeded`,
`conflict`), the oldest edit held for it, and afterwards sends again what a
successful retry released. Pending edits come before the retries so that one
retry that never gets an answer cannot starve them. Retries are paced per
space and reason, at most once per 15 minutes: a failed retry postpones every
edit of the space held for that reason, and when the server accepts one, all
holds of that reason in the space are released, so a returned role, a restored
space and a raised limit need no separate detection. The pause counts from
the attempt; a clock set back by more than a minute ends it, so a wrong clock
cannot delay a retry for long.

On the phone and in web the user can delete a blocked edit, which also deletes
the edits made from it, and retry a space, which releases all its blocked edits
at once (not offered for a space without a key on this device). In web the
confirmation names how many edits made from it go with it; if that number has
changed when the user confirms, nothing is deleted and web asks again. An edit
that waits for new keys cannot be deleted: a later release re-encrypts it with
the current key and sends it, so that the user does not lose data.

A sending pass is repeated at once only if it was stopped because the runner
was replaced, a new key arrived during it, or the access token had to be
replaced a second time after at least one edit was sent; any other failure
leaves the edit queued until the next save, sync or background sync.

An edit belongs to the device identity that signed it. The cache of a phone is
shared by every account that signs in there, so the phone lists and deletes
only the edits of its own device identity; edits of another account stay in
the queue and reappear when that account signs in again. The count of edits
not sent yet in a space with a key includes those of other accounts: a pass
may try to send them, the server answers `forbidden`, and the edit is then held
until its author signs in again. Edits of a space that the server no longer
lists are held as `forbidden`, so they stay visible and deletable, and go out
again if the space returns.

Membership history entitlement and current-state recovery are separate
cursors. Clients never move a persisted cursor backwards. A device holding
only the current epoch starts immediately before that epoch's verified
snapshots, which makes cross-device recovery independent from old epoch keys
without granting a newly invited member historical access.

## 7. Current PIM scope

Web and mobile expose separate task, calendar, and contact workflows rather
than a raw resource list:

- tasks have open/completed views, due date and time, completion time,
  priority, notes, one relative DAV alarm, categories, search, and
  completion/reopen actions;
- events have month/week/agenda presentation, all-day or timezone-aware start
  and end values, location, notes, one relative DAV/system alarm, recurrence, and
  categories;
- contacts have display and structured names, multiple labeled email addresses,
  phone numbers, and postal addresses, organization, job title, birthday,
  website, notes, categories, favorite state, search, and deterministic sorting;
- all three support creation, editing, deletion, offline queueing, sharing, and
  visible conflict copies.
- the web client exposes current deleted branch heads in Trash. A restore is a
  new signed upsert whose semantic parent is the tombstone and whose encrypted
  payload carries the last lossless projection available to that device. A
  tombstone obtained without its earlier decryptable version is visible as
  unavailable and cannot be reconstructed by the service.

The version-2 PIM field schema has typed date, UTC-instant, and zoned local-time
records plus multi-value records. A shared Rust parser/materializer is the
canonical iCalendar/vCard boundary used by native clients, the web client
(through its engine) and the DAV bridge.
First-party partial edits replace only fields they explicitly manage, preserve
unknown properties and recurrence exceptions, and replace only Kamori-marked
alarms. Imported custom RRULE values, labels, priorities, and reminder offsets
remain selectable and are not normalized away merely by opening the editor.

The current event UI authors common daily/weekly/monthly/yearly rules and one
relative alarm for compatible DAV clients or an enabled mobile system
projection. First-party background notification delivery is not implemented.
Task repetition is preserved when imported but is not
authored until occurrence/exception completion semantics are implemented.
Attendees and scheduling, an advanced recurrence/exception editor, multiple
alarms, contact photos/groups, semantic search, bulk import/export UX, and a
polished conflict resolver remain post-MVP.

The 24-word Data Recovery Kit can be copied, revealed, or downloaded as a
browser-local plaintext file both during registration and later from Security.
The file is never sent to the service and its randomized filename contains no
account identifier.

## 8. Desktop DAV bridge

The bridge binds only to an explicitly verified loopback address and requires
a dedicated random credential stored outside the account password. It supports
well-known discovery, principal/home/collection discovery, `OPTIONS`, depth
`0/1` `PROPFIND`, calendar/addressbook query and multiget `REPORT`,
`sync-collection`, `GET`/`HEAD`, conditional `PUT`, and `DELETE`. Its encrypted
SQLite change journal produces opaque sync tokens and tombstones.

`MKCOL`, `MKCALENDAR`, and `PROPPATCH` return an honest unsupported response.
Query filtering is currently broad and outbound scheduling/iMIP is absent.
A space where the user is a reader is read-only in DAV: its collections report
a `current-user-privilege-set` without write privileges, and writes (`PUT`,
`DELETE`) answer `403` without touching the queue or the cache. `MKCOL`,
`MKCALENDAR` and `PROPPATCH` are unsupported for every role, and `MOVE` and
`COPY` answer `405` for every role. A role
the bridge does not recognise is treated as read-only. The bridge remembers its
on/off state, so after a restart it listens again without a manual start, also
when the network is down.
Compatibility is promised only for clients in a subsequently executed release
matrix. See `docs/whitepapers/desktop-dav-bridge.md`.

## 9. Mobile system integration

Android and iOS are first-party Flutter clients backed by the real Rust core in
release builds. System calendar projection is off by default, asks for
platform permission, and is one-way from Kamori in this MVP. Calendar projection
includes time/all-day state, location, description, recurrence, and reminder.
Tasks remain inside Kamori. Disabling projection lets the user keep or remove
projected copies. Plaintext written to a system provider leaves Kamori's E2EE
boundary.

Kamori itself never writes data into iCloud or any other third-party cloud.
The Kamori calendar is created only in the on-device source (iOS: the local
`EKSource` named explicitly; Android: `ACCOUNT_TYPE_LOCAL`), read back after
creation and checked before every write. Without an on-device source, as on
most iPhones with iCloud Calendar on, no system calendar is created; if the
source disappears later, projection waits quietly under one settings note and
resumes by itself. A Kamori calendar found in a synced account pauses
projection until the user keeps or deletes it; a kept calendar is remembered
and stays deletable from settings, and deletion finds Kamori's events by their
description mark. Contact projection is paused on both platforms until Kamori
has a contacts store of its own: existing copies stay in place under a
persistent notice, and removal deletes only an Android card made of a single
raw contact whose content equals the Kamori copy in every property. The enable
dialog warns that copies reach device backups and other apps with permission.
The calendar channels are not verified on a real iPhone or Android phone yet
(`docs/runbooks/owner-manual-checks.md`).
An integration choice is persisted before plaintext projection begins; after
an interrupted projection the collection remains visibly enabled and is
reconciled on the next sync instead of being reported as disabled.

See `docs/whitepapers/mobile-system-integration.md` for the user-facing privacy
and behavior contract.

## 10. Blobs, quotas, and privacy

The server can store encrypted blobs; no Kamori client uploads them. Blobs use
per-space IDs chosen by the client. The server verifies ciphertext SHA-256,
membership, padded size, and quota before writing to private S3-compatible
storage. Downloads are authenticated, metered, and streamed through the API;
there is no global hash-knowledge read path.

Default configurable beta limits are 5 GB stored ciphertext per owner,
25 MiB per padded blob, 10 GB blob egress per calendar month, 2 GB per rolling
24 hours, 1 MiB per operation/control envelope, 25 MiB per snapshot envelope,
and 1,000 active accounts. At limits, nonessential blob work is rejected while
auth, operation sync, recovery, deletion, and administration remain available.
Global nonessential and emergency egress breakers default to 16 TB and 19 TB.

The operation log has its own limits, separate from the blob quota. Each space
and each owner account has a hard limit (by default 250,000,000 bytes per space
and 1,000,000,000 bytes per account, both configurable) and a soft limit of 90%
of it, rounded down. Snapshots count toward usage. The server enforces only the
hard limits: an append past either gets 429 `quota_exceeded`. Clients enforce
the soft limit. Once a space's usage plus its unsent edits reaches the soft
limit, or the owner's account is not `ok`, they refuse to create, edit or
restore an item there before anything is written, and the typed text stays in
the form; deletion stays allowed. The desktop DAV bridge answers such a `PUT`
with 507. Every member sees the space's usage and both of its limits; only the
owner gets the account's numbers, and a member sees only the owner account's
state, `ok`, `soft` or `hard`.

Deleting items does not free log space: there is no history cleanup before
stage 4. Until then there are two ways out: the operator raises the limit, or
the owner deletes the space, and its usage returns to the account when the
space is purged after 30 days in the trash. A key rotation for an invite is
refused past the soft limit; a member removal never fails for storage (§4). An
operator resets a counter that drifted from the log with
`cloud-server storage recount [--space <id>]`.

Telemetry, crash reporting, and marketing consent are independent and always
opt-in. The server's built-in metrics use aggregate low-cardinality labels and
never usernames, space IDs, content, tokens, keys, or ciphertext payloads.
What the server sees and stores about accounts, sessions, members, and
operations, and for how long, is described in
`docs/whitepapers/security-and-privacy.md`.

## 11. Operations and deployment

The hosted-beta Pulumi Go stack declares a Hetzner EU private network, two app
nodes, one PostgreSQL primary with continuous encrypted PITR, an ops node,
protected volumes, firewall, and load balancer. Backblaze B2 is the primary
ciphertext store and a private Hetzner Object Storage bucket is the independent
DR target. Deployment remains
an explicit operator action; CI does not provision production by default.

The repository includes container definitions, Caddy routing, Prometheus,
Grafana, Alertmanager, backup/restore scripts/runbooks, and
GitHub Actions for verification and controlled infrastructure/deploy paths.
PostgreSQL is authoritative. Valkey contains only ephemeral auth/rate-limit
state and cannot be required for durable correctness.

The separate admin application requires an operator identity, passkey, TOTP,
and audited actions. It exposes aggregate health, quotas, registration control,
account suspension by account id, jobs, and the operators' audit log, never
content or content keys.

## 12. Distribution and legal boundary

- Server, web, and desktop: `AGPL-3.0-only`.
- Crypto core, protocol surface, and mobile: `Apache-2.0`.
- Documentation: `CC-BY-SA-4.0`.
- Kamori name and brand assets are reserved by the trademark policy.

The project currently has no legal entity. Legal texts and CLA are templates
and public registration must remain closed until an operator has completed
legal review. The public beta is 18+.

Planned artifacts are signed/notarized desktop packages for macOS and Windows,
Linux AppImage/deb plus a signed Flatpak repository, Android Play AAB,
Accrescent APKS and universal APK. The signed iOS IPA is an explicitly enabled
channel and remains unavailable to users until its TestFlight and
physical-device gates pass. Store submission and production signing
credentials are external release steps. Flathub is not an MVP gate.

## 13. Release gates

The repository gate is Rust formatting/check/clippy/tests (including FRB), web,
admin and desktop checks/builds, Flutter analyze/tests plus real Android/iOS
native builds, container builds, and Pulumi Go formatting/vet/tests. Lockfiles
and generated FRB/WASM bindings are committed.

Before a public beta, operators must also execute and record the database PITR
restore exercise, backup verification, supported DAV-client matrix,
signed artifact smoke tests, mobile system-projection tests on physical
devices for every released mobile channel, dependency/license review, and the
legal checklist. Excluded channels must be explicitly recorded as not
applicable in the release evidence rather than silently omitted. No
documentation may claim an independent security audit until one has actually
occurred.
