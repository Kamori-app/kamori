# Kamori security and privacy, in plain language

Status: MVP user contract

[Русская версия](security-and-privacy.ru.md)

## The promise

Kamori encrypts calendar events, tasks, contacts, and attachments on your
device before they are uploaded. The hosted service stores ciphertext and the
signed operation envelopes needed to synchronize it. A server that follows the
protocol does not receive the content keys required to read that material.
Protection from a malicious server is not complete yet; see
[the current limitation](#current-limitation-who-keys-are-encrypted-for).

This is end-to-end encryption, not anonymity. The service must still know that
an account exists, which opaque spaces and devices belong to it, when and in
what order encrypted operations arrive, their exact size, and how much storage
or traffic is used. The size can hint at the kind of edit; Kamori does not
hide the size yet. Network providers can also see that a device connects to
Kamori. Titles, descriptions, contact fields, DAV resource types, and
plaintext attachment names are not intentionally exposed to the service.

## Passwords, devices, and keys

Password authentication uses OPAQUE. The server verifies a login without
storing a password-equivalent database entry that can be used for an offline
guessing attack in the same way as a conventional password hash.

Web passkeys are optional and managed from Security settings. The browser—not
Kamori—offers the available password manager, device, phone, or physical-key
providers. Passkey names are encrypted locally with the account master key
before upload. Adding or deleting a passkey requires a fresh password check
and current TOTP when enabled; names can be changed locally at any time. A user
may remove the final passkey because the independent OPAQUE password login
remains available. Removing a passkey does not revoke already active sessions;
those are managed separately in the session list.

Every approved device has its own signing and encryption keys. Its signature
lets other clients reject operations that were not admitted from an authorized
writer, as long as the server reports the correct device keys. Removing a device
prevents future writes and future key delivery; it cannot erase plaintext that
the device already saw.

After a successful sign-in, a short-lived enrollment grant is bound to one exact
device request. The server enforces that it cannot be reused to substitute
different device keys. The new device obtains current space keys only by
decrypting account-recovery packages locally; a server that follows the protocol
never turns authentication into plaintext-key access.

The web vault encrypts device and space keys in IndexedDB; account lookup
keys are pseudonymous hashes rather than usernames. The web app's items and
unsent edits live in a separate SQLCipher database in the browser (see "Your
data in the browser" below). Local browser unlock is
off by default and requires explicit consent. Its non-exportable WebCrypto key
protects copied storage, but does not make a hardware-binding claim: any code
executing under that origin in the browser profile can request decryption. Desktop and
mobile caches use SQLCipher, with the database key protected by the operating
system. These controls reduce exposure from copied application files, but they
cannot protect an unlocked device that is already controlled by malware or an
attacker.

## Your data in the browser

The web app runs the same sync engine as the desktop and mobile apps, inside
the browser. It keeps your items, their history and the edits not sent yet in
an encrypted SQLCipher database in the browser's private storage for the site
(OPFS). The database key is derived from your account key, so the file is
useless until you sign in to that account. Each account has its own database,
named by a hash of the account rather than your username.

- **Saving is local first.** A save ends as soon as the edit is in this
  database; sending happens in the background. A slow or silent server never
  makes a save wait. Every request to the server gives up after 20 seconds.
- **Several tabs.** One tab of an account runs the engine, and the account's
  other tabs pass their work to it. When that tab closes, another one takes
  over, and an edit is not saved twice. Keys never travel between tabs, and
  two accounts signed in in the same browser never share a database. Signing
  out in one tab stops the account's engine in all of them.
- **The browser may delete data.** Kamori asks the browser to keep its data.
  If the browser refuses, the app shows a warning for as long as the refusal
  lasts: the browser may delete Kamori data, including edits not sent yet,
  when it runs short of space.
- **Private windows.** Where a window gives Kamori no storage, as some private
  windows do, Kamori says so and does not work there; it never keeps your
  data only in memory. A private window that does give storage forgets the
  data when it closes, including edits not sent yet.
- **Storage faults.** If the device's storage fails under the database (a full
  disk, a failing browser storage), Kamori says so in place of the data and
  tries again by itself; the data comes back without a reload once the
  storage works again. Nothing is set aside or deleted for such a fault.
- **Without a network.** While the page is open, edits are saved and wait
  until the network returns. Opening Kamori without a network after a reload
  does not work yet.
- **A database that cannot be read** is set aside, not deleted, and the data
  is loaded again from the server. Kamori sets it aside only when its files
  refuse two reads, never for a fault of the storage itself. Edits that never
  left that database stay in it and are not sent yet; every tab of the
  account says so until you hide the notice. A set-aside database keeps taking
  space in the browser until the account is deleted.
- **Signing out** keeps the encrypted database and its unsent edits for your
  next sign-in, and says when unsent edits stay on this device. It also
  forgets the key that let this browser unlock your data by itself (local
  unlock): the next sign-in here needs your password or your Data Recovery
  Kit. The sign-out is kept on the device, so that every tab of the account
  signs out without asking the server, and no page restores the session by
  itself until you sign in again. If the server cannot be reached, you are
  signed out here all the same, the app says so, and it ends the server
  session when the device is online again. If an edit may not have been saved
  because the session ended, the app says so and asks you to check it after
  you sign in again.
- **The back-forward cache.** A Kamori page that the browser keeps for its
  Back button keeps no key there: it comes back locked, and unlocks again by
  itself only with a working session and local unlock.
- **Edits that wait for new keys** cannot be deleted; a later version of
  Kamori re-encrypts and sends them.
- **Deleting your account** also removes this browser's database for it. If
  that fails, for example because another tab still holds it, Kamori removes
  it the next time it starts, unless you have signed in to that account
  again.

## Current limitation: who keys are encrypted for

Clients encrypt space keys for your other devices and for members using public
keys supplied by the Kamori server. When a browser approves a desktop sign-in,
it encrypts the account master key for a key that also comes from the server.
Clients cannot yet check on their own that these keys belong to the devices and
people you expect.

Someone who only copies the server's database or stored files still gets
ciphertext. A malicious or taken-over server could do more: name its own key as
a recipient and read the data that key unlocks. Clients also cannot yet prove
that the server has shown them the complete history.

A new protocol that closes this gap is planned. Until it ships, do not rely on
Kamori to protect content from an attacker who controls the server.

## Recovery is your responsibility

Registration creates a 24-word data recovery kit. Store it offline, separately
from the device and password manager used for daily access. Kamori support
cannot reconstruct it and cannot decrypt your data without it.

During registration the web app can download a plaintext file named
`kamori-recovery-<random>.txt`. The browser creates it locally; its contents and
filename are never sent to Kamori. The file is a convenience copy, not
encrypted storage: move it out of Downloads into a password manager, encrypted
drive, or offline backup, and never share it.

Recovery replaces the password record, disables TOTP, revokes existing
sessions, passkeys, and devices, and creates a clean device identity. The kit
derives a separate recovery encryption identity; a current HPKE-wrapped copy of
each space key makes the data readable again. If the kit and every approved
device are lost, encrypted data is intentionally unrecoverable.

TOTP backup codes are different: they help complete a normal sign-in but do not
contain data keys and cannot replace the 24-word recovery kit.

## Sharing

Sharing uses a single-use code that expires after a user-selected period from
15 minutes to 7 days. The owner first rotates the space key and checkpoints
current state, so the code delivers the new key, current state, and a
reader/editor role—not earlier epoch history. A reader can decrypt and copy
content; “read only” means the server will not accept that member's writes, not
that plaintext can be made impossible to copy.

Removing a member rotates the key for future operations. It does not make
previously decrypted information disappear from that person's devices or
backups.

## Optional plaintext projections

Kamori's own clients keep the canonical data inside the encrypted model. Two
optional adapters deliberately cross that boundary:

- the desktop DAV bridge decrypts into a local SQLCipher cache and lets a
  chosen calendar or contacts application access it through authenticated
  loopback DAV;
- Android/iOS system projection writes selected decrypted copies to the
  operating system's Calendar or Contacts database after explicit permission.

Kamori itself never writes data into iCloud or any other third-party cloud.
The system calendar is created only in the phone's on-device storage and
checked before every write; an iPhone with iCloud Calendar on usually has no
such storage and then gets no Kamori calendar. Contact copies are paused on
both platforms, because the default contacts account syncs to Google or
iCloud. System copies can still land in device backups (an iCloud backup,
end-to-end encrypted only with Advanced Data Protection; Google backup) and
can be read by other apps with permission. See
[mobile system integration](mobile-system-integration.md).

Those external applications or system stores may create plaintext indexes,
backups, notifications, or cloud copies under their own policies. Leave the
adapter disabled for the strongest isolation. Mobile never runs a localhost
DAV server.

## Telemetry and operations

Product telemetry, crash reporting, and marketing consent are separate and off
until the user explicitly enables each category. Essential server metrics are
limited to aggregate operational counters and do not include content, keys,
tokens, usernames, or per-space labels.

Quotas and emergency traffic breakers can reject new blob transfers while
authentication, encrypted operation sync, recovery, deletion, and
administration stay available. Kamori does not silently turn off the whole
service to control a bandwidth bill.

## What Kamori does not claim

- no protection yet from a malicious or compromised Kamori server;
- no anonymity or traffic-analysis resistance;
- no protection from a compromised, unlocked endpoint;
- no retroactive erasure from former members;
- no completed independent security audit until one is actually commissioned;
- no compatibility guarantee for an untested DAV client;
- no recovery bypass held by the operator.

Security issues should be reported through the private process in
`SECURITY.md`, never through a public issue containing exploit details.
