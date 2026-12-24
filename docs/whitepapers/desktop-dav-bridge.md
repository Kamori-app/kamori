# Using the Kamori desktop DAV bridge

Status: MVP user and security contract

[Русская версия](desktop-dav-bridge.ru.md)

## What it is

Kamori's desktop bridge lets a compatible calendar or contacts application
work with a local copy of your Kamori data. It is an adapter for existing apps,
not the foundation of Kamori sync. The signed encrypted operation log remains
the source of truth.

The bridge listens only on `127.0.0.1`. That address means “this computer”. It
is not reachable from another device on your Wi-Fi and it is never exposed as
a public cloud DAV endpoint.

You do not need the bridge to use the native Kamori clients. Leave it stopped
unless another desktop application needs CalDAV or CardDAV.

## The simple setup

1. Sign in to the Kamori desktop application.
2. Create or join at least one space.
3. Open **Dashboard** and choose **Start DAV Bridge**.
4. Choose **Set up a DAV app**. Kamori reveals the setup details for 60 seconds.
5. In your calendar or contacts application, choose the option for a custom or
   advanced CalDAV/CardDAV account.
6. Copy the direct Calendar URL or Address Book URL for the space you want.
7. Use the displayed DAV username and the dedicated DAV password.

Passkey sign-in opens `app.kamori.oddbench.org` in your normal browser and shows the
same short code in both places. Approve only when the codes match. Session
tokens are delivered through the expiring device-authorization channel, not
through the browser URL. Unlock a new desktop once with the account password
so its operating-system keychain has the account key; later sign-ins can use
the browser flow.

Do not enter your Kamori account password into a DAV client. The random DAV
password exists only for the local bridge and is stored in the operating
system's secure credential store.

Some clients insist on automatic server discovery instead of accepting a
direct collection URL. Those clients are outside the MVP compatibility set.
Kamori will publish a tested client matrix before the public beta and will not
claim compatibility with an untested client.

## What stays encrypted

Kamori downloads encrypted operations and decrypts them on this computer. The
cloud service never receives DAV passwords or plaintext DAV resources. It does
receive an id for each item. The id of an item first saved through the bridge is
computed from the space id and the file name your DAV client chose, usually the
item's UID, so someone who has the server's records and guesses that name can
confirm that the item is or was there. See
[what the service sees](security-and-privacy.md#what-the-service-sees).

The local materialized cache is protected with SQLCipher and a key kept in the
operating system's secure credential store. A DAV client may create its own
plaintext database, search index, backup, notification, or export. That copy
is controlled by the DAV client and your operating system, not by Kamori's
end-to-end encryption.

For the strongest isolation, use the native Kamori interface and do not connect
a third-party DAV client.

## Starting, stopping, and background sync

Kamori syncs in the background every minute while you are signed in, whether
the bridge runs or not. **Sync Now** runs an immediate cycle. Stopping the
bridge stops only the localhost listener; the encrypted local cache remains
available for the next start.

If you configure Kamori to hide or minimize on close, the bridge keeps running.
Choosing the normal quit behavior exits the process and therefore stops it.

## Where the cache lives, offline, readers and reset

The local cache is a file `.kamori/local-cache.sqlite3` in the application's
own data folder (on macOS `~/Library/Application Support/org.oddbench.kamori/`),
not in whatever folder the app happened to be launched from. Only one Kamori
window can open it: a second launch says that Kamori is already running and
does not touch the cache.

After you have signed in once, Kamori starts without a network. It shows the
spaces it has, says that it is offline, and, if the bridge was on, listens
again so that your calendar application keeps working. Changes made through
the bridge wait in a queue and are sent when the network returns. A network
fault, a timeout, an error of the service or a captive portal never signs you
out. Kamori signs you out only when the service says that your session has
ended, or when the system keychain has lost what the session needs: the device
identity, the account key or the bridge credentials. Then you sign in again.

If you are a reader of a space, the bridge shows it to your DAV client as
read-only and refuses changes with `403`. Nothing is queued. If your role
changes to editor, writing works again after the next sync with the server
(within about a minute), without reconnecting the client.

If the key of the cache is lost, Kamori does not create a new key next to the old
file and does not delete anything. After you confirm a reset, the old files
are set aside next to the cache under a name ending in `.unreadable-` and a
number, and you sign in with an empty cache. If the system keychain itself is
unavailable, Kamori offers no reset: fix the keychain and start again. The
state screen shows every space and the edits that are stuck, and lets you retry
or delete a blocked edit.

## Password rotation

If a DAV password was exposed or copied to the wrong application:

1. Open **Set up a DAV app**.
2. Choose **Rotate password** and confirm.
3. Update every DAV client that should retain access.

The old password stops working at once, also while the bridge is running; you
do not need to restart it. Rotation does not change your Kamori account
password, encryption keys, or recovery kit.

## Safe removal

Remove the CalDAV/CardDAV account from the third-party application first if you
also want that application's plaintext cache removed. Then stop the bridge.
Signing out of Kamori stops the bridge and the background sync, removes the
session from the system keychain and the spaces' keys from the local cache, and
asks the Kamori service to revoke the session. Your data stays on this computer
in the encrypted local cache, whose key stays in the system keychain, and edits
that were not sent yet stay in the queue until you sign in again: signing out
loses nothing.

Deleting a third-party DAV account does not delete the canonical Kamori space.
Deleting an individual resource while the bridge is connected does create a
signed Kamori tombstone after the client's revision check succeeds.

## Current compatibility boundary

The MVP supports authenticated direct collection URLs, discovery within that
collection, reads, conditional writes, and conditional deletes. It does not
yet promise every optional CalDAV/CardDAV extension, scheduling, or every
client's proprietary discovery flow. An automated black-box protocol suite
checks the supported contract over a real loopback HTTP listener on every full
CI run. The separate compatibility matrix against named third-party clients
remains an explicit public-beta exit criterion in the roadmap.
