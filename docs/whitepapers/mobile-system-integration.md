# Kamori mobile system integration

Status: MVP product and privacy contract. The calendar channels are not
verified on a device yet, neither on a real iPhone nor on a real Android phone
(see "Where the system copies live").

[Русская версия](mobile-system-integration.ru.md)

## The short version

Kamori provides its own calendar, task, and contact screens on Android and iOS.
They include task completion, due time, priority, notes and reminders;
recurring calendar/date views and rich event details; and searchable,
sortable contacts with structured names and multiple labeled contact methods
and addresses. You do not need to install a profile, configure a DAV account,
keep the app open, or connect another app to `127.0.0.1`.

If you want Kamori events to appear in the phone's built-in Calendar app,
Kamori can create an optional system projection. The app asks first. You can
decline and continue using Kamori normally. Showing people in the built-in
Contacts app is paused for now (see "Contacts are paused").

Kamori itself never writes data into iCloud or any other third-party cloud.
System copies on the device may land in device backups; the app warns about
this when you turn integration on.

## Why Kamori does not run a local server on phones

Mobile operating systems suspend background applications. A localhost DAV
server can therefore disappear exactly when Calendar or Contacts tries to use
it. Keeping such a server alive also consumes battery and creates confusing
network and credential setup.

Kamori instead uses the operating system's supported data APIs and scheduled
background work:

- Android uses the Calendar and Contacts provider APIs and scheduled
  WorkManager synchronization.
- iOS uses EventKit and Contacts after the user grants access.
- Kamori's encrypted operation log remains the source of truth. System stores
  are projections, not an encryption or synchronization backend.

This is more reliable, needs no localhost password, and matches the security
model of each platform.

## What happens when integration is enabled

1. Kamori explains which system data category it wants to use.
2. Android or iOS shows its own permission prompt.
3. Kamori creates a clearly named Kamori calendar in the phone's on-device
   storage and tracks each event copy individually.
4. Remote changes are decrypted on the device and projected to the enabled
   system store.
5. Changes made in Kamori still become signed encrypted operations and enter
   the durable local outbox before upload.

Kamori records the opt-in before it starts copying plaintext. If projection is
interrupted, the collection remains shown as enabled and the next sync resumes
reconciliation; the UI never reports the integration as disabled while tracked
copies may already exist.

For enabled calendars, the system copy includes title, all-day or timed range,
location, description, supported recurrence, and one reminder. Categories,
favorite state, task data, and fields unsupported by the target OS remain
available in Kamori without being forced into a lossy system field.

Kamori never sends plaintext calendar entries, tasks, or contacts to the
Kamori service.

## Your choices

You choose for each space whether to expose its events to the system. A denial
does not block login, offline use, sharing, export, or the native Kamori
interface. Permissions can be changed later in Kamori settings or the operating
system's settings. The contacts option is shown but cannot be turned on yet,
with an explanation.

Tasks remain inside Kamori for the MVP because Android and iOS do not offer one
shared system reminders interface with equivalent behavior.

Disabling integration stops future projection work. Kamori then offers a clear
choice to keep or remove the already projected system data; it does not delete
system data silently.

## Important privacy boundary

End-to-end encryption protects data while it is stored by or transported
through Kamori services. Once you choose system integration, decrypted copies
exist in the phone's Calendar or Contacts database. They are then subject to
the device lock, operating-system backups, other apps with permission, and any
separate accounts configured in those system apps.

Two of these reach beyond the phone, and the enable dialog names both:

- **Device backups.** The system copies are part of the phone's backup. On
  iOS an iCloud backup keeps them with Apple; they are end-to-end encrypted
  there only when Advanced Data Protection is on. On Android, Google backup
  stores them with Google. Turning the backup on or off is the owner's
  setting, not Kamori's.
- **Other apps.** Any app that you allow to read Calendar or Contacts can read
  the copies, and may store or send them under its own policy.

For the strongest isolation, use the Kamori app without system projection.

## Where the system copies live

Kamori itself never writes data into iCloud or any other third-party cloud.

- **iOS calendar.** Kamori creates its calendar only in the on-device source
  ("On My iPhone"), by naming that source explicitly. It reads the calendar
  back after creating it and checks on every run, before any write, that the
  calendar is still on the device only, because iOS can move local calendars
  into iCloud when iCloud Calendar is turned on. The calendar is named just
  "Kamori", with nothing from the account in its name; Kamori knows its
  calendars only by the identifier it saved, never by name. Two accounts on
  one phone get two calendars named "Kamori". If iOS moves the calendar into
  iCloud under a new identifier, Kamori recognises it only when it is named
  "Kamori" and holds an event with Kamori's mark, reading just the months of
  Kamori's own events. It then pauses and shows the notice as for any Kamori
  calendar found in a cloud, and never writes to it. A calendar of yours that
  is merely named "Kamori" is ignored.
- **No on-device source.** With iCloud Calendar on, an iPhone usually offers
  no on-device source. Kamori then creates no calendar and explains why; the
  events stay available in Kamori. Most iPhones that use iCloud Calendar
  therefore get no Kamori calendar in the system app. This is accepted. If the
  source disappears later, for example when iCloud Calendar is turned on
  without merging, syncs show no error: settings show one calm note, Kamori
  tries again on each sync, and the calendar comes back by itself once an
  on-device source exists again. It never falls back to iCloud. The same quiet
  wait follows when iOS refuses to save the calendar into the on-device
  source. If iOS saves the new calendar somewhere else, Kamori deletes it at
  once and creates none again until the phone's calendar sources change; a
  stray calendar it cannot delete appears in settings with a delete action.
- **Kamori calendar found in a cloud.** If the Kamori calendar turns up in
  iCloud or another synced account, Kamori stops writing to it at once and
  shows a notice. You choose to keep that calendar or to delete it. Deleting
  removes the events that still carry Kamori's mark, even if they were moved
  or renamed, and the calendar itself only if nothing else is left in it.
  Copies of events Kamori still has are found wherever they are dated. The
  check for anything else stops at the first event without the mark, so copies
  of events deleted from Kamori meanwhile may stay with the calendar; the
  report says so. Keeping turns calendar copies off for all spaces, but
  Kamori remembers the calendar: settings keep a "Kamori calendar in iCloud"
  line with a delete action, and its events stay in iCloud until you use it.
  Nothing is deleted unless you choose it.
- **Android calendar.** The calendar is created in the local account type
  (`ACCOUNT_TYPE_LOCAL`), which no account syncs on stock Android. Vendor
  clouds (Samsung, Xiaomi) are not checked yet. A later stage moves it to
  Kamori's own account on the phone.
- **Event changes.** Kamori updates or deletes an event copy only while it is
  in the verified Kamori calendar. A copy found anywhere else is left alone.

Status: the iOS and Android checks are covered by automated tests against the
plugin channels, not yet by a run on a real iPhone with iCloud Calendar on and
off or on a real Android phone. Until then, treat both calendar channels as not
verified on a device. The checks are listed in
[`docs/runbooks/owner-manual-checks.md`](../runbooks/owner-manual-checks.md).

## Contacts are paused

Earlier builds wrote contact copies into the phone's default contacts account.
On most phones that account syncs to Google or iCloud, so the copies could
reach a third-party cloud. Android may also merge a copy with one of your own
contacts into a single card. Kamori has therefore stopped writing contact
copies on both platforms until it has a separate store of its own on the phone
(Android: its own account; iOS: a contact provider).

If copies already exist, Kamori keeps them where they are and shows a notice
until you decide:

- **Keep copies.** Nothing changes in Contacts; Kamori no longer updates them.
- **Remove copies.** On Android, Kamori deletes only a card that consists of
  a single contact whose content is exactly what Kamori wrote: the same name,
  phones, emails, addresses, company, website, birthday and note, no photo and
  nothing else. Deleting such a card loses nothing that is not in Kamori. A
  card in which anything was added or changed, or which is linked with another
  contact, is left alone and you get its name to delete it yourself. On iPhone, Kamori cannot see whether a copy was linked with
  your own contact, so it deletes nothing itself and lists the cards instead.

Removal from a cloud is not guaranteed. A deletion on the phone reaches a
synced account only on its next sync, Google keeps deleted contacts in its
trash for 30 days, and what other apps or backups already copied stays there.

## Editing and deletion in the MVP

The first release intentionally uses a one-way Kamori-to-system projection.
Edit encrypted source data in Kamori. Direct edits to a projected Calendar or
Contacts copy are not imported and can be replaced by the next projection.
This keeps the encrypted operation log authoritative and avoids silently
turning unrelated provider changes into Kamori writes. Bidirectional provider
import remains a post-MVP roadmap item and requires explicit conflict UX.

Kamori assigns stable identifiers to projected objects and avoids duplicating
them across sync runs. Deletion in Kamori creates a tombstone operation and
removes the tracked event copy from the verified Kamori calendar. Offline deletion remains in the local outbox
until acknowledged. Removing the app or revoking permission does not pretend
that unsynchronized edits were uploaded.

## DAV remains available on desktop

Desktop Kamori can expose an authenticated localhost CalDAV/CardDAV bridge for
legacy desktop applications. That bridge is an adapter over the same canonical
encrypted data and uses a separate random DAV credential. It is intentionally
not part of the Android or iOS architecture.
