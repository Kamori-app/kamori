# Owner manual checks

These are the checks that automated tests cannot cover: real keychains, real
browsers and real phones. The owner runs all of them once, after every
completion stage is done and the code has been reviewed for errors. No pull
request waits on them.

Until a check has passed, the path it covers stays marked as "not verified on a
device" in the whitepapers and in the defect register of
the completion design.

Each check names the stage it came from. Record the device, OS version, browser
version and build for every run, and note a failure with the exact text shown.
Use test accounts and test data only: no real data is used before all stages
are done.

## Desktop (macOS)

Run the built app from Finder, not from a terminal.

| Stage | Check | Expected result |
|---|---|---|
| 2В | Sign in, quit the app, start it again. | The app opens signed in, from the cache in the app's local data folder (`.kamori/local-cache.sqlite3`); no new sign-in is asked for. |
| 2В | Turn the network off, then start the app. | The app starts from the cache and shows the data. The DAV bridge listens again. Edits made offline are sent once the network is back. |
| 2В | Connect Apple Calendar (and Contacts) to the DAV bridge with a space where the account is a reader. Try to save an event or a contact there. | The save is refused (403), nothing enters the queue, and the collection shows as read-only. After the role is changed back to editor, the save goes through. |
| 2В | Start a second copy of the app while the first one runs. | The second copy shows "Kamori is already open" and does nothing to the cache. |
| 2В | Remove the `local-cache-key` keychain entry while the cache file stays, then start the app. | The app explains that the cache cannot be read and offers a reset; Cancel is the default. After confirming, the old files are set aside as `.unreadable-<ms>` (never deleted) and sign-in works. With the keychain unavailable rather than missing, no reset is offered. |
| 3 | Start a browser sign-in, and while the app waits for the approval, turn the network off for 30 s, then back on. Approve in the browser. | While offline the app says it has no connection and keeps waiting. The sign-in completes after the network is back. |
| 3 | Connect Apple Calendar to the DAV bridge with a space above its soft log limit. Create a new event there, then delete an existing one. | Saving the new event fails with an error (the bridge answers 507); the deletion goes through. Note whether Apple Calendar keeps showing the refused event (`docs/CAVEATS.md`, C50). |
| 3 | On another device, remove a member from a space so that the removal goes without snapshots (the space is past its storage ceiling). Then start the desktop app offline and connect the network. | No removal notice is shown while offline. After the first catalog cycle with the network, the space shows the standing notice; nothing local is deleted. |

## Web

Run each check in Chromium, in real Safari and in real Firefox, unless the row
names one browser.

| Stage | Check | Expected result |
|---|---|---|
| 2Г | Sign in on the web. | The calendar, tasks and contacts load; the cache lives in the origin's private file system. |
| 2Г | Open the same account in two tabs, edit in each, then close the tab that owns the engine. | The other tab takes over the engine and keeps working; no edit is lost. |
| 2Г | With one account open, sign in to another account in the second tab. | Each tab shows only its own account's data; neither cache is touched by the other account. |
| 2Г | Safari and Firefox, including a private window. | The app works. In a private window, the warning that data is lost when the window closes is shown before anything is saved. |
| 2Г | Refuse persistent storage (`navigator.storage.persist()` returns false). | A warning stays visible while the refusal holds; it can be hidden on the page. |
| 2Г | Freeze a tab for real (background it until the browser freezes it), then return to it. | The engine is handed over on freeze and comes back on resume; no edit is lost. Chromium's `setWebLifecycleState` over CDP does not run this, so it needs a real browser. |
| 2Г | Firefox: turn the network off while the engine worker is running, edit, then turn it back on. | Edits are kept while offline and sent once the network is back. |
| 3 | Invite someone to a space with thousands of items while the upload link is throttled to 1 Mbit/s. Use your own DevTools throttling profile: the ready-made 3G presets are slower than that bound. | The invite is created; no "rotation id is bound" error appears. |
| 3 | In a space above its soft log limit, create an item, edit one, then invite someone. Then delete an item. | Creating, editing and inviting are refused with the explanation, and the typed text stays in the form. The deletion goes through. |

## Mobile

Build with the real Rust bridge: `--dart-define=KAMORI_USE_MOCK_RUST=false`.

| Stage | Check | Expected result |
|---|---|---|
| 2В | Run `integration_test/cache_path_test.dart` on a real Android phone and a real iPhone. | Both tests pass: the relative cache path opens inside the app's own data folder, twice. |
| Projection PR | iPhone with iCloud Calendar **off**: turn on "Show events in Calendar" for a space. | A calendar named "Kamori" appears under "On My iPhone" and is visible in the Calendar app, with the events. |
| Projection PR | iPhone with iCloud Calendar **on** and no "On My iPhone" source: turn the switch on. | The switch is refused with the explanation; no calendar appears in iCloud. |
| Projection PR | iPhone with a Kamori calendar on the device, then turn iCloud Calendar on and choose to merge. | On the next sync Kamori stops writing and shows the notice naming iCloud. Nothing is written to the calendar after that. |
| Projection PR | Same, but choose not to merge, so the local source disappears. | Settings show one calm note that calendar copies are waiting; syncs show no error. Turning iCloud Calendar off again brings the calendar and its events back by themselves. |
| Projection PR | In the notice, tap "Keep calendar". | Calendar switches turn off. Settings show "Kamori calendar in iCloud" with a Delete button and say its events stay in iCloud until then. Deleting removes Kamori's events, and the calendar if nothing else is in it; check on another Apple device that the deletion reached iCloud. |
| Projection PR | In the notice, tap "Delete calendar" on a calendar that also holds an event you added. | Kamori's events are removed, the calendar and your event stay, and the report says so. |
| Projection PR | Android: install a build from before this PR, project contacts, then in Google Contacts merge one copy with your own contact ("Merge and fix"), adding a photo or a note. Update to this build and tap "Remove copies". | The merged card stays and its name is listed. An unchanged copy is removed. Check that nothing else in Google Contacts disappeared. |
| Projection PR | Android: turn on calendar projection. | The Kamori calendar is a local calendar that syncs to no account. On a Samsung or Xiaomi phone, check that the vendor's cloud does not pick it up. |
| 3 | In a space above its soft log limit, create an item, edit one, then invite someone. Then delete an item. | Creating, editing and inviting are refused with the explanation, and the typed text stays in the editor. The deletion goes through. |

Until these mobile checks pass, the iOS calendar channel and the Android
calendar channel stay "not verified on a device".

## Server

| Stage | Check | Expected result |
|---|---|---|
| 3 | On a local server, run `docker compose restart cloud` while a client syncs. | Edits are kept; the client sync goes on after the restart without any action. |
| 7 | Send a 25 MiB key rotation over a slow upload link through the real load balancer and every node in front of Caddy. | It passes. No node in front of Caddy cuts the upload before 11 minutes. |
| 7 | Download a 25 MiB blob over a link slower than about 290 kbit/s, so that it takes longer than 12 minutes. | Caddy's `read_body 12m` does not cut the download; if it does, fix the Caddy setting. |
