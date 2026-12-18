import 'package:kamori_mobile/src/services/secure_storage_options.dart';
import 'dart:convert';
import 'dart:io';

import 'package:collection/collection.dart';
import 'package:crypto/crypto.dart';
import 'package:device_calendar_plus/device_calendar_plus.dart' hide Event;
import 'package:device_calendar_plus/device_calendar_plus.dart' as calendar
    show Event;
import 'package:flutter/foundation.dart';
import 'package:flutter_contacts/flutter_contacts.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'package:kamori_mobile/src/models/bridge_models.dart';

/// The phone platform whose system stores receive the copies.
enum ProjectionPlatform { android, ios }

/// Why Kamori refused to write or remove a system copy. The app shows a
/// translated explanation for each code.
enum SystemProjectionRefusalCode {
  /// Contact copies are paused until Kamori has a store of its own (stage 5):
  /// the default contacts account syncs to Google or iCloud.
  contactsUnavailable,

  /// Removing paused contact copies needs the Contacts permission.
  contactsPermission,

  /// The phone offers no on-device calendar source. Typical for an iPhone
  /// with iCloud Calendar turned on.
  noLocalCalendarSource,

  /// The Kamori calendar is no longer on the device only; projection paused.
  calendarNotLocal,

  /// Projection is paused until the owner keeps or deletes that calendar.
  calendarPaused,

  /// The phone failed to create the calendar for another reason (not the
  /// iCloud case); Kamori tries again on the next sync.
  calendarCreateFailed,
}

class SystemProjectionRefusal implements Exception {
  const SystemProjectionRefusal(this.code);

  final SystemProjectionRefusalCode code;

  @override
  String toString() => 'SystemProjectionRefusal(${code.name})';
}

class SystemProjectionSettings {
  const SystemProjectionSettings({
    required this.calendarCollectionIds,
    required this.pausedContactsCollectionIds,
    this.pausedCalendarSource,
    this.keptCalendars = const [],
    this.calendarWaitingForLocalSource = false,
    this.calendarCreateFailed = false,
  });

  final Set<String> calendarCollectionIds;

  /// Spaces whose contact copies stay on the phone but are no longer updated.
  final Set<String> pausedContactsCollectionIds;

  /// Where the Kamori calendar was found outside the device (for example
  /// "iCloud"); null while calendar projection is not paused.
  final String? pausedCalendarSource;

  /// Cloud calendars the owner chose to keep. Kamori no longer writes to
  /// them, but remembers them so the owner can delete them at any time.
  final List<KeptCalendar> keptCalendars;

  /// The phone has no on-device calendar source right now. Projection waits
  /// quietly and resumes by itself once one exists again.
  final bool calendarWaitingForLocalSource;

  /// The last try to create the calendar failed for a reason other than a
  /// missing on-device source; the next sync tries again.
  final bool calendarCreateFailed;
}

/// A Kamori calendar outside the device that the owner chose to keep.
class KeptCalendar {
  const KeptCalendar({required this.calendarId, required this.source});

  final String calendarId;

  /// The account that holds it, for example "iCloud".
  final String source;
}

/// What happened to paused contact copies when the owner asked to remove them.
class ContactCopyRemoval {
  const ContactCopyRemoval({
    required this.removed,
    required this.keptNames,
    required this.notFound,
  });

  /// Cards that consisted of the single Kamori copy and were deleted.
  final int removed;

  /// Cards left for the owner to remove by hand: merged with other contacts,
  /// changed since, or not verifiable on this platform.
  final List<String> keptNames;

  /// Copies no longer found under their card; they may have been merged.
  final int notFound;
}

/// What happened when the owner asked to delete the paused Kamori calendar.
class CalendarRemoval {
  const CalendarRemoval({
    required this.calendarFound,
    required this.calendarDeleted,
    required this.eventsRemoved,
    required this.ownerEventsLeft,
  });

  /// False when the calendar was already gone from the phone.
  final bool calendarFound;
  final bool calendarDeleted;
  final int eventsRemoved;

  /// The calendar holds an event Kamori did not write or the owner changed.
  /// The search stops there, so later Kamori copies may remain too.
  final bool ownerEventsLeft;
}

abstract class SystemProjectionService {
  void configureAccount({
    required String cloudBaseUrl,
    required String username,
  });

  Future<SystemProjectionSettings> readSettings();

  Future<void> enableCalendar(String collectionId, List<PimItem> items);

  /// Always refuses until stage 5; kept so every entry point is blocked here.
  Future<void> enableContacts(String collectionId, List<PimItem> items);

  Future<void> disableCalendar(
    String collectionId, {
    required bool removeProjectedData,
  });

  /// Ends the contacts pause and leaves every copy where it is.
  Future<void> keepPausedContactCopies();

  /// Deletes only cards that consist of one verified Kamori copy.
  Future<ContactCopyRemoval> removePausedContactCopies(List<PimItem> items);

  /// Ends the calendar pause and stops writing; the calendar and its events
  /// stay where they are and the calendar is remembered as kept.
  Future<void> keepPausedCalendar();

  /// Deletes Kamori's events from the paused calendar, and the calendar itself
  /// once nothing else is left in it.
  /// [items] are Kamori's events: their dates show where copies are.
  Future<CalendarRemoval> removePausedCalendar(List<PimItem> items);

  /// The same for a calendar kept earlier; it is forgotten afterwards.
  Future<CalendarRemoval> removeKeptCalendar(
    String calendarId,
    List<PimItem> items,
  );

  Future<void> projectEnabled(List<PimItem> items);
}

/// Opt-in projection from Kamori's encrypted local state into OS data stores.
///
/// The system stores contain plaintext by design. They are never treated as the
/// sync source of truth and no permission prompt is shown until an explicit
/// enable action reaches this service.
///
/// Kamori itself never writes into iCloud or another third-party cloud: the
/// calendar is created only in the on-device source and checked on every run,
/// and contact copies are paused because the default contacts account syncs.
class NativeSystemProjectionService implements SystemProjectionService {
  NativeSystemProjectionService({
    FlutterSecureStorage? storage,
    ProjectionPlatform? platform,
  })  : _storage = storage ?? const FlutterSecureStorage(),
        _platform = platform ??
            (Platform.isIOS
                ? ProjectionPlatform.ios
                : ProjectionPlatform.android);

  static const _calendarCollectionsKey =
      'kamori.projection.calendar.collections.v2';
  // Holds the spaces whose contact copies are paused on the phone.
  static const _contactsCollectionsKey =
      'kamori.projection.contacts.collections.v2';
  static const _calendarIdKey = 'kamori.projection.calendar.id';
  static const _calendarPauseKey = 'kamori.projection.calendar.paused';
  static const _calendarKeptKey = 'kamori.projection.calendar.kept';
  static const _calendarWaitingKey = 'kamori.projection.calendar.waiting';
  static const _createFailed = 'create-failed';
  // Stored in place of a fingerprint when the sources could not be read.
  static const _unknownSources = 'unknown';
  // The calendar sources of the phone when iOS last saved a new calendar
  // outside the device; no new calendar is created until they change.
  static const _calendarMisplacedSourcesKey =
      'kamori.projection.calendar.misplaced-sources';
  static const _eventMapKey = 'kamori.projection.calendar.events';
  static const _contactMapKey = 'kamori.projection.contacts.items';
  static const _descriptionPrefix = 'Kamori encrypted projection';
  // CalendarContract.ACCOUNT_TYPE_LOCAL: never synced by any account.
  static const _androidLocalAccountType = 'LOCAL';
  static const _androidLocalAccountName = 'local';
  static const _iosOptions = IOSOptions(
    accessibility: KeychainAccessibility.first_unlock_this_device,
  );

  final FlutterSecureStorage _storage;
  final ProjectionPlatform _platform;
  final DeviceCalendar _calendar = DeviceCalendar.instance;
  String? _accountScope;

  @override
  void configureAccount({
    required String cloudBaseUrl,
    required String username,
  }) {
    _accountScope = sha256
        .convert(utf8.encode('${cloudBaseUrl.trim()}\n${username.trim()}'))
        .toString();
  }

  @override
  Future<SystemProjectionSettings> readSettings() async {
    final waiting = await _read(_calendarWaitingKey);
    return SystemProjectionSettings(
      calendarCollectionIds: await _readSet(_calendarCollectionsKey),
      pausedContactsCollectionIds: await _readSet(_contactsCollectionsKey),
      pausedCalendarSource: (await _readCalendarPause())?.source,
      keptCalendars: [
        for (final kept in await _readKeptCalendars())
          KeptCalendar(calendarId: kept.calendarId, source: kept.source),
      ],
      calendarWaitingForLocalSource:
          waiting != null && waiting != _createFailed,
      calendarCreateFailed: waiting == _createFailed,
    );
  }

  @override
  Future<void> enableCalendar(
    String collectionId,
    List<PimItem> items,
  ) async {
    // A lossy recurrence set is refused before any prompt or provider call.
    final unsupported = items.firstWhereOrNull((item) =>
        item.spaceId == collectionId &&
        item.kind == PimItemKind.calendarEvent &&
        !item.conflict &&
        _hasUnsupportedRecurrenceSet(item));
    if (unsupported != null) {
      throw FormatException(
          'Cannot project “${unsupported.title}”: imported recurrence exceptions are not supported by the system calendar. Original calendar data remains in Kamori.');
    }
    if (await _readCalendarPause() != null) {
      throw const SystemProjectionRefusal(
          SystemProjectionRefusalCode.calendarPaused);
    }
    final status = await _calendar.requestPermissions(
      level: CalendarAccessLevel.full,
    );
    if (status != CalendarPermissionStatus.granted) {
      throw StateError('Calendar permission was not granted.');
    }
    for (final item in items.where(
      (item) =>
          item.spaceId == collectionId &&
          item.kind == PimItemKind.calendarEvent &&
          !item.conflict &&
          item.recurrenceRule?.isNotEmpty == true,
    )) {
      _parseSystemRecurrence(item);
    }
    // The on-device calendar must exist before the space counts as enabled,
    // so a refused enable never leaves a switch on that every sync retries.
    await _resolveCalendarId(create: true, items: items);
    final enabled = await _readSet(_calendarCollectionsKey);
    enabled.add(collectionId);
    await _writeSet(_calendarCollectionsKey, enabled);
    await _projectCalendar(items, {collectionId});
  }

  @override
  Future<void> enableContacts(
    String collectionId,
    List<PimItem> items,
  ) async {
    // The default contacts account syncs to Google or iCloud, and Android may
    // merge a copy with the owner's own card. Until Kamori has a contacts store
    // of its own (stage 5), no contact copy is written.
    throw const SystemProjectionRefusal(
        SystemProjectionRefusalCode.contactsUnavailable);
  }

  @override
  Future<void> disableCalendar(
    String collectionId, {
    required bool removeProjectedData,
  }) async {
    final mapping = await _readMap(_eventMapKey);
    // While paused, the calendar is outside the device: only the owner's
    // choice in the notice may delete from it, and it still finds the copies.
    final paused = await _readCalendarPause() != null;
    if (removeProjectedData && !paused) {
      final calendarId = await _read(_calendarIdKey);
      final keys = mapping.keys
          .where((key) => key.startsWith('$collectionId/'))
          .toList(growable: false);
      for (final key in keys) {
        final id = mapping[key];
        if (id != null && calendarId != null) {
          final existing = await _calendar.getEvent(id);
          // Only an event still in the Kamori calendar is Kamori's to delete.
          if (existing != null && existing.calendarId == calendarId) {
            await _deleteSystemEvent(existing);
          }
        }
        mapping.remove(key);
        await _writeMap(_eventMapKey, mapping);
      }
    }
    final enabled = await _readSet(_calendarCollectionsKey);
    enabled.remove(collectionId);
    await _writeSet(_calendarCollectionsKey, enabled);
    if (enabled.isEmpty) await _delete(_calendarWaitingKey);
  }

  @override
  Future<void> keepPausedContactCopies() =>
      _writeSet(_contactsCollectionsKey, <String>{});

  @override
  Future<ContactCopyRemoval> removePausedContactCopies(
    List<PimItem> items,
  ) async {
    final paused = await _readSet(_contactsCollectionsKey);
    final mapping = await _readMap(_contactMapKey);
    bool isPaused(String key) =>
        paused.any((collectionId) => key.startsWith('$collectionId/'));
    final keys = mapping.keys.where(isPaused).toList(growable: false);
    var removed = 0;
    var notFound = 0;
    final kept = <String>[];
    if (keys.isNotEmpty) {
      final status = await FlutterContacts.permissions.request(
        PermissionType.readWrite,
      );
      if (status != PermissionStatus.granted &&
          status != PermissionStatus.limited) {
        throw const SystemProjectionRefusal(
            SystemProjectionRefusalCode.contactsPermission);
      }
      final itemsByKey = {
        for (final item in items)
          if (item.kind == PimItemKind.contact && !item.conflict)
            _itemKey(item): item,
      };
      for (final key in keys) {
        final contactId = mapping[key]!;
        final card = await _findContact(
          contactId,
          // Every property, the photo included: a card is deleted only when
          // it holds nothing beyond what Kamori wrote.
          properties: const {
            ...ContactProperties.allProperties,
            ContactProperty.photoThumbnail,
          },
        );
        if (card == null) {
          notFound += 1;
          mapping.remove(key);
          await _writeMap(_contactMapKey, mapping);
          continue;
        }
        if (_isSoleKamoriCopy(card, itemsByKey[key])) {
          await FlutterContacts.delete(contactId);
          removed += 1;
          mapping.remove(key);
          await _writeMap(_contactMapKey, mapping);
          continue;
        }
        kept.add(_cardName(card));
      }
    }
    // A space stays paused, and the notice stays visible, while any of its
    // copies still waits for the owner.
    paused.removeWhere((collectionId) =>
        !mapping.keys.any((key) => key.startsWith('$collectionId/')));
    await _writeSet(_contactsCollectionsKey, paused);
    return ContactCopyRemoval(
      removed: removed,
      keptNames: kept,
      notFound: notFound,
    );
  }

  /// Whether deleting [card] removes exactly one raw contact whose content is
  /// exactly what Kamori wrote for [item]: nothing added, nothing changed.
  bool _isSoleKamoriCopy(Contact card, PimItem? item) {
    // iOS links cards without saying which contacts a card is made of, so a
    // delete could take the owner's own contact with it. Only Android lists
    // the raw contacts of a card.
    if (_platform != ProjectionPlatform.android || item == null) return false;
    final rawContacts = card.android?.identifiers?.rawContacts;
    if (rawContacts == null || rawContacts.length != 1) return false;
    // Copies carry no owner mark, and the owner may have merged a Google
    // contact into the copy. A card whose content equals the Kamori copy in
    // every property loses nothing when deleted, whoever's raw contact it is.
    final photo = card.photo;
    if (photo != null && (photo.thumbnail != null || photo.fullSize != null)) {
      return false;
    }
    final android = card.android;
    if (android?.isFavorite == true ||
        android?.sendToVoicemail == true ||
        (android?.customRingtone?.isNotEmpty ?? false)) {
      return false;
    }
    final expected = _kamoriContact(item);
    const lists = ListEquality<String>();
    return _canonical(card.name?.toJson()) ==
            _canonical(expected.name?.toJson()) &&
        lists.equals(_canonicalAll(card.phones.map((e) => e.toJson())),
            _canonicalAll(expected.phones.map((e) => e.toJson()))) &&
        lists.equals(_canonicalAll(card.emails.map((e) => e.toJson())),
            _canonicalAll(expected.emails.map((e) => e.toJson()))) &&
        lists.equals(_canonicalAll(card.addresses.map((e) => e.toJson())),
            _canonicalAll(expected.addresses.map((e) => e.toJson()))) &&
        lists.equals(_canonicalAll(card.organizations.map((e) => e.toJson())),
            _canonicalAll(expected.organizations.map((e) => e.toJson()))) &&
        lists.equals(_canonicalAll(card.websites.map((e) => e.toJson())),
            _canonicalAll(expected.websites.map((e) => e.toJson()))) &&
        lists.equals(_canonicalAll(card.events.map((e) => e.toJson())),
            _canonicalAll(expected.events.map((e) => e.toJson()))) &&
        lists.equals(_canonicalAll(card.notes.map((e) => e.toJson())),
            _canonicalAll(expected.notes.map((e) => e.toJson()))) &&
        card.socialMedias.isEmpty &&
        card.relations.isEmpty;
  }

  /// The contact an earlier build wrote for [item] on Android.
  Contact _kamoriContact(PimItem item) {
    String? optional(String? value) =>
        value == null || value.trim().isEmpty ? null : value;
    final birthday = DateTime.tryParse(item.birthday ?? '');
    return Contact(
      name: Name(
        first: item.givenName.isEmpty ? item.title : item.givenName,
        middle: optional(item.middleName),
        last: optional(item.familyName),
        prefix: optional(item.namePrefix),
        suffix: optional(item.nameSuffix),
      ),
      phones: [
        for (final phone in item.phones)
          if (phone.value.trim().isNotEmpty)
            Phone(number: phone.value.trim(), label: _phoneLabel(phone.label)),
      ],
      emails: [
        for (final email in item.emails)
          if (email.value.trim().isNotEmpty)
            Email(address: email.value.trim(), label: _emailLabel(email.label)),
      ],
      addresses: [
        for (final address in item.addresses)
          Address(
            street: address.street,
            city: address.locality,
            state: address.region,
            postalCode: address.postalCode,
            country: address.country,
            label: _addressLabel(address.label),
          ),
      ],
      organizations: [
        if (item.organization?.trim().isNotEmpty == true ||
            item.jobTitle?.trim().isNotEmpty == true)
          Organization(name: item.organization, jobTitle: item.jobTitle),
      ],
      websites: [
        if (item.url?.trim().isNotEmpty == true) Website(url: item.url!.trim()),
      ],
      events: [
        if (birthday != null)
          Event(
            year: birthday.year,
            month: birthday.month,
            day: birthday.day,
            label: const Label(EventLabel.birthday),
          ),
      ],
      notes: [
        if (item.notes?.trim().isNotEmpty == true)
          Note(note: item.notes!.trim()),
      ],
    );
  }

  // Values the system derives or attaches by itself; the owner adds none.
  static const _derivedKeys = {
    'metadata',
    'normalizedNumber',
    'isPrimary',
    'formatted',
  };

  /// A stable text for one property: derived and empty values dropped,
  /// keys sorted, text trimmed.
  String _canonical(Map<String, dynamic>? json) {
    if (json == null) return '';
    Object? clean(Object? value) {
      if (value is Map) {
        final keys = value.keys.map((key) => '$key').toList()..sort();
        final result = <String, Object?>{};
        for (final key in keys) {
          if (_derivedKeys.contains(key)) continue;
          final cleaned = clean(value[key]);
          if (cleaned == null) continue;
          result[key] = cleaned;
        }
        return result.isEmpty ? null : result;
      }
      if (value is String) {
        final trimmed = value.trim();
        return trimmed.isEmpty ? null : trimmed;
      }
      if (value is List) {
        final items = value.map(clean).whereType<Object>().toList();
        return items.isEmpty ? null : items;
      }
      return value;
    }

    return jsonEncode(clean(json));
  }

  List<String> _canonicalAll(Iterable<Map<String, dynamic>> entries) =>
      entries.map(_canonical).toList()..sort();

  Label<EmailLabel> _emailLabel(String value) => switch (value.toLowerCase()) {
        'home' => const Label(EmailLabel.home),
        'work' => const Label(EmailLabel.work),
        'mobile' => const Label(EmailLabel.mobile),
        'school' => const Label(EmailLabel.school),
        'other' || '' => const Label(EmailLabel.other),
        _ => Label(EmailLabel.custom, value),
      };

  Label<PhoneLabel> _phoneLabel(String value) => switch (value.toLowerCase()) {
        'home' => const Label(PhoneLabel.home),
        'work' => const Label(PhoneLabel.work),
        'mobile' || 'cell' => const Label(PhoneLabel.mobile),
        'fax' => const Label(PhoneLabel.workFax),
        'other' || '' => const Label(PhoneLabel.other),
        _ => Label(PhoneLabel.custom, value),
      };

  Label<AddressLabel> _addressLabel(String value) =>
      switch (value.toLowerCase()) {
        'home' => const Label(AddressLabel.home),
        'work' => const Label(AddressLabel.work),
        'other' || '' => const Label(AddressLabel.other),
        _ => Label(AddressLabel.custom, value),
      };

  String _cardName(Contact card) {
    final display = card.displayName?.trim();
    if (display != null && display.isNotEmpty) return display;
    final name = [card.name?.first, card.name?.last]
        .whereType<String>()
        .map((part) => part.trim())
        .where((part) => part.isNotEmpty)
        .join(' ');
    return name.isEmpty ? '—' : name;
  }

  @override
  Future<void> keepPausedCalendar() async {
    final pause = await _readCalendarPause();
    if (pause != null) {
      // Remembered first: an interrupted call leaves the notice, never a
      // forgotten cloud calendar.
      final kept = await _readKeptCalendars();
      if (!kept.any((entry) => entry.calendarId == pause.calendarId)) {
        kept.add(pause);
        await _writeKeptCalendars(kept);
      }
    }
    await _clearCalendarState();
  }

  @override
  Future<CalendarRemoval> removePausedCalendar(List<PimItem> items) async {
    final pause = await _readCalendarPause();
    final calendarId = pause?.calendarId ?? await _read(_calendarIdKey);
    final report = calendarId == null
        ? const CalendarRemoval(
            calendarFound: false,
            calendarDeleted: false,
            eventsRemoved: 0,
            ownerEventsLeft: false)
        : await _removeCalendar(
            calendarId, await _readMap(_eventMapKey), items);
    // A calendar that stays in the cloud stays remembered, so settings keep
    // offering to delete it (owner decision 25).
    if (calendarId != null && report.calendarFound && !report.calendarDeleted) {
      await _rememberKeptCalendar(calendarId, pause?.source ?? '');
    }
    await _clearCalendarState();
    return report;
  }

  Future<void> _rememberKeptCalendar(String calendarId, String source) async {
    final kept = await _readKeptCalendars();
    if (kept.any((entry) => entry.calendarId == calendarId)) return;
    kept.add((calendarId: calendarId, source: source));
    await _writeKeptCalendars(kept);
  }

  @override
  Future<CalendarRemoval> removeKeptCalendar(
    String calendarId,
    List<PimItem> items,
  ) async {
    final report = await _removeCalendar(calendarId, const {}, items);
    if (report.calendarFound && !report.calendarDeleted) return report;
    final kept = await _readKeptCalendars()
      ..removeWhere((entry) => entry.calendarId == calendarId);
    await _writeKeptCalendars(kept);
    return report;
  }

  /// Deletes every event with the Kamori mark from [calendarId], then the
  /// calendar if nothing else is in it.
  Future<CalendarRemoval> _removeCalendar(
    String calendarId,
    Map<String, String> mapping,
    List<PimItem> items,
  ) async {
    final calendars = await _calendar.listCalendars();
    if (!calendars.any((entry) => entry.id == calendarId)) {
      return const CalendarRemoval(
          calendarFound: false,
          calendarDeleted: false,
          eventsRemoved: 0,
          ownerEventsLeft: false);
    }
    bool isKamori(calendar.Event event) =>
        event.calendarId == calendarId &&
        event.description?.startsWith(_descriptionPrefix) == true;
    var removed = 0;
    // Fast path: the identifiers Kamori stored, while they still hold.
    for (final eventId in mapping.values.toSet()) {
      final event = await _calendar.getEvent(eventId);
      // Events the owner edited lose the Kamori mark and are kept.
      if (event != null && isKamori(event) && await _deleteSystemEvent(event)) {
        removed += 1;
      }
    }
    // A move to a cloud may give events new identifiers, so copies are found
    // by the Kamori mark. First every month that holds the start of a Kamori
    // event is read in full, whatever else is there: an occurrence of a series
    // deletes the whole series, so its other occurrences are skipped.
    final deleted = <String>{};
    Future<bool> sweep(DateTime start, DateTime end) async {
      final events =
          await _calendar.listEvents(start, end, calendarIds: [calendarId]);
      var owner = false;
      for (final event in events) {
        if (deleted.contains(event.eventId)) continue;
        if (isKamori(event)) {
          // An edited occurrence listed on its own may already have gone
          // with its series; it is not counted twice.
          if (await _deleteSystemEvent(event)) removed += 1;
          deleted.add(event.eventId);
        } else {
          owner = true;
        }
      }
      return owner;
    }

    for (final month in _itemMonths(items)) {
      await sweep(month, DateTime.utc(month.year, month.month + 1));
    }
    // Then the leftover check reads the calendar a year at a time, deletes
    // marked copies of items Kamori no longer has, and stops at the first
    // event that is not Kamori's: the calendar stays anyway, and reading on
    // would expand that event's repeats across the remaining years.
    var ownerEventsLeft = false;
    for (var year = _scanFirstYear;
        year < _scanEndYear && !ownerEventsLeft;
        year++) {
      ownerEventsLeft = await sweep(DateTime.utc(year), DateTime.utc(year + 1));
    }
    if (!ownerEventsLeft) await _calendar.deleteCalendar(calendarId);
    return CalendarRemoval(
      calendarFound: true,
      calendarDeleted: !ownerEventsLeft,
      eventsRemoved: removed,
      ownerEventsLeft: ownerEventsLeft,
    );
  }

  /// The months, sorted, that hold the start of one of Kamori's events, with
  /// a day on either side for all-day dates and time zone shifts.
  List<DateTime> _itemMonths(List<PimItem> items) {
    final months = <DateTime>{};
    for (final item in items) {
      if (item.kind != PimItemKind.calendarEvent) continue;
      final start = item.startsAt?.toDateTime()?.toUtc();
      if (start == null) continue;
      for (final day in [
        start.subtract(const Duration(days: 1)),
        start.add(const Duration(days: 1)),
      ]) {
        months.add(DateTime.utc(day.year, day.month));
      }
    }
    return months.toList()..sort();
  }

  /// A cloud calendar named "Kamori" that holds an event with the Kamori mark,
  /// other than one the owner kept. Only the months of Kamori's own events are
  /// read, and the search stops at the first marked event.
  Future<Calendar?> _findMovedCalendar(
    List<Calendar> calendars,
    List<PimItem> items,
  ) async {
    final kept = {
      for (final entry in await _readKeptCalendars()) entry.calendarId,
    };
    final candidates = {
      for (final entry in calendars)
        if (entry.name == _calendarName &&
            !_isLocal(entry) &&
            !kept.contains(entry.id))
          entry.id: entry,
    };
    if (candidates.isEmpty) return null;
    for (final month in _itemMonths(items)) {
      final events = await _calendar.listEvents(
        month,
        DateTime.utc(month.year, month.month + 1),
        calendarIds: candidates.keys.toList(),
      );
      final marked = events.firstWhereOrNull((event) =>
          event.description?.startsWith(_descriptionPrefix) == true &&
          candidates.containsKey(event.calendarId));
      if (marked != null) return candidates[marked.calendarId];
    }
    return null;
  }

  static const _scanFirstYear = 1900;
  static const _scanEndYear = 2200;

  // The pause is cleared last: an interrupted call leaves the notice showing.
  Future<void> _clearCalendarState() async {
    await _writeSet(_calendarCollectionsKey, <String>{});
    await _writeMap(_eventMapKey, <String, String>{});
    await _delete(_calendarIdKey);
    await _delete(_calendarWaitingKey);
    await _delete(_calendarMisplacedSourcesKey);
    await _delete(_calendarPauseKey);
  }

  Future<List<({String calendarId, String source})>>
      _readKeptCalendars() async {
    final raw = await _read(_calendarKeptKey);
    if (raw == null) return [];
    return [
      for (final entry in jsonDecode(raw) as List)
        (
          calendarId: (entry as Map)['calendarId'] as String,
          source: entry['source'] as String,
        ),
    ];
  }

  Future<void> _writeKeptCalendars(
    List<({String calendarId, String source})> kept,
  ) async {
    if (kept.isEmpty) return _delete(_calendarKeptKey);
    await _write(
      _calendarKeptKey,
      jsonEncode([
        for (final entry in kept)
          {'calendarId': entry.calendarId, 'source': entry.source},
      ]),
    );
  }

  @override
  Future<void> projectEnabled(List<PimItem> items) async {
    // Contact copies are paused: a run never reaches the contacts store.
    final settings = await readSettings();
    await _runIndependentProjections([
      for (final collectionId in settings.calendarCollectionIds)
        () async {
          if (await _readCalendarPause() != null) return;
          try {
            await _projectCalendar(items, {collectionId});
          } on SystemProjectionRefusal catch (refusal) {
            switch (refusal.code) {
              // The pause is stored and shown by the app; it is not a failure.
              case SystemProjectionRefusalCode.calendarNotLocal:
                break;
              // No on-device source, for example after iCloud Calendar was
              // turned on. Kamori never falls back to a cloud: it waits, shows
              // one calm note, and tries again on the next run.
              case SystemProjectionRefusalCode.noLocalCalendarSource:
                await _write(_calendarWaitingKey, '1');
              case SystemProjectionRefusalCode.calendarCreateFailed:
                await _write(_calendarWaitingKey, _createFailed);
              default:
                rethrow;
            }
          }
        },
    ]);
  }

  // Complete independent work before surfacing one original error. Provider or
  // storage failures take precedence over a permanent unsupported-set refusal;
  // subsequent reconciliation retries retain the original mapping/error path.
  Future<void> _runIndependentProjections(
      Iterable<Future<void> Function()> projections) async {
    Object? failure;
    StackTrace? failureStack;
    for (final project in projections) {
      try {
        await project();
      } catch (error, stack) {
        if (failure == null ||
            (failure is FormatException && error is! FormatException)) {
          failure = error;
          failureStack = stack;
        }
      }
    }
    if (failure != null) Error.throwWithStackTrace(failure, failureStack!);
  }

  bool _hasUnsupportedRecurrenceSet(PimItem item) =>
      item.recurrenceExdates.isNotEmpty ||
      item.recurrenceRdates.isNotEmpty ||
      item.recurrenceOverrides.isNotEmpty ||
      item.recurrenceUnsupported.isNotEmpty;

  // The pinned calendar provider can write RRULE only. Refuse a lossy set,
  // removing any prior owned master so the OS does not keep showing false dates.
  Future<void> _rejectUnsupportedRecurrenceSets(
    List<PimItem> items,
    Set<String> collectionIds,
    String? calendarId,
  ) async {
    final unsupported = items
        .where((item) =>
            item.kind == PimItemKind.calendarEvent &&
            !item.conflict &&
            collectionIds.contains(item.spaceId) &&
            _hasUnsupportedRecurrenceSet(item))
        .toList();
    if (unsupported.isEmpty) return;
    final mapping = await _readMap(_eventMapKey);
    for (final item in unsupported) {
      final key = _itemKey(item);
      final eventId = mapping[key];
      if (eventId == null) continue;
      final existing = await _calendar.getEvent(eventId);
      if (existing != null) {
        if (calendarId == null ||
            existing.calendarId != calendarId ||
            existing.description?.startsWith(_descriptionPrefix) != true) {
          throw StateError(
              'Cannot remove an unverified system calendar copy of “${item.title}”.');
        }
        await _deleteSystemEvent(existing);
      }
      // Persist only after provider success. If storage fails, a later run sees
      // the missing provider event and retries this mapping removal safely.
      mapping.remove(key);
      await _writeMap(_eventMapKey, mapping);
    }
    throw FormatException(
        'Cannot project “${unsupported.first.title}”: imported recurrence exceptions are not supported by the system calendar. Previous owned system copies were removed; original calendar data remains in Kamori.');
  }

  Future<void> _projectCalendar(
    List<PimItem> items,
    Set<String> enabledCollectionIds,
  ) async {
    final mapping = await _readMap(_eventMapKey);
    final calendarItems = items
        .where((item) =>
            item.kind == PimItemKind.calendarEvent &&
            !item.conflict &&
            enabledCollectionIds.contains(item.spaceId))
        .toList(growable: false);
    final activeKeys = calendarItems.map(_itemKey).toSet();
    final staleKeys = mapping.keys.where((key) =>
        !activeKeys.contains(key) &&
        enabledCollectionIds
            .any((collectionId) => key.startsWith('$collectionId/')));
    final hasSupported =
        calendarItems.any((item) => !_hasUnsupportedRecurrenceSet(item));
    final hasMappedUnsupported = calendarItems.any((item) =>
        _hasUnsupportedRecurrenceSet(item) &&
        mapping.containsKey(_itemKey(item)));
    // Every run that touches the provider first proves that the Kamori
    // calendar is still on the device only, before any write or delete.
    final calendarId =
        hasSupported || hasMappedUnsupported || staleKeys.isNotEmpty
            ? await _resolveCalendarId(create: hasSupported, items: items)
            : null;
    await _runIndependentProjections([
      () => _rejectUnsupportedRecurrenceSets(
          items, enabledCollectionIds, calendarId),
      () => _projectSupportedCalendar(items, enabledCollectionIds, calendarId),
    ]);
  }

  Future<void> _projectSupportedCalendar(
    List<PimItem> items,
    Set<String> enabledCollectionIds,
    String? calendarId,
  ) async {
    final mapping = await _readMap(_eventMapKey);
    final calendarItems = items
        .where(
          (item) =>
              item.kind == PimItemKind.calendarEvent &&
              !item.conflict &&
              enabledCollectionIds.contains(item.spaceId),
        )
        .toList(growable: false);
    final events = calendarItems
        .where((item) => !_hasUnsupportedRecurrenceSet(item))
        .toList();
    for (final item in events) {
      final rule = item.recurrenceRule;
      if (rule == null || rule.isEmpty) continue;
      _parseSystemRecurrence(item);
    }
    // Failed unsupported cleanup must never become an ordinary stale deletion
    // that bypasses ownership checks or drops its durable retry mapping.
    final activeKeys = calendarItems.map(_itemKey).toSet();

    final managedKeys = mapping.keys
        .where(
          (key) => enabledCollectionIds.any(
            (collectionId) => key.startsWith('$collectionId/'),
          ),
        )
        .toSet();
    for (final staleKey in managedKeys.difference(activeKeys)) {
      final eventId = mapping[staleKey];
      if (eventId != null && calendarId != null) {
        final existing = await _calendar.getEvent(eventId);
        // An event outside the verified Kamori calendar is never touched.
        if (existing != null && existing.calendarId == calendarId) {
          await _deleteSystemEvent(existing);
        }
      }
      mapping.remove(staleKey);
      await _writeMap(_eventMapKey, mapping);
    }

    if (events.isEmpty) return;
    if (calendarId == null) {
      throw StateError('The Kamori calendar was not resolved.');
    }
    for (final item in events) {
      final start = item.startsAt?.toDateTime();
      final explicitEnd = item.endsAt?.toDateTime();
      final isAllDay = item.startsAt?.isAllDay ?? false;
      final end = explicitEnd ??
          (isAllDay
              ? start?.add(const Duration(days: 1))
              : start?.add(const Duration(milliseconds: 1)));
      if (start == null || end == null || end.isBefore(start)) {
        continue;
      }
      final timezone = isAllDay ? null : item.startsAt?.timezone ?? 'UTC';
      final description = [
        _descriptionPrefix,
        if (item.notes?.trim().isNotEmpty == true) item.notes!.trim(),
      ].join('\n\n');
      RecurrenceRule? recurrenceRule;
      if (item.recurrenceRule?.isNotEmpty == true) {
        recurrenceRule = _parseSystemRecurrence(item);
      }
      final reminders = item.reminderMinutes == null
          ? null
          : [Duration(minutes: item.reminderMinutes!)];
      Future<String> create() => _calendar.createEvent(
            calendarId: calendarId,
            title: item.title,
            startDate: start,
            endDate: end,
            isAllDay: isAllDay,
            description: description,
            location: item.location,
            timeZone: timezone,
            recurrenceRule: recurrenceRule,
            reminders: reminders,
          );
      final key = _itemKey(item);
      final existingId = mapping[key];
      final existing =
          existingId == null ? null : await _calendar.getEvent(existingId);
      // A mapped event that left the Kamori calendar stays where it is; the
      // copy is written anew in the verified calendar.
      if (existingId == null ||
          existing == null ||
          existing.calendarId != calendarId) {
        mapping[key] = await create();
        await _writeMap(_eventMapKey, mapping);
        continue;
      }
      final desiredRecurrence = item.recurrenceRule;
      final storedRecurrence = existing.recurrenceRule?.rruleString;
      final location = item.location == null
          ? const Patch<String>.clear()
          : Patch.set(item.location!);
      final reminderPatch = reminders == null
          ? const Patch<List<Duration>>.clear()
          : Patch.set(reminders);
      if (_normalizeRrule(desiredRecurrence) !=
          _normalizeRrule(storedRecurrence)) {
        await _deleteSystemEvent(existing);
        mapping[key] = await create();
        await _writeMap(_eventMapKey, mapping);
      } else if (existing.isRecurring) {
        // The plugin edits a whole series only through updateRecurring; the
        // mapped id is the series' own, so allEvents keeps every occurrence.
        String seriesId;
        try {
          seriesId = await _calendar.updateRecurring(
            existing.eventId,
            EventSpan.allEvents,
            title: item.title,
            start: start,
            duration: _seriesDuration(start, end, isAllDay: isAllDay),
            isAllDay: isAllDay,
            description: Patch.set(description),
            location: location,
            timeZone: timezone,
            reminders: reminderPatch,
          );
        } on DeviceCalendarException catch (error) {
          // A start moved to a day the kept rule does not generate is refused
          // with nothing written. The series is written anew instead, as for a
          // changed rule.
          if (error.errorCode != DeviceCalendarError.invalidArguments) rethrow;
          await _deleteSystemEvent(existing);
          seriesId = await create();
        }
        if (seriesId != existingId) {
          mapping[key] = seriesId;
          await _writeMap(_eventMapKey, mapping);
        }
      } else {
        await _calendar.updateEvent(
          instanceId: existing.instanceId,
          title: item.title,
          startDate: start,
          endDate: end,
          isAllDay: isAllDay,
          description: Patch.set(description),
          location: location,
          timeZone: timezone,
          reminders: reminderPatch,
        );
      }
    }
    await _writeMap(_eventMapKey, mapping);
  }

  Future<Contact?> _findContact(
    String id, {
    Set<ContactProperty>? properties,
  }) async {
    // iOS unifiedContact throws for a deleted ID. An ID-filtered query returns
    // an empty list instead, while permission and provider errors still escape.
    final contacts = await FlutterContacts.getAll(
      filter: ContactFilter.ids([id]),
      properties: properties,
    );
    return contacts.isEmpty ? null : contacts.single;
  }

  /// Deletes a Kamori copy as a whole and returns whether it was still there.
  /// The plugin's deleteEvent removes one thing only and refuses a series, so
  /// a recurring copy, or any occurrence of it, goes through deleteRecurring
  /// with every occurrence.
  ///
  /// On Android that also removes the occurrences edited on their own (rows
  /// whose original id is the series). Such a row is listed as an event of its
  /// own, with the series' mark, so a sweep may still hold it after its series
  /// went: a copy that is already gone (notFound) counts as deleted. Every
  /// other error escapes.
  Future<bool> _deleteSystemEvent(calendar.Event event) async {
    try {
      if (event.isRecurring) {
        await _calendar.deleteRecurring(event.eventId, EventSpan.allEvents);
      } else {
        await _calendar.deleteEvent(instanceId: event.instanceId);
      }
      return true;
    } on DeviceCalendarException catch (error) {
      if (error.errorCode != DeviceCalendarError.notFound) rethrow;
      return false;
    }
  }

  /// A series' length as updateRecurring takes it: whole days for an all-day
  /// series, whole minutes otherwise. Both platforms store whole seconds, so a
  /// sub-minute remainder (the 1 ms placeholder end) is dropped.
  static Duration _seriesDuration(DateTime start, DateTime end,
      {required bool isAllDay}) {
    if (isAllDay) {
      final days = DateTime.utc(end.year, end.month, end.day)
          .difference(DateTime.utc(start.year, start.month, start.day))
          .inDays;
      return Duration(days: days);
    }
    return Duration(minutes: end.difference(start).inMinutes);
  }

  bool _isLocal(Calendar calendar) =>
      (calendar.accountType ?? '').toLowerCase() == 'local';

  /// Returns the Kamori calendar after proving it lives in the on-device
  /// source. Never adopts a calendar by its name and never creates one
  /// anywhere but in the local source.
  Future<String?> _resolveCalendarId({
    required bool create,
    required List<PimItem> items,
  }) async {
    if (await _readCalendarPause() != null) {
      throw const SystemProjectionRefusal(
          SystemProjectionRefusalCode.calendarPaused);
    }
    final calendars = await _calendar.listCalendars();
    final stored = await _read(_calendarIdKey);
    final current = stored == null
        ? null
        : calendars.firstWhereOrNull((entry) => entry.id == stored);
    if (current != null && _isLocal(current)) {
      if (current.readOnly) {
        throw StateError('The Kamori calendar on this phone is read-only.');
      }
      await _calendarResolvedLocally();
      return current.id;
    }
    // An earlier version may have created the calendar in a cloud account, and
    // iOS may move local calendars into iCloud when iCloud Calendar is turned
    // on. Found that way, it is never written: projection pauses until the
    // owner keeps or deletes it. Calendars are known by their saved id; a name
    // alone proves nothing, since every Kamori calendar is named "Kamori".
    // When the saved id has vanished, iOS may have moved the calendar under a
    // new id: a cloud calendar named "Kamori" that holds a Kamori-marked event
    // is recognised as that calendar. It is never adopted or written to.
    final inCloud = current ??
        (stored == null ? null : await _findMovedCalendar(calendars, items));
    if (inCloud != null) {
      // The notice now explains the state; the waiting note would contradict it.
      await _delete(_calendarWaitingKey);
      await _write(
        _calendarPauseKey,
        jsonEncode({
          'calendarId': inCloud.id,
          'source': inCloud.accountName ?? inCloud.accountType ?? '',
        }),
      );
      throw const SystemProjectionRefusal(
          SystemProjectionRefusalCode.calendarNotLocal);
    }
    if (!create) return null;
    return _createLocalCalendar();
  }

  // Only a calendar actually found on the device ends the wait.
  Future<void> _calendarResolvedLocally() async {
    await _delete(_calendarWaitingKey);
    await _delete(_calendarMisplacedSourcesKey);
  }

  Future<String> _createLocalCalendar() async {
    const waiting = SystemProjectionRefusal(
        SystemProjectionRefusalCode.noLocalCalendarSource);
    final misplacedSources = await _read(_calendarMisplacedSourcesKey);
    List<CalendarSource>? sources;
    if (_platform == ProjectionPlatform.ios || misplacedSources != null) {
      try {
        sources = await _calendar.listSources();
      } on Exception catch (error) {
        debugPrint('Kamori could not list calendar sources: $error');
        throw waiting;
      }
    }
    // After the OS saved a new calendar outside the device once, the same set
    // of sources would do it again: each try would write an empty Kamori
    // calendar to a cloud. Kamori waits until the sources change.
    if (misplacedSources != null) {
      final current = _sourcesFingerprint(sources!);
      if (misplacedSources == _unknownSources) {
        // The sources were unreadable at the failure: take today's as the
        // baseline and create nothing this time.
        await _write(_calendarMisplacedSourcesKey, current);
        throw waiting;
      }
      if (misplacedSources == current) throw waiting;
    }
    // Each option applies only on its own platform; the other is not passed,
    // so neither platform ever falls back to the plugin's default account.
    CalendarOptionsIos? ios;
    CalendarOptionsAndroid? android;
    if (_platform == ProjectionPlatform.ios) {
      // Without a source the plugin picks iCloud first; never call it so.
      final local = sources!.firstWhereOrNull((source) =>
          source.type == CalendarSourceType.local &&
          source.supportsCalendarCreation);
      if (local == null) throw waiting;
      ios = CalendarOptionsIos(sourceId: local.id);
    } else {
      android = const CalendarOptionsAndroid(
        accountName: _androidLocalAccountName,
        accountType: _androidLocalAccountType,
      );
    }
    final String created;
    try {
      created = await _calendar.createCalendar(
        name: _calendarName,
        colorHex: '#0A7F73',
        android: android,
        ios: ios,
      );
    } on Exception catch (error) {
      debugPrint('Kamori could not create its calendar on the device '
          '(${error.runtimeType}): $error');
      // On iOS this is the refusal to save into the local source that comes
      // with iCloud Calendar; nothing was written, so wait quietly.
      if (_platform == ProjectionPlatform.ios) throw waiting;
      throw const SystemProjectionRefusal(
          SystemProjectionRefusalCode.calendarCreateFailed);
    }
    // Read it back: with iCloud on, iOS may list a local source yet save the
    // calendar elsewhere or not show it at all.
    final saved = (await _calendar.listCalendars())
        .firstWhereOrNull((entry) => entry.id == created);
    if (saved == null || !_isLocal(saved) || saved.readOnly) {
      // The stray calendar is dealt with first, so an unreadable source list
      // can never leave it both undeleted and forgotten.
      try {
        // Empty: Kamori has only just created it.
        await _calendar.deleteCalendar(created);
      } on Exception catch (error) {
        debugPrint('Kamori could not remove an unusable new calendar: $error');
        // Left outside the device, it is the owner's to delete from settings.
        if (saved != null && !_isLocal(saved)) {
          await _rememberKeptCalendar(
              created, saved.accountName ?? saved.accountType ?? '');
        }
      }
      if (saved == null || !_isLocal(saved)) {
        String fingerprint;
        try {
          fingerprint =
              _sourcesFingerprint(sources ?? await _calendar.listSources());
        } on Exception catch (error) {
          debugPrint('Kamori could not list calendar sources: $error');
          fingerprint = _unknownSources;
        }
        await _write(_calendarMisplacedSourcesKey, fingerprint);
      }
      throw waiting;
    }
    await _write(_calendarIdKey, created);
    await _calendarResolvedLocally();
    return created;
  }

  String _sourcesFingerprint(List<CalendarSource> sources) => jsonEncode(
        ([
          for (final source in sources)
            '${source.id}|${source.type.name}|${source.accountType}|'
                '${source.supportsCalendarCreation}',
        ]..sort()),
      );

  Future<({String calendarId, String source})?> _readCalendarPause() async {
    final encoded = await _read(_calendarPauseKey);
    if (encoded == null || encoded.isEmpty) return null;
    final decoded = jsonDecode(encoded) as Map<String, dynamic>;
    return (
      calendarId: decoded['calendarId'] as String,
      source: decoded['source'] as String? ?? '',
    );
  }

  // Every Kamori calendar has this plain name; two accounts on one phone get
  // two calendars told apart by their saved ids. No account hash is shown.
  static const _calendarName = 'Kamori';

  String _itemKey(PimItem item) => '${item.spaceId}/${item.projectionId}';

  RecurrenceRule? _parseSystemRecurrence(PimItem item) {
    final value = item.recurrenceRule;
    if (value == null || value.isEmpty) return null;
    final parsed = RecurrenceRule.fromRruleString(value);
    if (parsed == null) {
      throw FormatException(
        'Cannot project “${item.title}”: the recurrence rule is not supported by this device.',
      );
    }
    return parsed;
  }

  String? _normalizeRrule(String? value) {
    if (value == null) return null;
    final trimmed = value.trim();
    return trimmed.toUpperCase().startsWith('RRULE:')
        ? trimmed.substring(6)
        : trimmed;
  }

  Future<Set<String>> _readSet(String key) async {
    final encoded = await _read(key);
    if (encoded == null || encoded.isEmpty) return <String>{};
    final decoded = jsonDecode(encoded);
    if (decoded is! List) return <String>{};
    return decoded
        .whereType<String>()
        .where((value) => value.isNotEmpty)
        .toSet();
  }

  Future<void> _writeSet(String key, Set<String> value) =>
      _write(key, jsonEncode(value.toList()..sort()));

  Future<Map<String, String>> _readMap(String key) async {
    final encoded = await _read(key);
    if (encoded == null || encoded.isEmpty) {
      return <String, String>{};
    }
    final decoded = jsonDecode(encoded) as Map<String, dynamic>;
    return decoded.map((mapKey, value) => MapEntry(mapKey, value as String));
  }

  Future<void> _writeMap(String key, Map<String, String> value) =>
      _write(key, jsonEncode(value));

  String _scopedKey(String key) {
    final scope = _accountScope;
    if (scope == null) {
      throw StateError('System projection account is not configured.');
    }
    return '$key.$scope';
  }

  Future<String?> _read(String key) => _storage.read(
        key: _scopedKey(key),
        aOptions: kSecureAndroidOptions,
        iOptions: _iosOptions,
      );

  Future<void> _delete(String key) => _storage.delete(
        key: _scopedKey(key),
        aOptions: kSecureAndroidOptions,
        iOptions: _iosOptions,
      );

  Future<void> _write(String key, String value) => _storage.write(
        key: _scopedKey(key),
        value: value,
        aOptions: kSecureAndroidOptions,
        iOptions: _iosOptions,
      );
}
