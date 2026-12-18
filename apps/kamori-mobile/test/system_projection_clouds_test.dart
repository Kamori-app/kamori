// System copies must never be written into iCloud or another third-party
// cloud by Kamori itself. These tests drive the real projection service through
// the installed plugin channels, without native OS access.
import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:device_calendar_plus_android/device_calendar_plus_android.dart';
import 'package:device_calendar_plus_ios/device_calendar_plus_ios.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kamori_mobile/src/models/bridge_models.dart';
import 'package:kamori_mobile/src/services/system_projection_service.dart';

const _base = 'https://synthetic.example.invalid';
final _scope = sha256.convert(utf8.encode('$_base\nalice')).toString();
const _calendarName = 'Kamori';
final _calendarIdKey = 'kamori.projection.calendar.id.$_scope';
final _eventMapKey = 'kamori.projection.calendar.events.$_scope';
final _calendarSetKey = 'kamori.projection.calendar.collections.v2.$_scope';
final _contactSetKey = 'kamori.projection.contacts.collections.v2.$_scope';
final _contactMapKey = 'kamori.projection.contacts.items.$_scope';
const _storage = FlutterSecureStorage();

PimItem _event(
        {String space = 'work', String id = 'meeting.ics', int year = 2026}) =>
    PimItem(
      spaceId: space,
      resourceId: id,
      projectionId: id,
      headOperationId: 'head',
      kind: PimItemKind.calendarEvent,
      title: 'Meeting',
      completed: false,
      startsAt: PimTemporal(kind: 'utc', utc: '${year}1023T120000Z'),
      endsAt: PimTemporal(kind: 'utc', utc: '${year}1023T130000Z'),
    );

PimItem _contact(String id, String title,
        {String space = 'people', List<PimLabeledValue> phones = const []}) =>
    PimItem(
      spaceId: space,
      resourceId: id,
      projectionId: id,
      headOperationId: 'head',
      kind: PimItemKind.contact,
      title: title,
      completed: false,
      phones: phones,
    );

/// A calendar provider behind either plugin channel.
class _CalendarProvider {
  _CalendarProvider(this.channel);

  final MethodChannel channel;
  final calls = <MethodCall>[];
  final calendars = <Map<String, dynamic>>[];
  final sources = <Map<String, dynamic>>[];
  final events = <String, Map<String, dynamic>>{};

  /// Occurrences of a series in [events]. listEvents lists these in place of
  /// the series itself, as the plugin lists instances. An occurrence edited on
  /// its own is a row of its own in [events], with `originalId` naming its
  /// series (Android's ORIGINAL_ID).
  final occurrences = <Map<String, dynamic>>[];

  /// What the OS does with a calendar created in [sourceId], if not obeyed.
  String Function(Map<String, dynamic> args)? createdAccountType;

  /// The OS refuses to save a new calendar.
  bool refuseCreate = false;

  /// The OS refuses to delete a calendar.
  bool refuseDeleteCalendar = false;

  /// The OS fails to list calendar sources.
  bool refuseListSources = false;

  List<String> get methods => calls.map((call) => call.method).toList();

  static Map<String, dynamic> calendar(String id, String name,
          {required String accountType,
          String accountName = 'On My iPhone',
          bool readOnly = false}) =>
      {
        'id': id,
        'name': name,
        'readOnly': readOnly,
        'accountType': accountType,
        'accountName': accountName,
      };

  static Map<String, dynamic> event(String id, String calendarId,
          {String description = 'Kamori encrypted projection',
          int year = 2026}) =>
      {
        'eventId': id,
        'instanceId': id,
        'calendarId': calendarId,
        'title': 'Copy',
        'description': description,
        'startDate': DateTime.utc(year, 10, 23, 12).millisecondsSinceEpoch,
        'endDate': DateTime.utc(year, 10, 23, 13).millisecondsSinceEpoch,
        'isAllDay': false,
        'availability': 'busy',
        'status': 'confirmed',
        'isRecurring': false,
      };

  void install() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      final args = call.arguments == null
          ? <String, dynamic>{}
          : Map<String, dynamic>.from(call.arguments as Map);
      switch (call.method) {
        case 'requestPermissions':
        case 'hasPermissions':
          return 'granted';
        case 'listCalendars':
          return calendars;
        case 'listSources':
          if (refuseListSources) {
            throw PlatformException(code: 'LIST_FAILED', message: 'refused');
          }
          return sources;
        case 'createCalendar':
          if (refuseCreate) {
            throw PlatformException(code: 'SAVE_FAILED', message: 'refused');
          }
          final id =
              'created-${calls.where((c) => c.method == 'createCalendar').length}';
          final source = sources
              .where((entry) => entry['id'] == args['sourceId'])
              .firstOrNull;
          final type = createdAccountType?.call(args) ??
              (channel.name.endsWith('android')
                  ? (args['accountType'] as String? ?? 'LOCAL')
                  : source?['accountType'] as String? ?? 'caldav');
          calendars.add(calendar(id, args['name'] as String,
              accountType: type,
              accountName: source?['accountName'] as String? ?? 'local'));
          return id;
        case 'deleteCalendar':
          if (refuseDeleteCalendar) {
            throw PlatformException(code: 'DELETE_FAILED', message: 'refused');
          }
          calendars.removeWhere((entry) => entry['id'] == args['calendarId']);
          events.removeWhere(
              (_, event) => event['calendarId'] == args['calendarId']);
          return null;
        case 'getEvent':
          return events[args['eventId']];
        case 'listEvents':
          final ids = (args['calendarIds'] as List?)?.cast<String>();
          final start = args['startDate'] as int;
          final end = args['endDate'] as int;
          return [
            ...events.values.where((event) => event['isRecurring'] != true),
            ...occurrences,
          ]
              .where((event) =>
                  (ids == null || ids.contains(event['calendarId'])) &&
                  (event['startDate'] as int) < end &&
                  (event['endDate'] as int) > start)
              .toList()
            // Listed by start, as the plugin does.
            ..sort((a, b) =>
                (a['startDate'] as int).compareTo(b['startDate'] as int));
        case 'createEvent':
          final id = 'event-${events.length}';
          events[id] = {
            ...event(id, args['calendarId'] as String),
            ...args,
            'eventId': id,
            'instanceId': id,
            'isRecurring': args['recurrenceRule'] != null,
          };
          return id;
        case 'updateEvent':
          _refuseBareSeries(args);
          events[args['eventId']]!.addAll(Map.fromEntries(
              args.entries.where((entry) => entry.value != null)));
          return null;
        case 'deleteEvent':
          _requireEvent(args);
          final timestamp = args['timestamp'] as int?;
          if (timestamp != null) {
            // One occurrence is cancelled; the series stays.
            final instanceId = '${args['eventId']}@$timestamp';
            if (!occurrences
                .any((occurrence) => occurrence['instanceId'] == instanceId)) {
              throw PlatformException(
                  code: 'NOT_FOUND', message: 'no such occurrence');
            }
            occurrences.removeWhere(
                (occurrence) => occurrence['instanceId'] == instanceId);
            return null;
          }
          _refuseBareSeries(args);
          events.remove(args['eventId']);
          return null;
        case 'updateRecurring':
          events[args['eventId']]!.addAll(Map.fromEntries(
              args.entries.where((entry) => entry.value != null)));
          return args['eventId'];
        case 'deleteRecurring':
          _requireEvent(args);
          // As Android's deleteEventWithExceptions: the series and every
          // occurrence edited on its own go together.
          events.removeWhere((id, event) =>
              id == args['eventId'] || event['originalId'] == args['eventId']);
          occurrences
              .removeWhere((event) => event['eventId'] == args['eventId']);
          return null;
        default:
          throw StateError('Unexpected calendar call ${call.method}');
      }
    });
  }

  /// A delete of an event that is not there fails as the plugin's does.
  void _requireEvent(Map<String, dynamic> args) {
    if (!events.containsKey(args['eventId'])) {
      throw PlatformException(code: 'NOT_FOUND', message: 'no such event');
    }
  }

  /// device_calendar_plus 0.10+: updateEvent and deleteEvent act on one
  /// event or occurrence and refuse a series' bare id, writing nothing.
  void _refuseBareSeries(Map<String, dynamic> args) {
    if (args['timestamp'] == null &&
        events[args['eventId']]?['isRecurring'] == true) {
      throw PlatformException(
          code: 'INVALID_ARGUMENTS', message: 'bare series id');
    }
  }

  void uninstall() =>
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
}

/// The phone's contacts store: unified cards made of raw contacts.
class _ContactsProvider {
  static const channel = MethodChannel('flutter_contacts');
  final calls = <MethodCall>[];
  final cards = <String, Map<String, dynamic>>{};
  String permission = 'granted';

  List<String> get methods => calls.map((call) => call.method).toList();

  void card(String id, String first,
      {int rawContacts = 1, List<String> phones = const []}) {
    cards[id] = {
      'id': id,
      'displayName': first,
      'name': {'first': first},
      'phones': [
        for (final number in phones)
          {
            'number': number,
            'label': {'label': 'mobile'}
          }
      ],
      'android': {
        'identifiers': {
          'lookupKey': 'lookup-$id',
          'rawContacts': [
            for (var index = 0; index < rawContacts; index++)
              {
                'rawContactId': '$id-raw-$index',
                'account': {
                  'id': '',
                  'name': 'owner@example.invalid',
                  'type': 'com.google'
                }
              }
          ],
        },
      },
    };
  }

  void install() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      final args = call.arguments == null
          ? <String, dynamic>{}
          : Map<String, dynamic>.from(call.arguments as Map);
      switch (call.method) {
        case 'permissions.check':
        case 'permissions.request':
          return permission;
        case 'crud.getAll':
          final ids = ((args['filter'] as Map)['id'] as List).cast<String>();
          return ids.where(cards.containsKey).map((id) => cards[id]).toList();
        case 'crud.delete':
          cards.remove(args['id']);
          return null;
        default:
          throw StateError('Contacts must not be written: ${call.method}');
      }
    });
  }

  void uninstall() =>
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
}

Future<Map<String, dynamic>> _readJson(String key) async =>
    jsonDecode((await _storage.read(key: key)) ?? '{}') as Map<String, dynamic>;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late _ContactsProvider contacts;

  NativeSystemProjectionService service(ProjectionPlatform platform) =>
      NativeSystemProjectionService(platform: platform)
        ..configureAccount(cloudBaseUrl: _base, username: 'alice');

  setUp(() {
    FlutterSecureStorage.setMockInitialValues({});
    contacts = _ContactsProvider()..install();
  });
  tearDown(() => contacts.uninstall());

  group('contacts are paused, not removed', () {
    for (final platform in ProjectionPlatform.values) {
      test('${platform.name}: sync never writes a contact copy', () async {
        await _storage.write(key: _contactSetKey, value: '["people"]');
        await _storage.write(
            key: _contactMapKey, value: '{"people/ann.vcf":"card-ann"}');
        contacts.card('card-ann', 'Ann');

        await service(platform).projectEnabled([
          _contact('ann.vcf', 'Ann Renamed'),
          _contact('bob.vcf', 'Bob'),
        ]);
        await service(platform).projectEnabled([]);

        expect(contacts.calls, isEmpty);
        expect(contacts.cards['card-ann']!['name']['first'], 'Ann');
        expect(await _readJson(_contactMapKey), {'people/ann.vcf': 'card-ann'});
        final settings = await service(platform).readSettings();
        expect(settings.pausedContactsCollectionIds, {'people'});
      });

      test('${platform.name}: enabling contacts is refused before any prompt',
          () async {
        await expectLater(
            service(platform).enableContacts('people', [_contact('a', 'A')]),
            throwsA(isA<SystemProjectionRefusal>().having((error) => error.code,
                'code', SystemProjectionRefusalCode.contactsUnavailable)));
        expect(contacts.calls, isEmpty);
        expect(
            (await service(platform).readSettings())
                .pausedContactsCollectionIds,
            isEmpty);
      });
    }

    test('keep forgets the pause and leaves every copy in place', () async {
      await _storage.write(key: _contactSetKey, value: '["people"]');
      await _storage.write(
          key: _contactMapKey, value: '{"people/ann.vcf":"card-ann"}');
      contacts.card('card-ann', 'Ann');

      await service(ProjectionPlatform.android).keepPausedContactCopies();

      expect(contacts.calls, isEmpty);
      expect(contacts.cards, contains('card-ann'));
      expect(
          (await service(ProjectionPlatform.android).readSettings())
              .pausedContactsCollectionIds,
          isEmpty);
    });

    test('android removal deletes only a card made of the one Kamori copy',
        () async {
      await _storage.write(key: _contactSetKey, value: '["people"]');
      await _storage.write(
          key: _contactMapKey,
          value: jsonEncode({
            'people/ann.vcf': 'card-ann',
            'people/bob.vcf': 'card-bob',
            'people/eve.vcf': 'card-eve',
            'people/gone.vcf': 'card-gone',
            'people/old.vcf': 'card-old',
            'other/keep.vcf': 'card-other',
          }));
      // Ann is a lone Kamori copy. Bob was merged with the owner's own card.
      // Eve's card now holds someone else's single raw contact. Old is no
      // longer in Kamori, so nothing proves the card is a Kamori copy.
      contacts
        ..card('card-ann', 'Ann', phones: ['+1 555 0100'])
        ..card('card-bob', 'Bob', rawContacts: 2)
        ..card('card-eve', 'Eve Owner')
        ..card('card-old', 'Old')
        ..card('card-other', 'Other');

      final report =
          await service(ProjectionPlatform.android).removePausedContactCopies([
        _contact('ann.vcf', 'Ann', phones: const [
          PimLabeledValue(label: 'mobile', value: '+1 555 0100')
        ]),
        _contact('bob.vcf', 'Bob'),
        _contact('eve.vcf', 'Eve'),
        _contact('gone.vcf', 'Gone'),
      ]);

      expect(report.removed, 1);
      expect(report.notFound, 1);
      expect(report.keptNames, unorderedEquals(['Bob', 'Eve Owner', 'Old']));
      expect(contacts.cards.keys,
          unorderedEquals(['card-bob', 'card-eve', 'card-old', 'card-other']));
      expect(
          contacts.calls
              .where((call) => call.method == 'crud.delete')
              .map((call) => (call.arguments as Map)['id']),
          ['card-ann']);
      expect(await _readJson(_contactMapKey), {
        'people/bob.vcf': 'card-bob',
        'people/eve.vcf': 'card-eve',
        'people/old.vcf': 'card-old',
        'other/keep.vcf': 'card-other',
      });
      // Copies that need the owner's hand keep the notice on screen.
      expect(
          (await service(ProjectionPlatform.android).readSettings())
              .pausedContactsCollectionIds,
          {'people'});
      final getAll = contacts.calls
          .firstWhere((call) => call.method == 'crud.getAll')
          .arguments as Map;
      expect(getAll['properties'], contains('identifiers'));
    });

    group('android removal compares everything Kamori wrote', () {
      const rich = PimItem(
        spaceId: 'people',
        resourceId: 'rich',
        projectionId: 'rich.vcf',
        headOperationId: 'head',
        kind: PimItemKind.contact,
        title: 'Rich Person',
        completed: false,
        givenName: 'Rich',
        familyName: 'Person',
        phones: [PimLabeledValue(label: 'work', value: '+1 555 0199')],
        emails: [PimLabeledValue(label: 'home', value: 'rich@example.invalid')],
        addresses: [
          PimPostalAddress(
              label: 'home',
              street: '1 Main St',
              locality: 'Town',
              postalCode: '12345',
              country: 'Nowhere'),
        ],
        organization: 'Acme',
        jobTitle: 'Engineer',
        url: 'https://rich.example.invalid',
        birthday: '1990-05-17',
      );
      Map<String, dynamic> address(String street) => {
            'street': street,
            'city': 'Town',
            'postalCode': '12345',
            'country': 'Nowhere',
            'label': {'label': 'home'},
          };
      void richCard({
        bool photo = false,
        bool note = false,
        bool extraAddress = false,
      }) {
        contacts.card('card-rich', 'Rich');
        contacts.cards['card-rich']!.addAll({
          'displayName': 'Rich Person',
          'name': {'first': 'Rich', 'last': 'Person'},
          'phones': [
            {
              'number': '+1 555 0199',
              // Derived by the system, not something the owner added.
              'normalizedNumber': '+15550199',
              'label': {'label': 'work'}
            }
          ],
          'emails': [
            {
              'address': 'rich@example.invalid',
              'label': {'label': 'home'}
            }
          ],
          'addresses': [
            address('1 Main St'),
            if (extraAddress) address('2 Owner Rd'),
          ],
          'organizations': [
            {'name': 'Acme', 'jobTitle': 'Engineer'}
          ],
          'websites': [
            {
              'url': 'https://rich.example.invalid',
              'label': {'label': 'homepage'}
            }
          ],
          'events': [
            {
              'year': 1990,
              'month': 5,
              'day': 17,
              'label': {'label': 'birthday'}
            }
          ],
          if (note)
            'notes': [
              {'note': 'Owner note'}
            ],
          if (photo) 'photo': {'thumbnail': 'AQID'},
        });
      }

      Future<ContactCopyRemoval> remove() async {
        await _storage.write(key: _contactSetKey, value: '["people"]');
        await _storage.write(
            key: _contactMapKey, value: '{"people/rich.vcf":"card-rich"}');
        return service(ProjectionPlatform.android)
            .removePausedContactCopies([rich]);
      }

      test('an exact copy is removed', () async {
        richCard();
        final report = await remove();
        expect(report.removed, 1);
        expect(contacts.cards, isEmpty);
      });

      for (final (name, extra) in [
        ('the owner\'s photo', () => richCard(photo: true)),
        ('a note', () => richCard(note: true)),
        ('an extra address', () => richCard(extraAddress: true)),
      ]) {
        test('a card that also has $name is kept', () async {
          extra();
          final report = await remove();
          expect(report.removed, 0);
          expect(report.keptNames, ['Rich Person']);
          expect(contacts.cards, contains('card-rich'));
          expect(contacts.methods, isNot(contains('crud.delete')));
        });
      }
    });

    test('android removal ends the pause once nothing is left', () async {
      await _storage.write(key: _contactSetKey, value: '["people"]');
      await _storage.write(
          key: _contactMapKey, value: '{"people/ann.vcf":"card-ann"}');
      contacts.card('card-ann', 'Ann');

      final report = await service(ProjectionPlatform.android)
          .removePausedContactCopies([_contact('ann.vcf', 'Ann')]);

      expect(report.removed, 1);
      expect(report.keptNames, isEmpty);
      expect(contacts.cards, isEmpty);
      expect(
          (await service(ProjectionPlatform.android).readSettings())
              .pausedContactsCollectionIds,
          isEmpty);
    });

    test('ios removal deletes nothing and lists every card to remove by hand',
        () async {
      await _storage.write(key: _contactSetKey, value: '["people"]');
      await _storage.write(
          key: _contactMapKey, value: '{"people/ann.vcf":"card-ann"}');
      contacts.card('card-ann', 'Ann');

      final report = await service(ProjectionPlatform.ios)
          .removePausedContactCopies([_contact('ann.vcf', 'Ann')]);

      expect(report.removed, 0);
      expect(report.keptNames, ['Ann']);
      expect(contacts.methods, isNot(contains('crud.delete')));
      expect(contacts.cards, contains('card-ann'));
    });

    test('removal without contacts permission deletes nothing', () async {
      await _storage.write(key: _contactSetKey, value: '["people"]');
      await _storage.write(
          key: _contactMapKey, value: '{"people/ann.vcf":"card-ann"}');
      contacts
        ..card('card-ann', 'Ann')
        ..permission = 'denied';

      await expectLater(
          service(ProjectionPlatform.android)
              .removePausedContactCopies([_contact('ann.vcf', 'Ann')]),
          throwsA(isA<SystemProjectionRefusal>().having((error) => error.code,
              'code', SystemProjectionRefusalCode.contactsPermission)));
      expect(contacts.cards, contains('card-ann'));
      expect(await _readJson(_contactMapKey), {'people/ann.vcf': 'card-ann'});
    });
  });

  group('ios calendar lives only in the local source', () {
    late _CalendarProvider provider;
    final icloud = {
      'id': 'source-icloud',
      'accountName': 'iCloud',
      'accountType': 'caldav',
      'type': 'calDav',
      'supportsCalendarCreation': true,
    };
    final local = {
      'id': 'source-local',
      'accountName': 'On My iPhone',
      'accountType': 'local',
      'type': 'local',
      'supportsCalendarCreation': true,
    };
    setUp(() {
      DeviceCalendarPlusIos.registerWith();
      provider =
          _CalendarProvider(const MethodChannel('device_calendar_plus_ios'))
            ..install();
    });
    tearDown(() => provider.uninstall());

    test('only iCloud: refuses and creates nothing', () async {
      provider.sources.add(icloud);

      await expectLater(
          service(ProjectionPlatform.ios).enableCalendar('work', [_event()]),
          throwsA(isA<SystemProjectionRefusal>().having((error) => error.code,
              'code', SystemProjectionRefusalCode.noLocalCalendarSource)));

      expect(provider.methods, isNot(contains('createCalendar')));
      expect(provider.methods, isNot(contains('createEvent')));
      expect(provider.calendars, isEmpty);
      expect(
          (await service(ProjectionPlatform.ios).readSettings())
              .calendarCollectionIds,
          isEmpty);
      expect(await _storage.read(key: _calendarIdKey), isNull);
    });

    for (final sources in [
      ['iCloud', 'local'],
      ['local'],
    ]) {
      test('${sources.join(' + ')}: creates the calendar in the local source',
          () async {
        provider.sources.addAll([
          if (sources.contains('iCloud')) icloud,
          local,
        ]);

        await service(ProjectionPlatform.ios)
            .enableCalendar('work', [_event()]);

        final create = provider.calls
            .singleWhere((call) => call.method == 'createCalendar')
            .arguments as Map;
        expect(create['sourceId'], 'source-local');
        expect(create['name'], _calendarName);
        // The new calendar is read back before it is trusted.
        final createIndex = provider.methods.indexOf('createCalendar');
        expect(provider.methods.sublist(createIndex + 1),
            contains('listCalendars'));
        final calendarId = await _storage.read(key: _calendarIdKey);
        expect(provider.events.values.single['calendarId'], calendarId);
        expect(
            (await service(ProjectionPlatform.ios).readSettings())
                .calendarCollectionIds,
            {'work'});
      });
    }

    test('calendar the OS saved outside the local source is deleted again',
        () async {
      provider
        ..sources.addAll([icloud, local])
        ..createdAccountType = (_) => 'caldav';

      await expectLater(
          service(ProjectionPlatform.ios).enableCalendar('work', [_event()]),
          throwsA(isA<SystemProjectionRefusal>().having((error) => error.code,
              'code', SystemProjectionRefusalCode.noLocalCalendarSource)));

      expect(provider.methods, contains('deleteCalendar'));
      expect(provider.calendars, isEmpty);
      expect(provider.events, isEmpty);
      expect(await _storage.read(key: _calendarIdKey), isNull);
      expect(
          (await service(ProjectionPlatform.ios).readSettings())
              .calendarCollectionIds,
          isEmpty);
    });

    test('never adopts a calendar by its name', () async {
      provider
        ..sources.add(icloud)
        ..calendars.add(_CalendarProvider.calendar(
            'icloud-kamori', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'));
      await _storage.write(key: _calendarSetKey, value: '["work"]');

      // No local source: the run waits quietly instead of writing to iCloud.
      await service(ProjectionPlatform.ios).projectEnabled([_event()]);

      expect(
          (await service(ProjectionPlatform.ios).readSettings())
              .calendarWaitingForLocalSource,
          isTrue);
      expect(provider.methods, isNot(contains('createEvent')));
      expect(provider.methods, isNot(contains('updateEvent')));
      expect(provider.methods, isNot(contains('createCalendar')));
      expect(provider.events, isEmpty);
      expect(await _storage.read(key: _calendarIdKey), isNull);
    });

    test('a calendar is known only by its saved id, never by its name',
        () async {
      provider
        ..sources.addAll([icloud, local])
        ..calendars.add(_CalendarProvider.calendar('merged', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'));
      await _storage.write(key: _calendarIdKey, value: 'vanished-local');
      await _storage.write(key: _calendarSetKey, value: '["work"]');

      await service(ProjectionPlatform.ios).projectEnabled([_event()]);

      // The iCloud calendar named "Kamori" is not touched or adopted; a new
      // calendar is made on the device.
      final settings = await service(ProjectionPlatform.ios).readSettings();
      expect(settings.pausedCalendarSource, isNull);
      expect(provider.calendars, hasLength(2));
      final created = await _storage.read(key: _calendarIdKey);
      expect(created, isNot('merged'));
      expect(provider.events.values.single['calendarId'], created);
    });

    test('a calendar moved to iCloud under a new id is recognised by its marks',
        () async {
      provider
        ..sources.addAll([icloud, local])
        ..calendars.add(_CalendarProvider.calendar('moved-new', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'))
        ..events['copy'] = _CalendarProvider.event('copy', 'moved-new');
      await _storage.write(key: _calendarIdKey, value: 'vanished-local');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      final projection = service(ProjectionPlatform.ios);

      await projection.projectEnabled([_event()]);

      var settings = await projection.readSettings();
      expect(settings.pausedCalendarSource, 'iCloud');
      // Recognised, never adopted: nothing is written anywhere.
      for (final write in [
        'createCalendar',
        'createEvent',
        'updateEvent',
        'deleteEvent',
        'deleteCalendar',
      ]) {
        expect(provider.methods, isNot(contains(write)));
      }
      expect(provider.events.keys, ['copy']);

      // Kept, it stays deletable from settings.
      await projection.keepPausedCalendar();
      settings = await projection.readSettings();
      expect(
          settings.keptCalendars.map((kept) => (kept.calendarId, kept.source)),
          [('moved-new', 'iCloud')]);
    });

    test('a calendar named Kamori without Kamori events is ignored', () async {
      provider
        ..sources.addAll([icloud, local])
        ..calendars.add(_CalendarProvider.calendar('mine', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'))
        ..events['dentist'] =
            _CalendarProvider.event('dentist', 'mine', description: 'dentist');
      await _storage.write(key: _calendarIdKey, value: 'vanished-local');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      final projection = service(ProjectionPlatform.ios);

      await projection.projectEnabled([_event()]);

      final settings = await projection.readSettings();
      expect(settings.pausedCalendarSource, isNull);
      expect(settings.keptCalendars, isEmpty);
      expect(provider.events['dentist']!['calendarId'], 'mine');
      final created = await _storage.read(key: _calendarIdKey);
      expect(created, isNot('mine'));
      expect(
          provider.events.values
              .where((event) => event['calendarId'] == 'mine'),
          hasLength(1));
    });

    test('two accounts on one phone get two calendars named Kamori', () async {
      provider.sources.add(local);
      final alice = service(ProjectionPlatform.ios);
      final bob =
          NativeSystemProjectionService(platform: ProjectionPlatform.ios)
            ..configureAccount(cloudBaseUrl: _base, username: 'bob');

      await alice.enableCalendar('work', [_event()]);
      await bob.enableCalendar('home', [_event(space: 'home')]);

      expect(provider.calendars.map((entry) => entry['name']),
          ['Kamori', 'Kamori']);
      final ids = provider.calendars.map((entry) => entry['id']).toSet();
      expect(ids, hasLength(2));
      expect(provider.events.values.map((event) => event['calendarId']).toSet(),
          ids);
    });

    test('a pause found in the cloud clears the waiting note', () async {
      provider.calendars.add(_CalendarProvider.calendar('moved', _calendarName,
          accountType: 'caldav', accountName: 'iCloud'));
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      await _storage.write(
          key: 'kamori.projection.calendar.waiting.$_scope', value: '1');
      final projection = service(ProjectionPlatform.ios);

      await projection.projectEnabled([_event()]);

      final settings = await projection.readSettings();
      expect(settings.pausedCalendarSource, 'iCloud');
      expect(settings.calendarWaitingForLocalSource, isFalse);
    });

    test('Kamori calendar found in iCloud pauses projection without writes',
        () async {
      provider
        ..sources.addAll([icloud, local])
        ..calendars.add(_CalendarProvider.calendar('moved', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'))
        ..events['copy'] = _CalendarProvider.event('copy', 'moved')
        ..events['stale'] = _CalendarProvider.event('stale', 'moved');
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      await _storage.write(
          key: _eventMapKey,
          value: jsonEncode(
              {'work/meeting.ics': 'copy', 'work/stale.ics': 'stale'}));

      await service(ProjectionPlatform.ios).projectEnabled([_event()]);

      expect(provider.methods, ['listCalendars']);
      expect(provider.events.keys, unorderedEquals(['copy', 'stale']));
      final settings = await service(ProjectionPlatform.ios).readSettings();
      expect(settings.pausedCalendarSource, 'iCloud');
      expect(settings.calendarCollectionIds, {'work'});

      // While paused, a run touches no calendar at all.
      provider.calls.clear();
      await service(ProjectionPlatform.ios).projectEnabled([_event()]);
      expect(provider.calls, isEmpty);
      await expectLater(
          service(ProjectionPlatform.ios).enableCalendar('home', const []),
          throwsA(isA<SystemProjectionRefusal>().having((error) => error.code,
              'code', SystemProjectionRefusalCode.calendarPaused)));
      expect(provider.methods, isNot(contains('createCalendar')));
    });

    test(
        'a local calendar that later moves to iCloud is caught on the next run',
        () async {
      provider.sources.addAll([local]);
      final projection = service(ProjectionPlatform.ios);
      await projection.enableCalendar('work', [_event()]);
      final calendarId = (await _storage.read(key: _calendarIdKey))!;
      // The owner turns on iCloud Calendar and merges local calendars.
      provider.calendars.single
        ..['accountType'] = 'caldav'
        ..['accountName'] = 'iCloud';
      provider.calls.clear();

      await projection.projectEnabled([
        _event(),
        _event(id: 'second.ics'),
      ]);

      expect(provider.methods, ['listCalendars']);
      expect(provider.events.values.map((event) => event['calendarId']),
          everyElement(calendarId));
      expect(provider.events, hasLength(1));
      expect((await projection.readSettings()).pausedCalendarSource, 'iCloud');
    });

    test('turning a space off while paused touches no calendar', () async {
      provider
        ..calendars.add(_CalendarProvider.calendar('moved', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'))
        ..events['copy'] = _CalendarProvider.event('copy', 'moved');
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      await _storage.write(
          key: _eventMapKey, value: '{"work/meeting.ics":"copy"}');
      final projection = service(ProjectionPlatform.ios);
      await projection.projectEnabled([_event()]);
      provider.calls.clear();

      // Trashing the space asks for removal; the owner has not chosen yet.
      await projection.disableCalendar('work', removeProjectedData: true);

      expect(provider.calls, isEmpty);
      expect(provider.events, contains('copy'));
      expect(await _readJson(_eventMapKey), {'work/meeting.ics': 'copy'});
      final settings = await projection.readSettings();
      expect(settings.calendarCollectionIds, isEmpty);
      expect(settings.pausedCalendarSource, 'iCloud');
      // The notice's delete still finds the copy.
      final report = await projection.removePausedCalendar(const []);
      expect(report.eventsRemoved, 1);
    });

    test('keep stops writing but remembers the cloud calendar', () async {
      provider
        ..sources.add(local)
        ..calendars.add(_CalendarProvider.calendar('moved', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'))
        ..events['copy'] = _CalendarProvider.event('copy', 'moved');
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      await _storage.write(
          key: _eventMapKey, value: '{"work/meeting.ics":"copy"}');
      final projection = service(ProjectionPlatform.ios);
      await projection.projectEnabled([_event()]);
      provider.calls.clear();

      await projection.keepPausedCalendar();

      expect(provider.calls, isEmpty);
      expect(provider.events, contains('copy'));
      var settings = await projection.readSettings();
      expect(settings.pausedCalendarSource, isNull);
      expect(settings.calendarCollectionIds, isEmpty);
      expect(
          settings.keptCalendars.map((kept) => (kept.calendarId, kept.source)),
          [('moved', 'iCloud')]);
      expect(await _storage.read(key: _calendarIdKey), isNull);

      // Turning a space on again makes a new calendar on the device; the
      // remembered one does not pause it again.
      await projection.enableCalendar('work', [_event()]);
      settings = await projection.readSettings();
      expect(settings.pausedCalendarSource, isNull);
      expect(settings.keptCalendars, hasLength(1));
      expect(provider.calendars, hasLength(2));
      final deviceId = await _storage.read(key: _calendarIdKey);
      expect(deviceId, isNot('moved'));

      // The settings line deletes it at any time, and leaves the new one.
      final report = await projection.removeKeptCalendar('moved', const []);
      expect(report.calendarDeleted, isTrue);
      expect(report.eventsRemoved, 1);
      expect(provider.calendars.map((entry) => entry['id']), [deviceId]);
      settings = await projection.readSettings();
      expect(settings.keptCalendars, isEmpty);
      expect(settings.calendarCollectionIds, {'work'});
      expect(await _storage.read(key: _calendarIdKey), deviceId);
    });

    test('a kept calendar never pauses the new one again', () async {
      provider
        ..sources.add(local)
        ..calendars.add(_CalendarProvider.calendar('moved', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'));
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      final projection = service(ProjectionPlatform.ios);
      await projection.projectEnabled([_event()]);
      await projection.keepPausedCalendar();
      await projection.enableCalendar('work', [_event()]);
      // iCloud Calendar is turned on without merging: the new local calendar
      // and the local source disappear; only the kept one has the name.
      provider
        ..calendars.removeWhere((entry) => entry['id'] != 'moved')
        ..sources.clear()
        ..sources.add(icloud);

      await projection.projectEnabled([_event()]);

      final settings = await projection.readSettings();
      expect(settings.pausedCalendarSource, isNull);
      expect(settings.calendarWaitingForLocalSource, isTrue);
      expect(settings.keptCalendars, hasLength(1));
    });

    test('delete finds Kamori events by their mark when ids changed', () async {
      provider
        ..calendars.add(_CalendarProvider.calendar('moved', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'))
        ..events['new-a'] = _CalendarProvider.event('new-a', 'moved')
        ..events['new-b'] =
            _CalendarProvider.event('new-b', 'moved', year: 1999);
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      // The move to iCloud gave every event a new identifier.
      await _storage.write(
          key: _eventMapKey,
          value: '{"work/meeting.ics":"old-a","work/old.ics":"old-b"}');
      final projection = service(ProjectionPlatform.ios);
      await projection.projectEnabled([_event()]);

      final report = await projection.removePausedCalendar(const []);

      expect(report.eventsRemoved, 2);
      expect(report.calendarDeleted, isTrue);
      expect(provider.events, isEmpty);
      expect(provider.calendars, isEmpty);
    });

    test('delete removes a moved Kamori series once, as a whole', () async {
      final series = {
        ..._CalendarProvider.event('series', 'moved'),
        'isRecurring': true,
        'recurrenceRule': 'FREQ=WEEKLY',
      };
      Map<String, dynamic> occurrence(int day) => {
            ...series,
            'instanceId':
                'series@${DateTime.utc(2026, 10, day, 12).millisecondsSinceEpoch}',
            'startDate': DateTime.utc(2026, 10, day, 12).millisecondsSinceEpoch,
            'endDate': DateTime.utc(2026, 10, day, 13).millisecondsSinceEpoch,
          };
      provider
        ..calendars.add(_CalendarProvider.calendar('moved', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'))
        ..events['series'] = series
        ..occurrences.addAll([occurrence(16), occurrence(30)]);
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      // The move gave the series a new identifier, so it is found by its mark.
      await _storage.write(
          key: _eventMapKey, value: '{"work/meeting.ics":"old-series"}');
      final projection = service(ProjectionPlatform.ios);
      await projection.projectEnabled([_event()]);
      provider.calls.clear();

      final report = await projection.removePausedCalendar([_event()]);

      expect(report.eventsRemoved, 1);
      expect(report.calendarDeleted, isTrue);
      // deleteEvent refuses a series; its occurrences are not deleted apart.
      expect(provider.methods, isNot(contains('deleteEvent')));
      final deletes =
          provider.calls.where((call) => call.method == 'deleteRecurring');
      expect(deletes.map((call) => (call.arguments as Map)['eventId']),
          ['series']);
      expect(deletes.single.arguments, containsPair('span', 'allEvents'));
      expect(provider.events, isEmpty);
      expect(provider.occurrences, isEmpty);
    });

    test('delete removes a series whose edited occurrence went with it',
        () async {
      final series = {
        ..._CalendarProvider.event('series', 'moved'),
        'isRecurring': true,
        'recurrenceRule': 'FREQ=WEEKLY',
      };
      final day16 = DateTime.utc(2026, 10, 16, 12).millisecondsSinceEpoch;
      // The 23 October occurrence was moved by an hour on the phone: Android
      // keeps it as a row of its own, without a rule, with the series' mark.
      final edited = {
        ..._CalendarProvider.event('edited', 'moved'),
        'originalId': 'series',
        'startDate': DateTime.utc(2026, 10, 23, 14).millisecondsSinceEpoch,
        'endDate': DateTime.utc(2026, 10, 23, 15).millisecondsSinceEpoch,
      };
      provider
        ..calendars.add(_CalendarProvider.calendar('moved', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'))
        ..events['series'] = series
        ..events['edited'] = edited
        ..occurrences.add({
          ...series,
          'instanceId': 'series@$day16',
          'startDate': day16,
          'endDate': DateTime.utc(2026, 10, 16, 13).millisecondsSinceEpoch,
        });
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      await _storage.write(
          key: _eventMapKey, value: '{"work/meeting.ics":"old-series"}');
      final projection = service(ProjectionPlatform.ios);
      await projection.projectEnabled([_event()]);
      expect((await projection.readSettings()).pausedCalendarSource, 'iCloud');
      provider.calls.clear();

      final report = await projection.removePausedCalendar([_event()]);

      // The edited row was still listed after its series went: its delete
      // finds nothing, and the removal goes on.
      expect(
          provider.calls
              .where((call) => call.method.startsWith('delete'))
              .map((call) => (
                    call.method,
                    (call.arguments as Map)['eventId'] ??
                        (call.arguments as Map)['calendarId']
                  )),
          [
            ('deleteRecurring', 'series'),
            ('deleteEvent', 'edited'),
            ('deleteCalendar', 'moved'),
          ]);
      expect(report.eventsRemoved, 1);
      expect(report.calendarDeleted, isTrue);
      expect(report.ownerEventsLeft, isFalse);
      expect(provider.events, isEmpty);
      expect(provider.occurrences, isEmpty);
      expect(provider.calendars, isEmpty);
      final settings = await projection.readSettings();
      expect(settings.pausedCalendarSource, isNull);
      expect(settings.keptCalendars, isEmpty);
      expect(await _storage.read(key: _calendarIdKey), isNull);
      expect(await _storage.read(key: _eventMapKey), '{}');
      expect(settings.calendarCollectionIds, isEmpty);
    });

    test(
        'delete finds every copy of a Kamori item, but stops the leftover '
        'check at the first event that is not Kamori\'s', () async {
      provider
        ..calendars.add(_CalendarProvider.calendar('moved', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'))
        ..events['early'] =
            _CalendarProvider.event('early', 'moved', year: 1950)
        ..events['owner'] = _CalendarProvider.event('owner', 'moved',
            description: 'dentist', year: 1950)
        ..events['late'] = _CalendarProvider.event('late', 'moved', year: 2100);
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      final projection = service(ProjectionPlatform.ios);
      await projection.projectEnabled([_event()]);
      provider.calls.clear();

      // Kamori still holds the 2100 item; the 1950 copy is an orphan.
      final report = await projection
          .removePausedCalendar([_event(id: 'late.ics', year: 2100)]);

      expect(report.calendarDeleted, isFalse);
      expect(report.ownerEventsLeft, isTrue);
      expect(report.eventsRemoved, 2);
      expect(provider.events.keys, ['owner']);
      final ends = provider.calls
          .where((call) => call.method == 'listEvents')
          .map((call) => DateTime.fromMillisecondsSinceEpoch(
              (call.arguments as Map)['endDate'] as int,
              isUtc: true))
          .toList();
      // One window around the Kamori item, then the year-by-year check that
      // stops at the owner's event instead of reading the centuries after it.
      expect(ends.first.year, 2100);
      expect(ends.skip(1).map((end) => end.year), everyElement(lessThan(1952)));
      expect(provider.methods, isNot(contains('deleteCalendar')));
      // The calendar stays in iCloud, so Kamori keeps offering to delete it.
      final settings = await projection.readSettings();
      expect(settings.pausedCalendarSource, isNull);
      expect(
          settings.keptCalendars.map((kept) => (kept.calendarId, kept.source)),
          [('moved', 'iCloud')]);
      provider.events.remove('owner');
      final again = await projection.removeKeptCalendar('moved', const []);
      expect(again.calendarDeleted, isTrue);
      expect((await projection.readSettings()).keptCalendars, isEmpty);
    });

    test('delete reports a calendar the owner already removed', () async {
      provider.calendars.add(_CalendarProvider.calendar('moved', _calendarName,
          accountType: 'caldav', accountName: 'iCloud'));
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      final projection = service(ProjectionPlatform.ios);
      await projection.projectEnabled([_event()]);
      provider.calendars.clear();

      final report = await projection.removePausedCalendar(const []);

      expect(report.calendarFound, isFalse);
      expect(report.calendarDeleted, isFalse);
      expect((await projection.readSettings()).pausedCalendarSource, isNull);
    });

    test('a kept calendar that still holds an owner event stays listed',
        () async {
      provider
        ..calendars.add(_CalendarProvider.calendar('moved', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'))
        ..events['owner'] =
            _CalendarProvider.event('owner', 'moved', description: 'dentist');
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      final projection = service(ProjectionPlatform.ios);
      await projection.projectEnabled([_event()]);
      await projection.keepPausedCalendar();

      final report = await projection.removeKeptCalendar('moved', const []);

      expect(report.ownerEventsLeft, isTrue);
      expect((await projection.readSettings()).keptCalendars, hasLength(1));
    });

    test('the OS refusing to save in the local source is a quiet wait',
        () async {
      provider
        ..sources.add(local)
        ..refuseCreate = true;
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      final projection = service(ProjectionPlatform.ios);

      await projection.projectEnabled([_event()]);
      await projection.projectEnabled([_event()]);

      final settings = await projection.readSettings();
      expect(settings.calendarWaitingForLocalSource, isTrue);
      expect(provider.calendars, isEmpty);
      expect(provider.events, isEmpty);
    });

    test('a space without events does not clear the waiting note', () async {
      provider.sources.add(icloud);
      await _storage.write(key: _calendarSetKey, value: '["work","empty"]');
      final projection = service(ProjectionPlatform.ios);

      await projection.projectEnabled([_event()]);

      expect((await projection.readSettings()).calendarWaitingForLocalSource,
          isTrue);
    });

    test('a calendar saved outside the device is tried once per source list',
        () async {
      provider
        ..sources.add(local)
        ..createdAccountType = (_) => 'caldav';
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      final projection = service(ProjectionPlatform.ios);

      await projection.projectEnabled([_event()]);
      expect(provider.calendars, isEmpty);
      provider.calls.clear();
      await projection.projectEnabled([_event()]);

      // The same sources: no second calendar is written anywhere.
      expect(provider.methods, isNot(contains('createCalendar')));
      expect((await projection.readSettings()).calendarWaitingForLocalSource,
          isTrue);

      // The phone's sources change: one new attempt, which now works.
      provider
        ..createdAccountType = null
        ..sources.add({...local, 'id': 'source-local-2'});
      await projection.projectEnabled([_event()]);
      expect(provider.calendars.single['accountType'], 'local');
      expect((await projection.readSettings()).calendarWaitingForLocalSource,
          isFalse);
    });

    test('a misplaced calendar that cannot be deleted is kept for the owner',
        () async {
      provider
        ..sources.add(local)
        ..refuseDeleteCalendar = true
        ..createdAccountType = ((_) => 'caldav');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      final projection = service(ProjectionPlatform.ios);

      await projection.projectEnabled([_event()]);
      await projection.projectEnabled([_event()]);

      expect(provider.methods.where((method) => method == 'createCalendar'),
          hasLength(1));
      final settings = await projection.readSettings();
      expect(settings.keptCalendars.map((kept) => kept.calendarId),
          [provider.calendars.single['id']]);
      expect(settings.pausedCalendarSource, isNull);
      expect(provider.events, isEmpty);
    });

    test('local source gone: a sync waits quietly and resumes by itself',
        () async {
      provider.sources.add(local);
      final projection = service(ProjectionPlatform.ios);
      await projection.enableCalendar('work', [_event()]);
      // The owner turns on iCloud Calendar without merging: the local
      // calendar and the local source disappear.
      provider
        ..calendars.clear()
        ..events.clear()
        ..sources.replaceRange(0, provider.sources.length, [icloud]);

      await projection.projectEnabled([_event()]);
      await projection.projectEnabled([_event()]);

      var settings = await projection.readSettings();
      expect(settings.calendarWaitingForLocalSource, isTrue);
      expect(settings.calendarCollectionIds, {'work'});
      expect(settings.pausedCalendarSource, isNull);
      expect(provider.calendars, isEmpty);
      expect(provider.events, isEmpty);

      provider.sources.add(local);
      await projection.projectEnabled([_event()]);

      settings = await projection.readSettings();
      expect(settings.calendarWaitingForLocalSource, isFalse);
      expect(provider.calendars.single['accountType'], 'local');
      expect(provider.events.values.single['calendarId'],
          provider.calendars.single['id']);
    });

    test('delete removes Kamori copies and the calendar once it is empty',
        () async {
      provider
        ..calendars.add(_CalendarProvider.calendar('moved', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'))
        ..events['copy'] = _CalendarProvider.event('copy', 'moved');
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      await _storage.write(
          key: _eventMapKey, value: '{"work/meeting.ics":"copy"}');
      final projection = service(ProjectionPlatform.ios);
      await projection.projectEnabled([_event()]);

      final report = await projection.removePausedCalendar(const []);

      expect(report.calendarDeleted, isTrue);
      expect(report.eventsRemoved, 1);
      expect(report.ownerEventsLeft, isFalse);
      expect(provider.calendars, isEmpty);
      final settings = await projection.readSettings();
      expect(settings.pausedCalendarSource, isNull);
      expect(settings.calendarCollectionIds, isEmpty);
    });

    test('delete keeps the calendar when it holds events Kamori did not write',
        () async {
      provider
        ..calendars.add(_CalendarProvider.calendar('moved', _calendarName,
            accountType: 'caldav', accountName: 'iCloud'))
        ..events['copy'] = _CalendarProvider.event('copy', 'moved')
        ..events['edited'] =
            _CalendarProvider.event('edited', 'moved', description: 'mine')
        ..events['owner'] =
            _CalendarProvider.event('owner', 'moved', description: 'dentist');
      await _storage.write(key: _calendarIdKey, value: 'moved');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      await _storage.write(
          key: _eventMapKey,
          value: '{"work/meeting.ics":"copy","work/edited.ics":"edited"}');
      final projection = service(ProjectionPlatform.ios);
      await projection.projectEnabled([_event()]);

      final report = await projection.removePausedCalendar(const []);

      expect(report.calendarDeleted, isFalse);
      expect(report.eventsRemoved, 1);
      expect(report.ownerEventsLeft, isTrue);
      expect(provider.calendars, hasLength(1));
      expect(provider.events.keys, unorderedEquals(['edited', 'owner']));
      expect(provider.methods, isNot(contains('deleteCalendar')));
      expect((await projection.readSettings()).pausedCalendarSource, isNull);
    });
  });

  group('android calendar', () {
    late _CalendarProvider provider;
    setUp(() {
      DeviceCalendarPlusAndroid.registerWith();
      provider =
          _CalendarProvider(const MethodChannel('device_calendar_plus_android'))
            ..install();
    });
    tearDown(() => provider.uninstall());

    for (final deletable in [true, false]) {
      test(
          'a misplaced calendar is ${deletable ? 'deleted' : 'kept'} even '
          'when the sources cannot be read', () async {
        provider
          ..refuseListSources = true
          ..refuseDeleteCalendar = !deletable
          ..createdAccountType = ((_) => 'com.google');
        await _storage.write(key: _calendarSetKey, value: '["work"]');
        final projection = service(ProjectionPlatform.android);

        await projection.projectEnabled([_event()]);
        provider.refuseListSources = false;
        await projection.projectEnabled([_event()]);

        expect(provider.methods.where((method) => method == 'createCalendar'),
            hasLength(1));
        final settings = await projection.readSettings();
        expect(provider.events, isEmpty);
        if (deletable) {
          expect(provider.calendars, isEmpty);
          expect(settings.keptCalendars, isEmpty);
        } else {
          expect(settings.keptCalendars.map((kept) => kept.calendarId),
              [provider.calendars.single['id']]);
        }
      });
    }

    test('a failure to create the calendar has its own neutral note', () async {
      provider.refuseCreate = true;
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      final projection = service(ProjectionPlatform.android);

      await projection.projectEnabled([_event()]);

      final settings = await projection.readSettings();
      expect(settings.calendarCreateFailed, isTrue);
      expect(settings.calendarWaitingForLocalSource, isFalse);
      await expectLater(
          projection.enableCalendar('home', const []),
          throwsA(isA<SystemProjectionRefusal>().having((error) => error.code,
              'code', SystemProjectionRefusalCode.calendarCreateFailed)));
    });

    test('creates the calendar in ACCOUNT_TYPE_LOCAL explicitly', () async {
      await service(ProjectionPlatform.android)
          .enableCalendar('work', [_event()]);

      final create = provider.calls
          .singleWhere((call) => call.method == 'createCalendar')
          .arguments as Map;
      expect(create['accountType'], 'LOCAL');
      expect(create['accountName'], isNotNull);
      expect(provider.methods, isNot(contains('listSources')));
      expect(provider.events, hasLength(1));
    });

    test('a synced calendar from an earlier version pauses projection',
        () async {
      provider
        ..calendars.add(_CalendarProvider.calendar('google', _calendarName,
            accountType: 'com.google', accountName: 'owner@example.invalid'))
        ..events['copy'] = _CalendarProvider.event('copy', 'google');
      await _storage.write(key: _calendarIdKey, value: 'google');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      await _storage.write(
          key: _eventMapKey, value: '{"work/meeting.ics":"copy"}');

      await service(ProjectionPlatform.android).projectEnabled([_event()]);

      expect(provider.methods, ['listCalendars']);
      expect(
          (await service(ProjectionPlatform.android).readSettings())
              .pausedCalendarSource,
          'owner@example.invalid');
    });

    test('never updates or deletes a mapped event outside its calendar',
        () async {
      provider
        ..calendars.add(_CalendarProvider.calendar('kamori', _calendarName,
            accountType: 'LOCAL', accountName: 'local'))
        ..events['moved'] = _CalendarProvider.event('moved', 'elsewhere')
        ..events['gone'] = _CalendarProvider.event('gone', 'elsewhere');
      await _storage.write(key: _calendarIdKey, value: 'kamori');
      await _storage.write(key: _calendarSetKey, value: '["work"]');
      await _storage.write(
          key: _eventMapKey,
          value: '{"work/meeting.ics":"moved","work/old.ics":"gone"}');

      await service(ProjectionPlatform.android).projectEnabled([_event()]);

      expect(provider.events['moved']!['title'], 'Copy');
      expect(provider.events, contains('gone'));
      final mapping = await _readJson(_eventMapKey);
      expect(mapping.keys, ['work/meeting.ics']);
      expect(provider.events[mapping['work/meeting.ics']]!['calendarId'],
          'kamori');
    });
  });
}
