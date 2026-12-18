import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:kamori_mobile/src/i18n/app_localizations.dart';
import 'package:kamori_mobile/src/models/bridge_models.dart';
import 'package:kamori_mobile/src/state/bridge_controller.dart';
import 'package:kamori_mobile/src/state/bridge_state.dart';
import 'package:kamori_mobile/src/ui/dashboard_screen.dart';
import 'package:kamori_mobile/src/ui/held_edits_screen.dart';

const _space = '00000000-0000-4000-8000-000000000001';
const _gone = '00000000-0000-4000-8000-0000000000ff';
const _operation = '00000000-0000-4000-8000-0000000000a1';

class _StubController extends BridgeController {
  _StubController(this.initial);

  final BridgeState initial;
  final List<String> retried = [];
  final List<String> discarded = [];
  final List<int> shown = [];
  Completer<void>? hold;

  /// The edits as the core reads them after its next discard says the chain changed.
  List<HeldEdit>? changedTo;

  @override
  BridgeState build() => initial;

  @override
  Future<void> releaseBlockedEdits(String spaceId) async {
    retried.add(spaceId);
    await hold?.future;
  }

  @override
  Future<DiscardOutcome> discardBlockedEdit(HeldEdit edit) async {
    discarded.add(edit.operationId);
    shown.add(edit.dependents);
    await hold?.future;
    if (changedTo case final edits?) {
      changedTo = null;
      state = state.copyWith(heldEdits: edits);
      return DiscardOutcome.changed;
    }
    return DiscardOutcome.discarded;
  }
}

SpaceStatus _status({
  String id = _space,
  bool available = true,
  DateTime? syncedAt,
  SyncStopReason? stopped,
  int pending = 0,
  int blocked = 0,
  int waiting = 0,
}) =>
    SpaceStatus(
      spaceId: id,
      available: available,
      syncedAt: syncedAt,
      stopped: stopped,
      pending: pending,
      blocked: blocked,
      waitingForKeys: waiting,
    );

HeldEdit _edit({
  String title = 'Buy milk',
  bool deletes = false,
  HeldEditState state = HeldEditState.blocked,
  String reason = 'space_read_only',
  int dependents = 0,
  String space = _space,
  String operation = _operation,
}) =>
    HeldEdit(
      spaceId: space,
      operationId: operation,
      title: title,
      deletesItem: deletes,
      state: state,
      reasonCode: reason,
      dependents: dependents,
      chainDigest: 'chain-$dependents',
    );

BridgeState _state({
  List<SpaceStatus> statuses = const [],
  List<HeldEdit> held = const [],
  String? error,
  bool unsnapshotted = false,
  bool tooLarge = false,
}) =>
    BridgeState.initial().copyWith(
      isAuthenticated: true,
      collections: [
        CollectionEntry(
          id: _space,
          name: 'Family',
          cmk: List.filled(32, 1),
          unsnapshotted: unsnapshotted,
          unsnapshottedTooLarge: tooLarge,
        ),
      ],
      spaceStatuses: statuses,
      heldEdits: held,
      error: error,
    );

Future<_StubController> _pump(
  WidgetTester tester,
  BridgeState state,
  Widget screen, {
  String language = 'en',
  double textScale = 1,
}) async {
  FlutterSecureStorage.setMockInitialValues({});
  final controller = _StubController(state);
  await tester.pumpWidget(
    ProviderScope(
      overrides: [bridgeControllerProvider.overrideWith(() => controller)],
      child: MaterialApp(
        locale: Locale(language),
        supportedLocales: AppLocalizations.supportedLocales,
        localizationsDelegates: const [
          AppLocalizations.delegate,
          GlobalMaterialLocalizations.delegate,
          GlobalWidgetsLocalizations.delegate,
          GlobalCupertinoLocalizations.delegate,
        ],
        builder: (context, child) => MediaQuery(
          data: MediaQuery.of(context).copyWith(
            textScaler: TextScaler.linear(textScale),
          ),
          child: child!,
        ),
        home: screen,
      ),
    ),
  );
  await tester.pump();
  return controller;
}

Future<void> _dashboard(
  WidgetTester tester,
  List<SpaceStatus> statuses,
  String language,
) async {
  tester.view.physicalSize = const Size(900, 4000);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  await _pump(tester, _state(statuses: statuses), const DashboardScreen(),
      language: language);
}

void main() {
  for (final (language, marked) in [
    ('ru', true),
    ('en', true),
    ('en', false),
  ]) {
    testWidgets(
        'a space removed without snapshots shows its notice '
        '($language, marked: $marked)', (tester) async {
      tester.view.physicalSize = const Size(900, 4000);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await _pump(
          tester, _state(unsnapshotted: marked), const DashboardScreen(),
          language: language);
      final notice = find.byKey(const Key('unsnapshotted-$_space'));
      if (!marked) {
        expect(notice, findsNothing);
        return;
      }
      expect(notice, findsOneWidget);
      expect(
        tester.widget<Text>(notice).data,
        language == 'ru'
            ? contains('ничего не удалено')
            : contains('nothing was deleted'),
      );
    });
  }

  for (final language in ['ru', 'en']) {
    testWidgets(
        'the notice names a space too large for one key change '
        '($language)', (tester) async {
      tester.view.physicalSize = const Size(900, 4000);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      await _pump(tester, _state(unsnapshotted: true, tooLarge: true),
          const DashboardScreen(),
          language: language);
      final notice = find.byKey(const Key('unsnapshotted-$_space'));
      expect(
        tester.widget<Text>(notice).data,
        AppLocalizations(Locale(language)).text('unsnapshottedTooLargeNotice'),
      );
    });
  }

  group('dashboard row of a space', () {
    final synced = DateTime(2026, 3, 3, 14, 5);
    final cases = <({
      String name,
      SpaceStatus status,
      List<String> en,
      List<String> ru,
    })>[
      (
        name: 'everything sent',
        status: _status(syncedAt: synced),
        en: ['Synced', '2:05 PM'],
        ru: ['Синхронизировано', '14:05'],
      ),
      (
        name: 'queue',
        status: _status(pending: 3),
        en: ['Not sent: 3'],
        ru: ['Не отправлено: 3'],
      ),
      (
        name: 'blocked',
        status: _status(blocked: 2),
        en: ['Blocked: 2'],
        ru: ['Заблокировано: 2'],
      ),
      (
        name: 'waiting for keys',
        status: _status(waiting: 1),
        en: ['Waiting for new keys: 1'],
        ru: ['Ждут новых ключей: 1'],
      ),
      (
        name: 'stopped',
        status: _status(stopped: SyncStopReason.offline),
        en: ['Stopped: No connection'],
        ru: ['Остановлено: Нет соединения'],
      ),
      (
        name: 'never synced',
        status: _status(),
        en: ['Not synced yet'],
        ru: ['Ещё не синхронизировано'],
      ),
    ];
    for (final language in ['en', 'ru']) {
      for (final row in cases) {
        testWidgets('${row.name} in $language', (tester) async {
          await _dashboard(tester, [row.status], language);
          for (final text in language == 'en' ? row.en : row.ru) {
            expect(find.textContaining(text), findsOneWidget, reason: text);
          }
        });
      }
    }

    for (final (count, ru) in [
      (1, '1 правка'),
      (2, '2 правки'),
      (5, '5 правок'),
      (11, '11 правок'),
      (21, '21 правка'),
    ]) {
      testWidgets('space that is gone with $count edits in Russian',
          (tester) async {
        await _dashboard(
          tester,
          [_status(id: _gone, available: false, pending: count)],
          'ru',
        );
        expect(find.text('Пространство недоступно'), findsOneWidget);
        expect(find.text(ru), findsOneWidget);
      });
    }

    testWidgets('space that is gone in English', (tester) async {
      await _dashboard(
        tester,
        [_status(id: _gone, available: false, blocked: 1, waiting: 1)],
        'en',
      );
      expect(find.text('Space unavailable'), findsOneWidget);
      expect(find.text('2 edits'), findsOneWidget);
      expect(find.textContaining('Family'), findsWidgets);
    });

    testWidgets('a tap opens the held edits of the space', (tester) async {
      await _dashboard(tester, [_status(blocked: 1)], 'en');
      await tester.tap(find.text('Blocked: 1'));
      await tester.pumpAndSettle();
      expect(find.byType(HeldEditsScreen), findsOneWidget);
      // The list has the way back.
      expect(find.byType(BackButton), findsOneWidget);
      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(find.byType(HeldEditsScreen), findsNothing);
      expect(find.byType(DashboardScreen), findsOneWidget);
    });

    testWidgets('a space that disappeared keeps its row', (tester) async {
      // Still registered in the core, but gone from the list of spaces.
      await _dashboard(
        tester,
        [_status(id: _gone, blocked: 1)],
        'en',
      );
      expect(find.text('Space unavailable'), findsOneWidget);
      expect(find.text('1 edit'), findsOneWidget);
    });
  });

  group('plural forms', () {
    test('Russian picks the form of the number', () {
      const ru = AppLocalizations(Locale('ru'));
      String forms(int n) => ru.plural('editsCount', n);
      expect(
        [1, 2, 4, 5, 11, 12, 14, 21, 22, 25, 101, 111].map(forms),
        [
          '1 правка',
          '2 правки',
          '4 правки',
          '5 правок',
          '11 правок',
          '12 правок',
          '14 правок',
          '21 правка',
          '22 правки',
          '25 правок',
          '101 правка',
          '111 правок',
        ],
      );
    });

    test('English has one and other', () {
      const en = AppLocalizations(Locale('en'));
      expect(en.plural('editsCount', 1), '1 edit');
      expect(en.plural('editsCount', 0), '0 edits');
      expect(en.plural('editsCount', 2), '2 edits');
    });

    test('both languages have the same keys', () {
      final english = AppLocalizations.copyKeys('en');
      final russian = AppLocalizations.copyKeys('ru');
      expect(russian.difference(english), isEmpty);
      expect(english.difference(russian), isEmpty);
    });
  });

  group('held edits screen', () {
    final blocked = _state(
      statuses: [_status(blocked: 2)],
      held: [
        _edit(dependents: 2),
        _edit(
          title: 'Old contact',
          deletes: true,
          reason: 'quota_exceeded',
          operation: '00000000-0000-4000-8000-0000000000a2',
        ),
      ],
    );

    testWidgets('names the edit, its kind and the reason in Russian',
        (tester) async {
      await _pump(tester, blocked, const HeldEditsScreen(spaceId: _space),
          language: 'ru');
      expect(find.text('\u2068Buy milk\u2069'), findsOneWidget);
      expect(find.textContaining('Изменение'), findsOneWidget);
      expect(find.textContaining('Удаление'), findsOneWidget);
      expect(
          find.textContaining('Вам разрешено только читать'), findsOneWidget);
      expect(find.widgetWithText(OutlinedButton, 'Повторить'), findsOneWidget);
      expect(find.text('Удалить правку'), findsNWidgets(2));
    });

    testWidgets('names the edit, its kind and the reason in English',
        (tester) async {
      await _pump(tester, blocked, const HeldEditsScreen(spaceId: _space));
      expect(find.textContaining('Change'), findsOneWidget);
      expect(find.textContaining('Deletion'), findsOneWidget);
      expect(
          find.textContaining('You can only read this space'), findsOneWidget);
      expect(find.widgetWithText(OutlinedButton, 'Retry'), findsOneWidget);
      expect(find.text('Delete edit'), findsNWidgets(2));
    });

    for (final code in [
      'space_read_only',
      'space_membership_ended',
      'space_trashed',
      'forbidden',
      'quota_exceeded',
      'conflict',
      'device_revoked',
      'operation_id_conflict',
      'invalid_request',
      'payload_too_large',
    ]) {
      for (final language in ['en', 'ru']) {
        testWidgets('code $code has its own phrase in $language',
            (tester) async {
          await _pump(
            tester,
            _state(
              statuses: [_status(blocked: 1)],
              held: [_edit(reason: code)],
            ),
            const HeldEditsScreen(spaceId: _space),
            language: language,
          );
          // The general phrase is only for codes that are not known.
          expect(find.textContaining(RegExp(r'\((code|код):')), findsNothing);
          final phrase =
              AppLocalizations(Locale(language)).text('holdReason.$code');
          expect(phrase, isNot('holdReason.$code'));
          expect(find.textContaining(phrase), findsOneWidget);
        });
      }
    }

    testWidgets('an unknown code gets the general phrase with the code',
        (tester) async {
      await _pump(
        tester,
        _state(
          statuses: [_status(blocked: 1)],
          held: [_edit(reason: 'brand_new_code')],
        ),
        const HeldEditsScreen(spaceId: _space),
      );
      expect(
        find.textContaining(
            'The server refused the edit (code: brand_new_code)'),
        findsOneWidget,
      );
    });

    testWidgets('an edit that waits for keys has no buttons', (tester) async {
      await _pump(
        tester,
        _state(
          statuses: [_status(waiting: 1)],
          held: [
            _edit(
              state: HeldEditState.waitingForKeys,
              reason: 'stale_key_epoch',
            ),
          ],
        ),
        const HeldEditsScreen(spaceId: _space),
        language: 'ru',
      );
      expect(
        find.textContaining(
          'Ключи пространства сменились, пока правка не была отправлена. '
          'Она остаётся на этом телефоне',
        ),
        findsOneWidget,
      );
      expect(find.byType(OutlinedButton), findsNothing);
      expect(find.byType(TextButton), findsNothing);
      expect(find.text('Повторить'), findsNothing);
      expect(find.text('Удалить правку'), findsNothing);
    });

    testWidgets('the confirmation names the edit and its dependents',
        (tester) async {
      final controller = await _pump(
        tester,
        blocked,
        const HeldEditsScreen(spaceId: _space),
        language: 'ru',
      );
      await tester.tap(find.text('Удалить правку').first);
      await tester.pumpAndSettle();

      expect(find.textContaining('Buy milk'), findsWidgets);
      expect(find.textContaining('только с этого телефона'), findsOneWidget);
      expect(
          find.textContaining('не была сохранена на сервере'), findsOneWidget);
      expect(find.textContaining('ещё 2 правки'), findsOneWidget);
      expect(controller.discarded, isEmpty);
    });

    testWidgets('cancel is the default and calls nothing', (tester) async {
      final controller = await _pump(
        tester,
        blocked,
        const HeldEditsScreen(spaceId: _space),
      );
      await tester.tap(find.text('Delete edit').first);
      await tester.pumpAndSettle();

      final cancel = find.widgetWithText(FilledButton, 'Cancel');
      expect(cancel, findsOneWidget);
      expect(tester.widget<FilledButton>(cancel).autofocus, isTrue);
      await tester.tap(cancel);
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);
      expect(controller.discarded, isEmpty);
      expect(controller.retried, isEmpty);
    });

    testWidgets('a deletion without dependents does not mention them',
        (tester) async {
      await _pump(tester, blocked, const HeldEditsScreen(spaceId: _space));
      await tester.tap(find.text('Delete edit').last);
      await tester.pumpAndSettle();
      expect(find.textContaining('more'), findsNothing);
    });

    testWidgets('confirming deletes the edit', (tester) async {
      final controller =
          await _pump(tester, blocked, const HeldEditsScreen(spaceId: _space));
      await tester.tap(find.text('Delete edit').first);
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(TextButton, 'Delete'));
      await tester.pumpAndSettle();
      expect(controller.discarded, [_operation]);
    });

    for (final language in ['en', 'ru']) {
      testWidgets(
          language == 'en'
              ? 'discard asks again when the chain changed'
              : 'the repeated question is in Russian', (tester) async {
        final en = language == 'en';
        final controller = await _pump(
          tester,
          _state(statuses: [_status(blocked: 1)], held: [_edit()]),
          const HeldEditsScreen(spaceId: _space),
          language: language,
        );
        // Meanwhile an edit was made from it: the core deletes nothing.
        controller.changedTo = [_edit(dependents: 1)];
        await tester.tap(find.text(en ? 'Delete edit' : 'Удалить правку'));
        await tester.pumpAndSettle();
        expect(find.textContaining(en ? 'more edit' : 'ещё'), findsNothing);
        await tester
            .tap(find.widgetWithText(TextButton, en ? 'Delete' : 'Удалить'));
        await tester.pumpAndSettle();

        // Asked again, with the new number and why.
        expect(controller.discarded, [_operation]);
        expect(controller.shown, [0]);
        expect(find.byType(AlertDialog), findsOneWidget);
        expect(
          find.textContaining(en
              ? 'Nothing was deleted: the edits made from it changed'
              : 'Ничего не удалено: правки, сделанные на её основе, изменились'),
          findsOneWidget,
        );
        expect(
          find.textContaining(
              en ? 'One more edit made from it' : 'ещё 1 правка'),
          findsOneWidget,
        );
        // Cancel stays the default, and cancelling deletes nothing more.
        final cancel =
            find.widgetWithText(FilledButton, en ? 'Cancel' : 'Отмена');
        expect(tester.widget<FilledButton>(cancel).autofocus, isTrue);
        await tester.tap(cancel);
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsNothing);
        expect(controller.discarded, [_operation]);
      });
    }

    testWidgets('a second confirmation passes the new count', (tester) async {
      final controller = await _pump(
        tester,
        _state(statuses: [_status(blocked: 1)], held: [_edit()]),
        const HeldEditsScreen(spaceId: _space),
      );
      controller.changedTo = [_edit(dependents: 3)];
      await tester.tap(find.text('Delete edit'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(TextButton, 'Delete'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(TextButton, 'Delete'));
      await tester.pumpAndSettle();
      expect(controller.discarded, [_operation, _operation]);
      expect(controller.shown, [0, 3]);
      expect(find.byType(AlertDialog), findsNothing);
    });

    testWidgets('an edit that is gone after the change is not asked about',
        (tester) async {
      final controller = await _pump(
        tester,
        _state(statuses: [_status(blocked: 1)], held: [_edit()]),
        const HeldEditsScreen(spaceId: _space),
      );
      controller.changedTo = const [];
      await tester.tap(find.text('Delete edit'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(TextButton, 'Delete'));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);
      expect(controller.discarded, [_operation]);
    });

    testWidgets('retry asks for the space, and buttons wait for it',
        (tester) async {
      final controller =
          await _pump(tester, blocked, const HeldEditsScreen(spaceId: _space));
      controller.hold = Completer<void>();
      await tester.tap(find.text('Retry'));
      await tester.pump();

      expect(controller.retried, [_space]);
      expect(
        tester
            .widget<OutlinedButton>(
                find.widgetWithText(OutlinedButton, 'Retry'))
            .onPressed,
        isNull,
      );
      final remove = find.widgetWithText(TextButton, 'Delete edit');
      for (final button in tester.widgetList<TextButton>(remove)) {
        expect(button.onPressed, isNull);
      }
      controller.hold!.complete();
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<OutlinedButton>(
                find.widgetWithText(OutlinedButton, 'Retry'))
            .onPressed,
        isNotNull,
      );
    });

    testWidgets('shows the error of the last action', (tester) async {
      await _pump(
        tester,
        _state(
          statuses: [_status(blocked: 1)],
          held: [_edit()],
          error: 'Failed to delete the edit: storage busy',
        ),
        const HeldEditsScreen(spaceId: _space),
      );
      expect(find.textContaining('storage busy'), findsOneWidget);
    });

    testWidgets('an unavailable space has no retry, only deletion',
        (tester) async {
      await _pump(
        tester,
        _state(
          statuses: [_status(id: _gone, available: false, blocked: 1)],
          held: [_edit(space: _gone)],
        ),
        const HeldEditsScreen(spaceId: _gone),
      );
      expect(find.text('Space unavailable'), findsOneWidget);
      expect(find.text('Retry'), findsNothing);
      expect(find.text('Delete edit'), findsOneWidget);
    });

    testWidgets('waiting edits are not hidden behind an empty list',
        (tester) async {
      await _pump(
        tester,
        _state(statuses: [_status(pending: 2)]),
        const HeldEditsScreen(spaceId: _space),
      );
      expect(find.text('Not sent: 2'), findsOneWidget);
      expect(find.text('No edits are held'), findsNothing);
    });

    testWidgets('a title of 500 characters does not push the warning away',
        (tester) async {
      final title = List.generate(100, (n) => 'word$n\nnext line').join(' ');
      expect(title.length, greaterThan(500));
      await _pump(
        tester,
        _state(
          statuses: [_status(blocked: 1)],
          held: [_edit(title: title, dependents: 2)],
        ),
        const HeldEditsScreen(spaceId: _space),
        language: 'ru',
      );
      await tester.tap(find.text('Удалить правку'));
      await tester.pumpAndSettle();
      final height =
          tester.view.physicalSize.height / tester.view.devicePixelRatio;
      for (final text in ['только с этого телефона', 'ещё 2 правки']) {
        final rect = tester.getRect(find.textContaining(text));
        expect(rect.bottom, lessThanOrEqualTo(height), reason: text);
      }
    });

    testWidgets('a long title ends with an ellipsis in the list',
        (tester) async {
      await _pump(
        tester,
        _state(
          statuses: [_status(blocked: 1)],
          held: [_edit(title: 'long ' * 200)],
        ),
        const HeldEditsScreen(spaceId: _space),
      );
      expect(find.textContaining(RegExp('…\u2069\$')), findsOneWidget);
    });

    test('a title cannot reorder the words around it', () {
      final shown = safeTitle('a\u202eb\u2069 c\n\n d', 'Untitled');
      expect(shown, '\u2068ab c d\u2069');
      expect(safeTitle('  \n ', 'Untitled'), 'Untitled');
    });

    testWidgets('says so when nothing is held', (tester) async {
      await _pump(tester, _state(), const HeldEditsScreen(spaceId: _space));
      expect(find.text('No edits are held'), findsOneWidget);
    });

    testWidgets('a large font does not break the rows', (tester) async {
      tester.view.physicalSize = const Size(600, 1600);
      tester.view.devicePixelRatio = 2;
      addTearDown(tester.view.reset);
      await _pump(
        tester,
        _state(
          statuses: [_status(blocked: 1)],
          held: [
            _edit(
              title: 'A very long title of an edit that someone else wrote '
                  'and that does not fit in two lines of the screen at all',
              dependents: 12,
            ),
          ],
        ),
        const HeldEditsScreen(spaceId: _space),
        language: 'ru',
        textScale: 2,
      );
      expect(tester.takeException(), isNull);
      await tester.tap(find.text('Удалить правку'));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    });
  });
}
