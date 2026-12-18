import 'package:flutter_test/flutter_test.dart';

import 'package:kamori_mobile/src/models/bridge_models.dart';
import 'package:kamori_mobile/src/rust/rust_bridge_api.dart';
import 'package:kamori_mobile/src/rust/rust_bridge_mock.dart';

void main() {
  group('MockRustBridgeApi', () {
    test('returns failure when username or password is empty', () async {
      final bridge = MockRustBridgeApi();

      final result = await bridge.passwordLogin(
        cloudBaseUrl: 'http://127.0.0.1:3000',
        username: '',
        password: '',
      );

      expect(result.accessToken, isNull);
      expect(result.totpContinuationToken, isNull);
      expect(result.totpVerified, isFalse);
    });

    test('returns a continuation first and a session after totp', () async {
      final bridge = MockRustBridgeApi();

      final continuation = await bridge.passwordLogin(
        cloudBaseUrl: 'http://127.0.0.1:3000',
        username: 'alice',
        password: 'secret',
      );
      final authed = await bridge.passwordLogin(
        cloudBaseUrl: 'http://127.0.0.1:3000',
        username: 'alice',
        password: 'secret',
        totpCode: '123456',
      );

      expect(continuation.accessToken, isNull);
      expect(continuation.totpContinuationToken, isNotNull);
      expect(authed.accessToken, isNotNull);
      expect(authed.totpVerified, isTrue);
    });

    test('configures offline synchronization without a local server', () async {
      final bridge = MockRustBridgeApi();

      await bridge.configureSync(
        username: 'alice',
        cloudBaseUrl: 'http://127.0.0.1:3000',
        sqlitePath: '.kamori/mobile-cache.sqlite3',
        accessToken: 'session',
        sqliteKey: List<int>.filled(32, 7),
      );
      final synced = await bridge.syncNow();
      expect(synced.applied, 1);
      expect(synced.retryLater, isFalse);
    });

    test('keeps held edits so that the screen has something to show', () async {
      final bridge = MockRustBridgeApi();
      const edit = HeldEdit(
        spaceId: 'gone',
        operationId: 'op',
        title: 'Buy milk',
        deletesItem: false,
        state: HeldEditState.blocked,
        reasonCode: 'space_read_only',
        dependents: 2,
        chainDigest: 'chain-a',
      );
      bridge.holdEdit(edit);

      final status = (await bridge.spaceStatuses()).single;
      expect((status.available, status.blocked), (false, 1));
      expect(await bridge.heldEdits(), [edit]);
      // Without a key there is nothing to send.
      await expectLater(
        bridge.releaseBlockedEdits(spaceId: 'gone'),
        throwsStateError,
      );
      expect(await bridge.heldEdits(), [edit]);
      // Another chain than the one shown, even as long, deletes nothing.
      await expectLater(
        bridge.discardBlockedEdit(
            spaceId: 'gone', operationId: 'op', shownChain: 'chain-b'),
        throwsA(predicate((error) => '$error'.startsWith(kEditChanged))),
      );
      expect(await bridge.heldEdits(), [edit]);
      expect(
        await bridge.discardBlockedEdit(
            spaceId: 'gone', operationId: 'op', shownChain: 'chain-a'),
        3,
      );
      expect(await bridge.heldEdits(), isEmpty);
    });

    test('release sends again and keeps what the server refuses', () async {
      final bridge = MockRustBridgeApi();
      final space = (await bridge.createCollection(name: 'Family')).id;
      final edit = HeldEdit(
        spaceId: space,
        operationId: 'op',
        title: 'Buy milk',
        deletesItem: false,
        state: HeldEditState.blocked,
        reasonCode: 'space_read_only',
        dependents: 0,
        chainDigest: 'chain',
      );
      bridge.holdEdit(edit);
      await bridge.releaseBlockedEdits(spaceId: space);
      expect(await bridge.heldEdits(), [edit]);
      bridge.serverAcceptsReleasedEdits = true;
      await bridge.releaseBlockedEdits(spaceId: space);
      expect(await bridge.heldEdits(), isEmpty);
    });

    test('rejects invalid collection key registration payload', () async {
      final bridge = MockRustBridgeApi();

      expect(
        () => bridge.registerCollectionKey(
            collectionId: '',
            keyEpoch: 1,
            syncStartSeq: 0,
            cmk: List.filled(32, 1)),
        throwsArgumentError,
      );
      expect(
        () => bridge.registerCollectionKey(
          collectionId: 'collection-1',
          keyEpoch: 1,
          syncStartSeq: 0,
          cmk: List.filled(31, 1),
        ),
        throwsArgumentError,
      );
    });

    test('creates and redeems invite code', () async {
      final bridge = MockRustBridgeApi();

      final issued = await bridge.createInviteCode(
        collectionId: 'collection-1',
        collectionKey: List.filled(32, 2),
        ttlMinutes: 30,
      );

      final redeemed = await bridge.redeemInviteCode(inviteCode: issued.code);

      expect(issued.code, matches(RegExp(r'^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$')));
      expect(redeemed.collectionId, 'collection-1');
      expect(redeemed.collectionKey, hasLength(32));
    });
  });
}
