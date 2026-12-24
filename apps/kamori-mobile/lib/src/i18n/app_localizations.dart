import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';

class AppLocalizations {
  const AppLocalizations(this.locale);

  final Locale locale;

  static const supportedLocales = <Locale>[Locale('en'), Locale('ru')];

  static AppLocalizations of(BuildContext context) =>
      Localizations.of<AppLocalizations>(context, AppLocalizations)!;

  static Locale resolve(Locale? deviceLocale) =>
      deviceLocale?.languageCode == 'ru'
          ? const Locale('ru')
          : const Locale('en');

  String text(String key) =>
      (_copy[locale.languageCode] ?? _copy['en']!)[key] ??
      _copy['en']![key] ??
      key;

  /// The phrase keys the app puts into an error in place of text. Only these are put
  /// into words: a line of raw error text that happens to equal another key (`ok`,
  /// `retry`) stays as it is.
  static const errorKeys = <String>{
    'earlierSessionNotEnded',
    'staleNativeLibrary',
    'logoutNotConfirmed',
    'signInCodeWrong',
    'signInCodeUsed',
    'signInCodesBlocked',
    'spaceLimitReached',
    'inviteQuotaExceeded',
    'inviteTooLarge',
    'rotationRefused',
    'rotationConflict',
    'rotationHistoryMissing',
    'rotationNotStarted',
    'rotationUnconfirmed',
    'projection.contactsUnavailable',
    'projection.contactsPermission',
    'projection.noLocalCalendarSource',
    'projection.calendarNotLocal',
    'projection.calendarPaused',
    'projection.calendarCreateFailed',
  };

  /// An error as the app keeps it: error keys and raw text, one per line. A line that
  /// is one of [errorKeys] is put into words, and so is `serverRefused:<code>` with a
  /// code of Kamori's form; every other line stays as it is.
  String message(String error) => error.split('\n').map((line) {
        if (errorKeys.contains(line)) return text(line);
        final refused = _serverRefused.firstMatch(line);
        if (refused != null) {
          return format('serverRefused', {'code': refused[1]!});
        }
        return line;
      }).join('\n');

  static final _serverRefused = RegExp(r'^serverRefused:([a-z0-9_]{1,64})$');

  /// Fills `{name}` marks in a text.
  String format(String key, Map<String, Object> values) {
    var result = text(key);
    for (final entry in values.entries) {
      result = result.replaceAll('{${entry.key}}', '${entry.value}');
    }
    return result;
  }

  /// Picks the form of a counted noun: `key_one`, `key_few`, `key_many` or
  /// `key_other`, and puts the number in place of `{n}`.
  String plural(String key, int count) {
    final category = _pluralCategory(count);
    return text('${key}_$category').replaceAll('{n}', '$count');
  }

  String _pluralCategory(int count) {
    if (locale.languageCode == 'ru') {
      final lastDigit = count % 10;
      final lastTwoDigits = count % 100;
      if (lastDigit == 1 && lastTwoDigits != 11) return 'one';
      if (lastDigit >= 2 &&
          lastDigit <= 4 &&
          (lastTwoDigits < 12 || lastTwoDigits > 14)) {
        return 'few';
      }
      return 'many';
    }
    return count == 1 ? 'one' : 'other';
  }

  /// The keys of a language, without the plural suffix, to compare languages.
  @visibleForTesting
  static Set<String> copyKeys(String languageCode) => _copy[languageCode]!
      .keys
      .map((key) => key.replaceFirst(RegExp(r'_(one|few|many|other)$'), ''))
      .toSet();

  static const LocalizationsDelegate<AppLocalizations> delegate =
      _AppLocalizationsDelegate();

  static const _copy = <String, Map<String, String>>{
    'en': {
      'registration':
          'Registration is available in the Kamori web app. Use your existing account here.',
      'username': 'Username',
      'password': 'Password',
      'totp': 'TOTP or backup code (optional)',
      'signInCodeWrong':
          'The two-factor code is wrong. Enter the current code.',
      'signInCodeUsed':
          'This code was already used. Wait up to 30 seconds for the next one.',
      'signInCodesBlocked':
          'Too many wrong codes. Wait up to an hour, or enter a backup code. If it was not you, someone knows your password: change it in the web app.',
      'login': 'Sign in',
      'cacheUnreadable': 'Local data on this device cannot be opened',
      'cacheReset': 'Reset local data',
      'cacheResetBody':
          'Data will be downloaded again after you sign in. Edits that were not sent from this device will not appear in the app; the old files stay on the device.',
      'cacheResetConfirm': 'Reset',
      'passkeyPlan':
          'Mobile passkey sign-in will arrive with native platform credential support. This release uses OPAQUE password sign-in.',
      'organizer': 'Organizer',
      'invites': 'Invites',
      'logout': 'Log out',
      'encryptedOrganizer': 'Your encrypted organizer',
      'events': 'Events',
      'tasks': 'Tasks',
      'contacts': 'Contacts',
      'encryptedSync': 'Encrypted sync',
      'appliedItems': 'Applied items',
      'lastSync': 'Last sync',
      'never': 'Never',
      'syncNow': 'Sync now',
      'backgroundSync': 'Background sync',
      'backgroundSyncBody':
          'Uses native scheduled work; no localhost server is started.',
      'spaces': 'Spaces',
      'newSpace': 'New space name',
      'createSpace': 'Create space',
      'noSpaces': 'No spaces yet.',
      'syncSettings': 'Sync settings',
      'serviceUrl': 'Kamori service URL',
      'encryptedCache': 'Encrypted local cache',
      'apply': 'Apply',
      'advancedConnection': 'Advanced connection',
      'advancedConnectionBody':
          'Only change this when connecting to a trusted self-hosted Kamori server.',
      'serviceUrlHelp': 'HTTPS origin, without a path',
      'language': 'Language',
      'system': 'System',
      'english': 'English',
      'russian': 'Russian',
      'systemIntegration': 'System integration',
      'systemIntegrationBody':
          'Choose separately for each space whether to create plaintext copies for built-in phone apps. Kamori never runs a localhost DAV server on mobile.',
      'calendarProjection': 'Show events in Calendar',
      'calendarPermission': 'Requires full Calendar permission.',
      'contactsProjection': 'Show people in Contacts',
      'tasksStay':
          'Tasks remain inside Kamori in this release. System copies are one-way projections; edit the encrypted source in Kamori.',
      'showData': 'Show Kamori data in',
      'projectionWarning.android':
          'This creates decrypted copies in a calendar that stays on this phone; Android does not sync it to any account, though phone makers\' own clouds are not checked yet. They are included in the phone\'s backups: with Google backup on, Google stores them. Other apps with Calendar access can read them. Kamori stays fully usable if you decline.',
      'projectionWarning.ios':
          'This creates decrypted copies in a calendar that stays on this iPhone; Kamori never writes them to iCloud. They are included in the iPhone\'s backups: an iCloud backup keeps them with Apple, end-to-end encrypted only when Advanced Data Protection is on. Other apps with Calendar access can read them. Kamori stays fully usable if you decline.',
      'calendarLocalOnly':
          'Kamori creates its calendar only on this iPhone, never in iCloud. With iCloud Calendar on, an iPhone may offer no such place, and then this option is unavailable.',
      'contactsUnavailable':
          'Not available yet. Copies would go to the phone\'s contacts account, which syncs to Google or iCloud. Kamori will show people in Contacts once it has a separate store of its own on the phone.',
      'contactsPaused.title': 'Contact copies are no longer updated',
      'contactsPaused.body':
          'Kamori stopped writing to the phone\'s Contacts. The copies it made earlier are still in the phone\'s default contacts account and may have reached Google or iCloud. Your data in Kamori is not affected. Keep the copies or remove them?',
      'contactsRemove.title': 'Remove contact copies?',
      'contactsRemove.android':
          'Kamori will ask the phone to delete only cards that are exactly its own copy: the same name, phones, emails, addresses, company, website, birthday and note that Kamori wrote, no photo and nothing else. A card in which anything was added or changed, or which is linked with another contact, is left alone, and you will get its name. The deletion reaches a synced account on its next sync, and removal from the cloud is not guaranteed: Google, for example, keeps deleted contacts in its trash for 30 days.',
      'contactsRemove.ios':
          'On iPhone, Kamori cannot tell whether a copy was linked with one of your own contacts, so it deletes nothing itself. You will get the names of the cards to delete in Contacts. With iCloud Contacts on, that deletion reaches iCloud too, but removal from the cloud is not guaranteed.',
      'contactsRemoved.title': 'Contact copies',
      'contactsRemoved.removed_one': '{n} copy was removed.',
      'contactsRemoved.removed_other': '{n} copies were removed.',
      'contactsRemoved.notFound_one':
          '{n} copy was not found; it may have been merged into another card.',
      'contactsRemoved.notFound_other':
          '{n} copies were not found; they may have been merged into other cards.',
      'contactsRemoved.kept': 'Delete these cards in Contacts yourself:',
      'calendarPaused.title': 'Kamori calendar is no longer updated',
      'calendarPaused.body':
          'The Kamori calendar on this phone is now in “{source}”, not only on the device. Kamori stopped writing to it so that your data does not go to a cloud. Your data in Kamori is not affected. If you keep it, calendar copies are turned off for all spaces and its events stay in “{source}” until you delete it; settings keep a line to do that later. Keep that calendar or delete it?',
      'keepCalendar': 'Keep calendar',
      'deleteCalendar': 'Delete calendar',
      'calendarDelete.title': 'Delete the Kamori calendar?',
      'calendarDelete.body':
          'Kamori will delete every event that still carries its mark in the description, even if you moved or renamed it, then the calendar itself if nothing else is left in it. Events you added, and events whose description you changed, stay. The deletion reaches “{source}” on its next sync, and removal from the cloud is not guaranteed: the service may keep a copy, for example in an archive.',
      'calendarRemoved.title': 'Kamori calendar',
      'calendarRemoved.deleted': 'The calendar was deleted.',
      'calendarRemoved.kept':
          'The calendar was kept: it holds an event without Kamori\'s mark, one you added or whose description you changed. Kamori removed the copies of the events it still has and stopped searching at that event, so older copies may remain; to remove everything, delete the calendar in the Calendar app. Settings keep a line to delete it again once your events are gone.',
      'calendarRemoved.missing':
          'The calendar is no longer on this phone; there was nothing to delete.',
      'calendarWaiting':
          'Calendar copies are waiting: right now this phone has no calendar that stays on the device only, for example because iCloud Calendar is on. Kamori does not write to iCloud. The copies appear by themselves once such a calendar is available again; everything stays available in Kamori.',
      'calendarCreateFailed':
          'Kamori could not create its calendar on this phone. It tries again on the next sync; everything stays available in Kamori.',
      'keptCalendar.title': 'Kamori calendar in {source}',
      'keptCalendar.body':
          'You kept it. Kamori no longer writes to it, and its events stay in {source} until you delete it.',
      'keptCalendar.delete': 'Delete',
      'ok': 'OK',
      'projection.contactsUnavailable':
          'Contacts are not available yet: copies would go to an account that syncs to Google or iCloud.',
      'projection.contactsPermission':
          'Kamori needs access to Contacts to find its copies. Nothing was deleted.',
      'projection.noLocalCalendarSource':
          'This phone has no calendar that stays on the device only; with iCloud Calendar on, an iPhone usually has none. Kamori does not write to iCloud, so events are not shown in Calendar. Everything stays available in Kamori.',
      'projection.calendarNotLocal':
          'The Kamori calendar is no longer on this device only. Kamori stopped writing to it; see the notice above.',
      'projection.calendarCreateFailed':
          'Kamori could not create its calendar on this phone. Try again later; everything stays available in Kamori.',
      'projection.calendarPaused':
          'First choose what to do with the Kamori calendar in the notice above.',
      'notNow': 'Not now',
      'continue': 'Continue',
      'disableIntegration': 'Disable system integration?',
      'disableBody':
          'Future updates will stop. Keep or remove the Kamori-created copies already stored on this phone?',
      'cancel': 'Cancel',
      'keepCopies': 'Keep copies',
      'removeCopies': 'Remove copies',
      'refresh': 'Refresh local data',
      'all': 'All',
      'newItem': 'New item',
      'newOrganizerItem': 'New organizer item',
      'editItem': 'Edit item',
      'editSeries': 'Edit series',
      'unsupportedRecurrence':
          'This imported recurrence cannot be displayed here. Its original calendar data is preserved for DAV clients.',
      'deleteSeries': 'Delete series',
      'encryptedSpace': 'Encrypted space',
      'itemType': 'Item type',
      'calendarEvent': 'Calendar event',
      'task': 'Task',
      'contact': 'Contact',
      'fullName': 'Full name',
      'title': 'Title',
      'completed': 'Completed',
      'open': 'Open',
      'email': 'Email',
      'phone': 'Phone',
      'starts': 'Starts',
      'ends': 'Ends',
      'endsInclusive': 'End date (inclusive)',
      'save': 'Save',
      'notSet': 'Not set',
      'conflictCopy': 'Conflict copy',
      'delete': 'Delete',
      'emptyOrganizer':
          'Nothing here yet. Create an encrypted space, then add your first event, task, or contact.',
      'inviteIntro':
          'Only registered Kamori users can accept invite codes and join a space.',
      'noLocalSpaces':
          'No local spaces yet. You can still redeem an invite code below.',
      'generateInvite': 'Generate invite code',
      'space': 'Space',
      'codeLifetime': 'Code lifetime',
      'generateCode': 'Generate code',
      'shareCode': 'Share this code:',
      'validFor': 'Valid for',
      'minutes': 'minutes',
      'copyCode': 'Copy code',
      'codeCopied': 'Code copied.',
      'inviteGenerated': 'Invite code generated.',
      'redeemInvite': 'Redeem invite code',
      'inviteCode': 'Invite code',
      'joinSpace': 'Join space',
      'joinedSpace': 'Joined space',
      'dismiss': 'Dismiss',
      'searchContacts': 'Search contacts',
      'searchTasks': 'Search tasks',
      'showCompleted': 'Show completed tasks',
      'sortByName': 'Sort by name',
      'sortByFamily': 'Sort by family name',
      'sortByOrganization': 'Sort by organization',
      'displayName': 'Display name',
      'notes': 'Notes',
      'categories': 'Categories',
      'commaSeparated': 'Separate categories with commas',
      'due': 'Due',
      'priority': 'Priority',
      'none': 'None',
      'high': 'High',
      'medium': 'Medium',
      'low': 'Low',
      'allDay': 'All-day event',
      'location': 'Location',
      'repeat': 'Repeat',
      'daily': 'Daily',
      'weekly': 'Weekly',
      'monthly': 'Monthly',
      'yearly': 'Yearly',
      'reminder': 'Reminder for system/DAV apps',
      'atTime': 'At start or due time',
      'tenMinutesBefore': '10 minutes before',
      'oneHourBefore': '1 hour before',
      'oneDayBefore': '1 day before',
      'importedValue': 'Imported value',
      'givenName': 'Given name',
      'familyName': 'Family name',
      'organization': 'Organization',
      'jobTitle': 'Job title',
      'emailAddresses': 'Email addresses',
      'phoneNumbers': 'Phone numbers',
      'onePerLineWithLabel': 'One per line, for example “work: value”',
      'address': 'Address',
      'addAddress': 'Add address',
      'removeAddress': 'Remove address',
      'label': 'Label',
      'namePrefix': 'Name prefix',
      'middleName': 'Middle name',
      'nameSuffix': 'Name suffix',
      'street': 'Street',
      'city': 'City',
      'region': 'Region',
      'postalCode': 'Postal code',
      'country': 'Country',
      'birthday': 'Birthday',
      'website': 'Website',
      'favorite': 'Favorite contact',
      'titleRequired': 'Enter a title or display name.',
      'validEventRange': 'Choose a start and an end later than the start.',
      'saveFailed':
          'The item could not be saved. Review the error above and try again.',
      'spaceFull':
          'This space is almost out of room: items cannot be created or changed, only deleted. Deleting does not free any room. The owner of the server can make room by raising the limit; new items can be created in a new space.',
      'ownerStorageFull':
          'The owner of this space is running out of room: items cannot be created or changed, only deleted. Let the owner know.',
      'inviteQuotaExceeded':
          'Nobody can be invited: this space is almost out of room. Every invite writes a copy of all items.',
      'inviteTooLarge':
          'Nobody can be invited: this space is too large for a new member to be added in this version. Its items and members are unchanged.',
      'serverRefused': 'Kamori could not finish this ({code}).',
      'rotationRefused': 'The server refused the key change.',
      'rotationConflict':
          'The space changed during the key change. Try again later.',
      'rotationUnconfirmed':
          'The server did not confirm the key change. Sync and try again.',
      'rotationNotStarted':
          'The key change was not sent: too little time was left for it. Nothing changed; try again.',
      'rotationHistoryMissing':
          "Members cannot be changed from this device: it does not have the space's older items, from before a member was removed without a copy of them. Do it from a device that has them; this one gets them in a later version of Kamori. Nothing changed.",
      'spaceLimitReached':
          'This account already owns as many spaces as the server allows, counting those in the trash.',
      'unsnapshottedNotice':
          'A member was removed without a copy of the items: the server was out of room. Devices connected later do not see the older items yet; nothing was deleted.',
      'unsnapshottedTooLargeNotice':
          'A member was removed without a copy of the items: the space is too large for one key change. Devices connected later do not see the older items yet, and nobody can be invited in this version; nothing was deleted.',
      'emptyTasks':
          'No open tasks. Create one with a due time, priority, or DAV reminder metadata.',
      'emptyEvents': 'No events on this date. Tap New item to schedule one.',
      'emptyContacts':
          'No matching contacts. Add a person or change the search.',
      'spaceSynced': 'Synced',
      'spaceNeverSynced': 'Not synced yet',
      'spaceNotSent': 'Not sent: {n}',
      'spaceBlocked': 'Blocked: {n}',
      'spaceWaitingForKeys': 'Waiting for new keys: {n}',
      'spaceStopped': 'Stopped: {reason}',
      'spaceUnavailable': 'Space unavailable',
      'editsCount_one': '{n} edit',
      'editsCount_other': '{n} edits',
      'stopReason.offline': 'No connection',
      'stopReason.rate_limited': 'The server asks to wait',
      'stopReason.unavailable': 'The server is not responding',
      'stopReason.session_ended': 'The session ended, sign in again',
      'stopReason.access_lost': 'Access to the space was removed',
      'stopReason.space_trashed': 'The space is in the trash',
      'stopReason.missing_key': 'The key of the space is missing',
      'stopReason.invalid_history':
          'The history of the space cannot be verified',
      'stopReason.storage': 'Local data could not be read or written',
      'stopReason.read_too_slow':
          'The connection is too slow for an entry of this space; Kamori tries again later',
      'logoutNotConfirmed':
          'Signed out on this device, but the server did not confirm it. Kamori asks the server again to end the session when the app starts and before the next sign-in. If nobody uses the session, it closes after 90 days; to close it now, open Settings → Devices & sessions in the Kamori web app.',
      'staleNativeLibrary':
          'This copy of Kamori is damaged: its parts come from different versions. Install Kamori again from the app store.',
      'earlierSessionNotEnded':
          'The server did not confirm the end of an earlier session on this phone. Kamori asks the server again when the app starts, before a sign-in and after a sign-out. If nobody uses the session, it closes after 90 days; to close it now, open Settings → Devices & sessions in the Kamori web app.',
      'heldEditsTitle': 'Edits not sent',
      'heldEditsEmpty': 'No edits are held',
      'heldEditChange': 'Change',
      'heldEditDeletion': 'Deletion',
      'heldEditUntitled': 'Untitled',
      'holdReason.space_read_only': 'You can only read this space',
      'holdReason.space_membership_ended':
          'You are no longer a member of this space',
      'holdReason.space_trashed': 'The space is in the trash',
      'holdReason.forbidden': 'You are not allowed to change this space',
      'holdReason.quota_exceeded': 'The limit of the space was reached',
      'holdReason.conflict': 'The server found the edit in conflict',
      'holdReason.device_revoked': 'This device was removed from the account',
      'holdReason.operation_id_conflict':
          'The server already holds another edit with the same id',
      'holdReason.invalid_request': 'The server did not accept the request',
      'holdReason.payload_too_large': 'The edit is too large',
      'holdReasonUnknown': 'The server refused the edit (code: {code})',
      'holdWaitingForKeys':
          'The keys of the space changed before this edit was sent. It stays on this phone.',
      'retry': 'Retry',
      'deleteEdit': 'Delete edit',
      'deleteEditTitle': 'Delete this edit?',
      'deleteEditBody':
          'The edit “{title}” will be deleted from this phone only. It was never saved on the server.',
      'deleteEditDependents_one':
          'One more edit made from it will be deleted too.',
      'deleteEditDependents_other':
          '{n} more edits made from it will be deleted too.',
      'deleteEditChanged':
          'Nothing was deleted: the edits made from it changed while you decided. Check what will be deleted now.',
    },
    'ru': {
      'registration':
          'Регистрация доступна в веб-приложении Kamori. Здесь войдите в существующий аккаунт.',
      'username': 'Имя пользователя',
      'password': 'Пароль',
      'totp': 'TOTP или резервный код (необязательно)',
      'signInCodeWrong':
          'Неверный код двухфакторной аутентификации. Введите текущий код.',
      'signInCodeUsed':
          'Этот код уже использован. Подождите следующего, до 30 секунд.',
      'signInCodesBlocked':
          'Слишком много неверных кодов. Подождите до часа или введите резервный код. Если коды вводили не вы, кто-то знает ваш пароль: смените его в веб-приложении.',
      'login': 'Войти',
      'cacheUnreadable': 'Локальные данные на этом устройстве не открываются',
      'cacheReset': 'Сбросить локальные данные',
      'cacheResetBody':
          'Данные с сервера загрузятся заново после входа. Правки, которые не успели отправиться с этого устройства, в приложении не появятся; старые файлы останутся на устройстве.',
      'cacheResetConfirm': 'Сбросить',
      'passkeyPlan':
          'Вход с passkey появится вместе с нативной поддержкой учётных данных платформы. В этой версии используется парольный вход OPAQUE.',
      'organizer': 'Органайзер',
      'invites': 'Приглашения',
      'logout': 'Выйти',
      'encryptedOrganizer': 'Ваш зашифрованный органайзер',
      'events': 'События',
      'tasks': 'Задачи',
      'contacts': 'Контакты',
      'encryptedSync': 'Зашифрованная синхронизация',
      'appliedItems': 'Применено элементов',
      'lastSync': 'Последняя синхронизация',
      'never': 'Никогда',
      'syncNow': 'Синхронизировать',
      'backgroundSync': 'Фоновая синхронизация',
      'backgroundSyncBody':
          'Использует системные фоновые задачи; localhost-сервер не запускается.',
      'spaces': 'Пространства',
      'newSpace': 'Название пространства',
      'createSpace': 'Создать пространство',
      'noSpaces': 'Пространств пока нет.',
      'syncSettings': 'Настройки синхронизации',
      'serviceUrl': 'Адрес сервиса Kamori',
      'encryptedCache': 'Зашифрованный локальный кеш',
      'apply': 'Применить',
      'advancedConnection': 'Расширенные настройки подключения',
      'advancedConnectionBody':
          'Меняйте адрес только для подключения к доверенному self-hosted серверу Kamori.',
      'serviceUrlHelp': 'HTTPS-адрес без дополнительного пути',
      'language': 'Язык',
      'system': 'Системный',
      'english': 'Английский',
      'russian': 'Русский',
      'systemIntegration': 'Системная интеграция',
      'systemIntegrationBody':
          'Для каждого пространства отдельно выберите, создавать ли расшифрованные копии во встроенных приложениях телефона. На мобильных устройствах Kamori не запускает localhost DAV-сервер.',
      'calendarProjection': 'Показывать события в Календаре',
      'calendarPermission': 'Нужен полный доступ к Календарю.',
      'contactsProjection': 'Показывать людей в Контактах',
      'tasksStay':
          'В этой версии задачи остаются внутри Kamori. Системные копии односторонние; редактируйте зашифрованный оригинал в Kamori.',
      'showData': 'Показать данные Kamori в',
      'projectionWarning.android':
          'На телефоне появятся расшифрованные копии в календаре, который хранится только на устройстве; Android не синхронизирует его ни с одним аккаунтом, но собственные облака производителей телефонов ещё не проверены. Они попадают в резервные копии телефона: если включено резервное копирование Google, их хранит Google. Другие приложения с доступом к Календарю могут их читать. Если отказаться, Kamori продолжит работать полностью.',
      'projectionWarning.ios':
          'На iPhone появятся расшифрованные копии в календаре, который хранится только на этом устройстве; в iCloud Kamori их не записывает. Они попадают в резервные копии iPhone: резервная копия в iCloud хранит их у Apple, со сквозным шифрованием только при включённой «Расширенной защите данных». Другие приложения с доступом к Календарю могут их читать. Если отказаться, Kamori продолжит работать полностью.',
      'calendarLocalOnly':
          'Kamori создаёт свой календарь только на этом iPhone, никогда в iCloud. Если включены календари iCloud, такого места на iPhone может не быть, и тогда эта функция недоступна.',
      'contactsUnavailable':
          'Пока недоступно. Копии попали бы в аккаунт контактов телефона, а он синхронизируется с Google или iCloud. Kamori покажет людей в Контактах, когда у него появится собственное отдельное хранилище на телефоне.',
      'contactsPaused.title': 'Копии контактов больше не обновляются',
      'contactsPaused.body':
          'Kamori больше не записывает данные в Контакты телефона. Созданные раньше копии остались в аккаунте контактов по умолчанию и могли попасть в Google или iCloud. Ваши данные в Kamori не затронуты. Сохранить копии или удалить их?',
      'contactsRemove.title': 'Удалить копии контактов?',
      'contactsRemove.android':
          'Kamori попросит телефон удалить только карточки, которые в точности совпадают с его копией: то же имя, телефоны, почта, адреса, организация, сайт, день рождения и заметка, что записал Kamori, без фото и без чего-либо ещё. Карточка, в которую что-то добавили или в которой что-то изменили, а также связанная с другим контактом, останется, и вы получите её имя. Удаление дойдёт до синхронизируемого аккаунта при следующей синхронизации, но удаление из облака не гарантировано: например, Google хранит удалённые контакты в корзине 30 дней.',
      'contactsRemove.ios':
          'На iPhone Kamori не может определить, связана ли копия с вашим собственным контактом, поэтому сам ничего не удаляет. Вы получите список карточек, которые нужно удалить в Контактах. Если включены контакты iCloud, удаление дойдёт и до iCloud, но удаление из облака не гарантировано.',
      'contactsRemoved.title': 'Копии контактов',
      'contactsRemoved.removed_one': 'Удалена {n} копия.',
      'contactsRemoved.removed_few': 'Удалены {n} копии.',
      'contactsRemoved.removed_many': 'Удалено {n} копий.',
      'contactsRemoved.notFound_one':
          'Не найдена {n} копия: возможно, она объединена с другой карточкой.',
      'contactsRemoved.notFound_few':
          'Не найдены {n} копии: возможно, они объединены с другими карточками.',
      'contactsRemoved.notFound_many':
          'Не найдено {n} копий: возможно, они объединены с другими карточками.',
      'contactsRemoved.kept': 'Удалите эти карточки в Контактах сами:',
      'calendarPaused.title': 'Календарь Kamori больше не обновляется',
      'calendarPaused.body':
          'Календарь Kamori на этом телефоне теперь находится в «{source}», а не только на устройстве. Kamori перестал в него записывать, чтобы ваши данные не уходили в облако. Ваши данные в Kamori не затронуты. Если оставить календарь, копии в Календаре выключатся для всех пространств, а его события останутся в «{source}», пока вы его не удалите; в настройках останется строка, чтобы сделать это позже. Оставить этот календарь или удалить его?',
      'keepCalendar': 'Оставить календарь',
      'deleteCalendar': 'Удалить календарь',
      'calendarDelete.title': 'Удалить календарь Kamori?',
      'calendarDelete.body':
          'Kamori удалит все события, в описании которых осталась его метка, даже если вы их перенесли или переименовали, а затем и сам календарь, если в нём больше ничего не останется. Добавленные вами события и события, описание которых вы изменили, останутся. Удаление дойдёт до «{source}» при следующей синхронизации, но удаление из облака не гарантировано: сервис может сохранить копию, например в архиве.',
      'calendarRemoved.title': 'Календарь Kamori',
      'calendarRemoved.deleted': 'Календарь удалён.',
      'calendarRemoved.kept':
          'Календарь оставлен: в нём есть событие без метки Kamori — добавленное вами или с изменённым описанием. Kamori удалил копии событий, которые у него есть, и остановил поиск на этом событии, поэтому старые копии могут остаться; чтобы удалить всё, удалите календарь в приложении «Календарь». В настройках останется строка, чтобы удалить его снова, когда ваших событий в нём не будет.',
      'calendarRemoved.missing':
          'Календаря уже нет на этом телефоне, удалять нечего.',
      'calendarWaiting':
          'Копии в Календаре ждут: сейчас на этом телефоне нет календаря, который хранится только на устройстве, например потому что включены календари iCloud. Kamori не записывает данные в iCloud. Копии появятся сами, когда такой календарь снова будет доступен; в Kamori всё остаётся доступным.',
      'calendarCreateFailed':
          'Kamori не удалось создать календарь на этом телефоне. Он попробует снова при следующей синхронизации; в Kamori всё остаётся доступным.',
      'keptCalendar.title': 'Календарь Kamori в {source}',
      'keptCalendar.body':
          'Вы его оставили. Kamori больше в него не записывает, а его события остаются в {source}, пока вы его не удалите.',
      'keptCalendar.delete': 'Удалить',
      'ok': 'ОК',
      'projection.contactsUnavailable':
          'Контакты пока недоступны: копии попали бы в аккаунт, который синхронизируется с Google или iCloud.',
      'projection.contactsPermission':
          'Чтобы найти свои копии, Kamori нужен доступ к Контактам. Ничего не удалено.',
      'projection.noLocalCalendarSource':
          'На этом телефоне нет календаря, который хранится только на устройстве; при включённых календарях iCloud на iPhone его обычно нет. Kamori не записывает данные в iCloud, поэтому события не появятся в Календаре. В Kamori всё остаётся доступным.',
      'projection.calendarNotLocal':
          'Календарь Kamori больше не хранится только на этом устройстве. Kamori перестал в него записывать; подробнее — в уведомлении выше.',
      'projection.calendarCreateFailed':
          'Kamori не удалось создать календарь на этом телефоне. Попробуйте позже; в Kamori всё остаётся доступным.',
      'projection.calendarPaused':
          'Сначала выберите в уведомлении выше, что сделать с календарём Kamori.',
      'notNow': 'Не сейчас',
      'continue': 'Продолжить',
      'disableIntegration': 'Отключить системную интеграцию?',
      'disableBody':
          'Дальнейшие обновления прекратятся. Сохранить или удалить уже созданные Kamori копии на этом телефоне?',
      'cancel': 'Отмена',
      'keepCopies': 'Сохранить копии',
      'removeCopies': 'Удалить копии',
      'refresh': 'Обновить локальные данные',
      'all': 'Все',
      'newItem': 'Новый элемент',
      'newOrganizerItem': 'Новый элемент органайзера',
      'editItem': 'Изменить элемент',
      'editSeries': 'Изменить серию',
      'unsupportedRecurrence':
          'Это импортированное повторение пока не отображается здесь. Исходные данные сохранены для DAV-клиентов.',
      'deleteSeries': 'Удалить серию',
      'encryptedSpace': 'Зашифрованное пространство',
      'itemType': 'Тип элемента',
      'calendarEvent': 'Событие календаря',
      'task': 'Задача',
      'contact': 'Контакт',
      'fullName': 'Полное имя',
      'title': 'Название',
      'completed': 'Выполнено',
      'open': 'Открыто',
      'email': 'Email',
      'phone': 'Телефон',
      'starts': 'Начало',
      'ends': 'Окончание',
      'endsInclusive': 'Дата окончания (включительно)',
      'save': 'Сохранить',
      'notSet': 'Не задано',
      'conflictCopy': 'Конфликтующая копия',
      'delete': 'Удалить',
      'emptyOrganizer':
          'Здесь пока пусто. Создайте зашифрованное пространство, затем добавьте событие, задачу или контакт.',
      'inviteIntro':
          'Только зарегистрированные пользователи Kamori могут принять код и присоединиться к пространству.',
      'noLocalSpaces':
          'Локальных пространств пока нет. Код приглашения всё равно можно принять ниже.',
      'generateInvite': 'Создать код приглашения',
      'space': 'Пространство',
      'codeLifetime': 'Срок действия кода',
      'generateCode': 'Создать код',
      'shareCode': 'Передайте этот код:',
      'validFor': 'Действует',
      'minutes': 'минут',
      'copyCode': 'Копировать код',
      'codeCopied': 'Код скопирован.',
      'inviteGenerated': 'Код приглашения создан.',
      'redeemInvite': 'Принять приглашение',
      'inviteCode': 'Код приглашения',
      'joinSpace': 'Присоединиться',
      'joinedSpace': 'Добавлено пространство',
      'dismiss': 'Скрыть',
      'searchContacts': 'Поиск контактов',
      'searchTasks': 'Поиск задач',
      'showCompleted': 'Показывать выполненные задачи',
      'sortByName': 'Сортировать по имени',
      'sortByFamily': 'Сортировать по фамилии',
      'sortByOrganization': 'Сортировать по организации',
      'displayName': 'Отображаемое имя',
      'notes': 'Заметки',
      'categories': 'Категории',
      'commaSeparated': 'Разделяйте категории запятыми',
      'due': 'Срок',
      'priority': 'Приоритет',
      'none': 'Нет',
      'high': 'Высокий',
      'medium': 'Средний',
      'low': 'Низкий',
      'allDay': 'Событие на весь день',
      'location': 'Место',
      'repeat': 'Повтор',
      'daily': 'Ежедневно',
      'weekly': 'Еженедельно',
      'monthly': 'Ежемесячно',
      'yearly': 'Ежегодно',
      'reminder': 'Напоминание для системных/DAV-приложений',
      'atTime': 'В момент начала или срока',
      'tenMinutesBefore': 'За 10 минут',
      'oneHourBefore': 'За 1 час',
      'oneDayBefore': 'За 1 день',
      'importedValue': 'Импортированное значение',
      'givenName': 'Имя',
      'familyName': 'Фамилия',
      'organization': 'Организация',
      'jobTitle': 'Должность',
      'emailAddresses': 'Email-адреса',
      'phoneNumbers': 'Телефоны',
      'onePerLineWithLabel': 'По одному на строку, например «work: значение»',
      'address': 'Адрес',
      'addAddress': 'Добавить адрес',
      'removeAddress': 'Удалить адрес',
      'label': 'Метка',
      'namePrefix': 'Обращение',
      'middleName': 'Отчество',
      'nameSuffix': 'Суффикс имени',
      'street': 'Улица',
      'city': 'Город',
      'region': 'Регион',
      'postalCode': 'Индекс',
      'country': 'Страна',
      'birthday': 'День рождения',
      'website': 'Сайт',
      'favorite': 'Избранный контакт',
      'titleRequired': 'Введите название или отображаемое имя.',
      'validEventRange': 'Выберите начало и окончание позже начала.',
      'saveFailed':
          'Не удалось сохранить элемент. Проверьте ошибку выше и повторите.',
      'spaceFull':
          'В этом пространстве почти не осталось места: создавать и менять элементы нельзя, удалять можно. Удаление место не освобождает. Место освободит владелец сервера, подняв предел; новые элементы можно создавать в новом пространстве.',
      'ownerStorageFull':
          'У владельца пространства кончается место: создавать и менять элементы нельзя, удалять можно. Сообщите владельцу.',
      'inviteQuotaExceeded':
          'Пригласить нельзя: в пространстве почти не осталось места. Каждое приглашение записывает копию всех элементов.',
      'inviteTooLarge':
          'Пригласить нельзя: пространство слишком велико, чтобы добавить нового участника в этой версии. Его элементы и участники не изменились.',
      'serverRefused': 'Kamori не удалось выполнить это действие ({code}).',
      'rotationRefused': 'Сервер отклонил смену ключей.',
      'rotationConflict':
          'Пространство изменилось во время смены ключей. Повторите позже.',
      'rotationUnconfirmed':
          'Смена ключей не подтверждена сервером. Синхронизируйте и повторите.',
      'rotationNotStarted':
          'Смена ключей не отправлена: на неё не хватило времени. Ничего не изменилось; повторите.',
      'rotationHistoryMissing':
          'С этого устройства нельзя изменить участников: у него нет старых элементов пространства, записанных до удаления участника без копии. Сделайте это с устройства, где они есть; это устройство получит их в одной из следующих версий Kamori. Ничего не изменилось.',
      'spaceLimitReached':
          'У этого аккаунта уже столько пространств, сколько разрешает сервер, включая пространства в корзине.',
      'unsnapshottedNotice':
          'Участник удалён без копии элементов: на сервере не хватило места. Устройства, подключённые позже, пока не увидят старые элементы; ничего не удалено.',
      'unsnapshottedTooLargeNotice':
          'Участник удалён без копии элементов: пространство слишком велико для одной смены ключей. Устройства, подключённые позже, пока не увидят старые элементы, а пригласить в него в этой версии нельзя; ничего не удалено.',
      'emptyTasks':
          'Открытых задач нет. Создайте задачу со сроком, приоритетом или напоминанием для DAV.',
      'emptyEvents':
          'В этот день событий нет. Нажмите «Новый элемент», чтобы запланировать событие.',
      'emptyContacts':
          'Подходящих контактов нет. Добавьте контакт или измените поиск.',
      'spaceSynced': 'Синхронизировано',
      'spaceNeverSynced': 'Ещё не синхронизировано',
      'spaceNotSent': 'Не отправлено: {n}',
      'spaceBlocked': 'Заблокировано: {n}',
      'spaceWaitingForKeys': 'Ждут новых ключей: {n}',
      'spaceStopped': 'Остановлено: {reason}',
      'spaceUnavailable': 'Пространство недоступно',
      'editsCount_one': '{n} правка',
      'editsCount_few': '{n} правки',
      'editsCount_many': '{n} правок',
      'stopReason.offline': 'Нет соединения',
      'stopReason.rate_limited': 'Сервер просит подождать',
      'stopReason.unavailable': 'Сервер не отвечает',
      'stopReason.session_ended': 'Сеанс закончился, войдите снова',
      'stopReason.access_lost': 'Доступ к пространству закрыт',
      'stopReason.space_trashed': 'Пространство в корзине',
      'stopReason.missing_key': 'Нет ключа пространства',
      'stopReason.invalid_history': 'Историю пространства не удаётся проверить',
      'stopReason.storage':
          'Не удалось прочитать или записать локальные данные',
      'stopReason.read_too_slow':
          'Соединение слишком медленное для записи этого пространства; Kamori повторит попытку позже',
      'logoutNotConfirmed':
          'Выход выполнен на этом устройстве, но сервер его не подтвердил. Kamori снова попросит сервер завершить сеанс при запуске приложения и перед следующим входом. Если сеансом никто не пользуется, он закроется через 90 дней; чтобы закрыть его сейчас, откройте «Настройки → Устройства и сессии» в веб-приложении Kamori.',
      'staleNativeLibrary':
          'Эта копия Kamori повреждена: её части от разных версий. Установите Kamori заново из магазина приложений.',
      'earlierSessionNotEnded':
          'Сервер не подтвердил завершение прежнего сеанса на этом телефоне. Kamori снова попросит сервер завершить его при запуске приложения, перед входом и после выхода. Если сеансом никто не пользуется, он закроется через 90 дней; чтобы закрыть его сейчас, откройте «Настройки → Устройства и сессии» в веб-приложении Kamori.',
      'heldEditsTitle': 'Неотправленные правки',
      'heldEditsEmpty': 'Задержанных правок нет',
      'heldEditChange': 'Изменение',
      'heldEditDeletion': 'Удаление',
      'heldEditUntitled': 'Без названия',
      'holdReason.space_read_only':
          'Вам разрешено только читать это пространство',
      'holdReason.space_membership_ended':
          'Вы больше не участник этого пространства',
      'holdReason.space_trashed': 'Пространство в корзине',
      'holdReason.forbidden': 'Вам нельзя менять это пространство',
      'holdReason.quota_exceeded': 'Достигнут лимит пространства',
      'holdReason.conflict': 'Сервер счёл правку конфликтующей',
      'holdReason.device_revoked': 'Это устройство отключено от аккаунта',
      'holdReason.operation_id_conflict':
          'Сервер уже хранит другую правку с таким же номером',
      'holdReason.invalid_request': 'Сервер не принял запрос',
      'holdReason.payload_too_large': 'Правка слишком большая',
      'holdReasonUnknown': 'Сервер отклонил правку (код: {code})',
      'holdWaitingForKeys':
          'Ключи пространства сменились, пока правка не была отправлена. Она остаётся на этом телефоне.',
      'retry': 'Повторить',
      'deleteEdit': 'Удалить правку',
      'deleteEditTitle': 'Удалить правку?',
      'deleteEditBody':
          'Правка «{title}» будет удалена только с этого телефона. Она не была сохранена на сервере.',
      'deleteEditDependents_one':
          'Вместе с ней будет удалена ещё {n} правка, сделанная на её основе.',
      'deleteEditDependents_few':
          'Вместе с ней будут удалены ещё {n} правки, сделанные на её основе.',
      'deleteEditDependents_many':
          'Вместе с ней будут удалены ещё {n} правок, сделанных на её основе.',
      'deleteEditChanged':
          'Ничего не удалено: правки, сделанные на её основе, изменились, пока вы решали. Проверьте, что будет удалено теперь.',
    },
  };
}

class _AppLocalizationsDelegate
    extends LocalizationsDelegate<AppLocalizations> {
  const _AppLocalizationsDelegate();

  @override
  bool isSupported(Locale locale) =>
      locale.languageCode == 'en' || locale.languageCode == 'ru';

  @override
  Future<AppLocalizations> load(Locale locale) =>
      SynchronousFuture(AppLocalizations(AppLocalizations.resolve(locale)));

  @override
  bool shouldReload(_AppLocalizationsDelegate old) => false;
}

extension AppLocalizationsContext on BuildContext {
  AppLocalizations get strings => AppLocalizations.of(this);
}
