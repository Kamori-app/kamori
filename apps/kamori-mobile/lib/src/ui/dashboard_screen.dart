import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:kamori_mobile/src/i18n/app_localizations.dart';
import 'package:kamori_mobile/src/models/bridge_models.dart';
import 'package:kamori_mobile/src/services/system_projection_service.dart';
import 'package:kamori_mobile/src/state/bridge_controller.dart';
import 'package:kamori_mobile/src/state/locale_controller.dart';
import 'package:kamori_mobile/src/ui/brand_mark.dart';
import 'package:kamori_mobile/src/ui/held_edits_screen.dart';
import 'package:kamori_mobile/src/ui/share_screen.dart';
import 'package:kamori_mobile/src/ui/pim_screen.dart';

class DashboardScreen extends ConsumerStatefulWidget {
  const DashboardScreen({super.key});

  @override
  ConsumerState<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends ConsumerState<DashboardScreen> {
  final _cloudBaseUrlController = TextEditingController();
  final _collectionNameController = TextEditingController();

  @override
  void initState() {
    super.initState();
    _cloudBaseUrlController.text =
        ref.read(bridgeControllerProvider).cloudBaseUrl;
  }

  @override
  void dispose() {
    _cloudBaseUrlController.dispose();
    _collectionNameController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final state = ref.watch(bridgeControllerProvider);
    final controller = ref.read(bridgeControllerProvider.notifier);
    final language = ref.watch(localeControllerProvider);

    return Scaffold(
      appBar: AppBar(
        title: const KamoriAppBarTitle(),
        actions: [
          IconButton(
            tooltip: context.strings.text('organizer'),
            onPressed: () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => const PimScreen()),
            ),
            icon: const Icon(Icons.view_agenda_outlined),
          ),
          IconButton(
            tooltip: context.strings.text('invites'),
            onPressed: () => _openShareScreen(context),
            icon: const Icon(Icons.group_add_outlined),
          ),
          IconButton(
            tooltip: context.strings.text('logout'),
            onPressed: state.isBusy ? null : controller.logout,
            icon: const Icon(Icons.logout),
          ),
        ],
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            if (state.error case final error?) ...[
              _ErrorBanner(message: error),
              const SizedBox(height: 12),
            ],
            if (state.pausedCalendarSource case final source?) ...[
              _ProjectionNotice(
                title: context.strings.text('calendarPaused.title'),
                body: context.strings
                    .format('calendarPaused.body', {'source': source}),
                keepLabel: context.strings.text('keepCalendar'),
                removeLabel: context.strings.text('deleteCalendar'),
                onKeep: state.isBusy ? null : controller.keepPausedCalendar,
                onRemove: state.isBusy
                    ? null
                    : () => _deleteCalendar(
                        source, controller.removePausedCalendar),
              ),
              const SizedBox(height: 12),
            ],
            if (state.pausedContactsCollectionIds.isNotEmpty) ...[
              _ProjectionNotice(
                title: context.strings.text('contactsPaused.title'),
                body: context.strings.text('contactsPaused.body'),
                keepLabel: context.strings.text('keepCopies'),
                removeLabel: context.strings.text('removeCopies'),
                onKeep: state.isBusy ? null : controller.keepContactCopies,
                onRemove: state.isBusy ? null : _removeContactCopies,
              ),
              const SizedBox(height: 12),
            ],
            _PimOverviewCard(
              items: state.pimItems,
              onOpen: (kind) => Navigator.of(context).push(
                MaterialPageRoute<void>(
                  builder: (_) => PimScreen(initialKind: kind),
                ),
              ),
            ),
            const SizedBox(height: 12),
            _SyncCard(
              syncedItemsTotal: state.syncedItemsTotal,
              lastSyncAt: state.lastSyncAt,
              backgroundSyncEnabled: state.backgroundSyncEnabled,
              onSyncNow: state.isBusy ? null : controller.syncNow,
              onBackgroundSyncChanged: controller.setBackgroundSyncEnabled,
            ),
            const SizedBox(height: 12),
            _CollectionsCard(
              collections: state.collections,
              statuses: state.spaceStatuses,
              onOpenState: (spaceId) => Navigator.of(context).push(
                MaterialPageRoute<void>(
                  builder: (_) => HeldEditsScreen(spaceId: spaceId),
                ),
              ),
              nameController: _collectionNameController,
              onCreate: () async {
                await controller
                    .createCollection(_collectionNameController.text);
                _collectionNameController.clear();
              },
              onShare: (collectionId) =>
                  _openShareScreen(context, initialCollectionId: collectionId),
              onDelete: controller.deleteCollection,
            ),
            const SizedBox(height: 12),
            _SettingsCard(
              cloudBaseUrlController: _cloudBaseUrlController,
              sqlitePath: state.sqlitePath,
              language: language,
              onLanguageChanged:
                  ref.read(localeControllerProvider.notifier).setPreference,
              onApply: () => controller.updateCloudBaseUrl(
                _cloudBaseUrlController.text,
              ),
            ),
            const SizedBox(height: 12),
            _SystemIntegrationCard(
              collections: state.collections,
              calendarCollectionIds: state.calendarProjectionCollectionIds,
              isIos: ref.watch(mobilePlatformProvider) == 'ios',
              waitingForLocalSource: state.calendarWaitingForLocalSource,
              createFailed: state.calendarCreateFailed,
              keptCalendars: state.keptCalendars,
              onDeleteKept: state.isBusy
                  ? null
                  : (kept) => _deleteCalendar(kept.source,
                      () => controller.removeKeptCalendar(kept.calendarId)),
              // While the Kamori calendar is paused, the notice decides first.
              onCalendarChanged:
                  state.isBusy || state.pausedCalendarSource != null
                      ? null
                      : _changeCalendarProjection,
            ),
          ],
        ),
      ),
    );
  }

  void _openShareScreen(BuildContext context, {String? initialCollectionId}) {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => ShareScreen(initialCollectionId: initialCollectionId),
      ),
    );
  }

  Future<void> _changeCalendarProjection(
    CollectionEntry collection,
    bool enabled,
  ) async {
    final controller = ref.read(bridgeControllerProvider.notifier);
    if (enabled) {
      if (!await _confirmProjectionEnable(
        '${context.strings.text('events')} — ${collection.name}',
      )) {
        return;
      }
      await controller.setCalendarProjectionEnabled(collection.id, true);
      return;
    }
    final remove = await _chooseProjectionRemoval(
      '${context.strings.text('events')} — ${collection.name}',
    );
    if (remove == null) {
      return;
    }
    await controller.setCalendarProjectionEnabled(
      collection.id,
      false,
      removeProjectedData: remove,
    );
  }

  Future<void> _removeContactCopies() async {
    final isIos = ref.read(mobilePlatformProvider) == 'ios';
    final confirmed = await _confirm(
      title: context.strings.text('contactsRemove.title'),
      body: context.strings
          .text(isIos ? 'contactsRemove.ios' : 'contactsRemove.android'),
      action: context.strings.text(isIos ? 'continue' : 'removeCopies'),
    );
    if (!confirmed || !mounted) return;
    final report =
        await ref.read(bridgeControllerProvider.notifier).removeContactCopies();
    if (report == null || !mounted) return;
    final strings = context.strings;
    await _showReport(
      title: strings.text('contactsRemoved.title'),
      lines: [
        if (report.removed > 0)
          strings.plural('contactsRemoved.removed', report.removed),
        if (report.notFound > 0)
          strings.plural('contactsRemoved.notFound', report.notFound),
        if (report.keptNames.isNotEmpty) ...[
          strings.text('contactsRemoved.kept'),
          ...report.keptNames.map((name) => '• $name'),
        ],
      ],
    );
  }

  Future<void> _deleteCalendar(
    String source,
    Future<CalendarRemoval?> Function() remove,
  ) async {
    final confirmed = await _confirm(
      title: context.strings.text('calendarDelete.title'),
      body: context.strings.format('calendarDelete.body', {'source': source}),
      action: context.strings.text('deleteCalendar'),
    );
    if (!confirmed || !mounted) return;
    final report = await remove();
    if (report == null || !mounted) return;
    final strings = context.strings;
    await _showReport(
      title: strings.text('calendarRemoved.title'),
      lines: [
        if (!report.calendarFound)
          strings.text('calendarRemoved.missing')
        else if (report.calendarDeleted)
          strings.text('calendarRemoved.deleted')
        else
          strings.text('calendarRemoved.kept'),
      ],
    );
  }

  Future<bool> _confirm({
    required String title,
    required String body,
    required String action,
  }) async {
    return await showDialog<bool>(
          context: context,
          builder: (dialogContext) => AlertDialog(
            title: Text(title),
            content: SingleChildScrollView(child: Text(body)),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(dialogContext, false),
                child: Text(context.strings.text('cancel')),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(dialogContext, true),
                child: Text(action),
              ),
            ],
          ),
        ) ??
        false;
  }

  Future<void> _showReport({
    required String title,
    required List<String> lines,
  }) async {
    if (lines.isEmpty) return;
    await showDialog<void>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(title),
        content: SingleChildScrollView(child: Text(lines.join('\n'))),
        actions: [
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: Text(context.strings.text('ok')),
          ),
        ],
      ),
    );
  }

  Future<bool> _confirmProjectionEnable(String category) async {
    return await showDialog<bool>(
          context: context,
          builder: (dialogContext) => AlertDialog(
            title: Text('${context.strings.text('showData')} $category?'),
            content: SingleChildScrollView(
              child: Text(context.strings.text(
                  ref.read(mobilePlatformProvider) == 'ios'
                      ? 'projectionWarning.ios'
                      : 'projectionWarning.android')),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(dialogContext, false),
                child: Text(context.strings.text('notNow')),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(dialogContext, true),
                child: Text(context.strings.text('continue')),
              ),
            ],
          ),
        ) ??
        false;
  }

  Future<bool?> _chooseProjectionRemoval(String category) {
    return showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(context.strings.text('disableIntegration')),
        content: Text('${context.strings.text('disableBody')} ($category)'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: Text(context.strings.text('cancel')),
          ),
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: Text(context.strings.text('keepCopies')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, true),
            child: Text(context.strings.text('removeCopies')),
          ),
        ],
      ),
    );
  }
}

class _ErrorBanner extends StatelessWidget {
  const _ErrorBanner({required this.message});

  final String message;

  @override
  Widget build(BuildContext context) {
    return Card(
      color: Theme.of(context).colorScheme.errorContainer,
      child: Padding(
        padding: const EdgeInsets.all(12),
        // Phrases arrive as keys, one per line; other errors keep their text.
        child: Text(context.strings.message(message)),
      ),
    );
  }
}

/// A notice that stays until the owner keeps or removes paused system copies.
class _ProjectionNotice extends StatelessWidget {
  const _ProjectionNotice({
    required this.title,
    required this.body,
    required this.keepLabel,
    required this.removeLabel,
    required this.onKeep,
    required this.onRemove,
  });

  final String title;
  final String body;
  final String keepLabel;
  final String removeLabel;
  final VoidCallback? onKeep;
  final VoidCallback? onRemove;

  @override
  Widget build(BuildContext context) {
    return Card(
      color: Theme.of(context).colorScheme.tertiaryContainer,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              title,
              style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 8),
            Text(body),
            const SizedBox(height: 8),
            SizedBox(
              width: double.infinity,
              child: Wrap(
                spacing: 8,
                runSpacing: 4,
                alignment: WrapAlignment.end,
                children: [
                  TextButton(onPressed: onKeep, child: Text(keepLabel)),
                  FilledButton(onPressed: onRemove, child: Text(removeLabel)),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _PimOverviewCard extends StatelessWidget {
  const _PimOverviewCard({required this.items, required this.onOpen});

  final List<PimItem> items;
  final ValueChanged<PimItemKind> onOpen;

  @override
  Widget build(BuildContext context) {
    int count(PimItemKind kind) =>
        items.where((item) => item.kind == kind).length;
    return Card(
      child: Padding(
        padding: EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(context.strings.text('encryptedOrganizer'),
                style: TextStyle(fontSize: 18, fontWeight: FontWeight.w600)),
            const SizedBox(height: 12),
            Wrap(
              spacing: 16,
              runSpacing: 12,
              children: [
                _PimDestination(
                  icon: Icons.calendar_month_outlined,
                  label:
                      '${context.strings.text('events')} (${count(PimItemKind.calendarEvent)})',
                  onPressed: () => onOpen(PimItemKind.calendarEvent),
                ),
                _PimDestination(
                  icon: Icons.check_circle_outline,
                  label:
                      '${context.strings.text('tasks')} (${count(PimItemKind.task)})',
                  onPressed: () => onOpen(PimItemKind.task),
                ),
                _PimDestination(
                  icon: Icons.contacts_outlined,
                  label:
                      '${context.strings.text('contacts')} (${count(PimItemKind.contact)})',
                  onPressed: () => onOpen(PimItemKind.contact),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _PimDestination extends StatelessWidget {
  const _PimDestination({
    required this.icon,
    required this.label,
    required this.onPressed,
  });

  final IconData icon;
  final String label;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) {
    return ActionChip(
      avatar: Icon(icon, size: 18),
      label: Text(label),
      onPressed: onPressed,
    );
  }
}

class _SyncCard extends StatelessWidget {
  const _SyncCard({
    required this.syncedItemsTotal,
    required this.lastSyncAt,
    required this.backgroundSyncEnabled,
    required this.onSyncNow,
    required this.onBackgroundSyncChanged,
  });

  final int syncedItemsTotal;
  final DateTime? lastSyncAt;
  final bool backgroundSyncEnabled;
  final Future<void> Function()? onSyncNow;
  final Future<void> Function(bool) onBackgroundSyncChanged;

  @override
  Widget build(BuildContext context) {
    final lastSync = lastSyncAt?.toLocal().toIso8601String() ??
        context.strings.text('never');
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(context.strings.text('encryptedSync'),
                style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600)),
            const SizedBox(height: 8),
            Text('${context.strings.text('appliedItems')}: $syncedItemsTotal'),
            Text('${context.strings.text('lastSync')}: $lastSync'),
            const SizedBox(height: 12),
            FilledButton.icon(
              onPressed: onSyncNow,
              icon: const Icon(Icons.sync),
              label: Text(context.strings.text('syncNow')),
            ),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              value: backgroundSyncEnabled,
              onChanged: onBackgroundSyncChanged,
              title: Text(context.strings.text('backgroundSync')),
              subtitle: Text(context.strings.text('backgroundSyncBody')),
            ),
          ],
        ),
      ),
    );
  }
}

class _CollectionsCard extends StatelessWidget {
  const _CollectionsCard({
    required this.collections,
    required this.statuses,
    required this.onOpenState,
    required this.nameController,
    required this.onCreate,
    required this.onShare,
    required this.onDelete,
  });

  final List<CollectionEntry> collections;
  final List<SpaceStatus> statuses;
  final void Function(String) onOpenState;
  final TextEditingController nameController;
  final Future<void> Function() onCreate;
  final void Function(String) onShare;
  final Future<void> Function(String) onDelete;

  @override
  Widget build(BuildContext context) {
    SpaceStatus? statusOf(String id) =>
        statuses.where((status) => status.spaceId == id).firstOrNull;
    final known = {for (final collection in collections) collection.id};
    final gone = statuses
        .where((status) => !known.contains(status.spaceId))
        .toList(growable: false);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(context.strings.text('spaces'),
                style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600)),
            const SizedBox(height: 8),
            TextField(
                controller: nameController,
                decoration: InputDecoration(
                  labelText: context.strings.text('newSpace'),
                )),
            const SizedBox(height: 10),
            FilledButton(
                onPressed: onCreate,
                child: Text(context.strings.text('createSpace'))),
            if (collections.isEmpty && gone.isEmpty)
              Padding(
                  padding: const EdgeInsets.only(top: 12),
                  child: Text(context.strings.text('noSpaces')))
            else ...[
              ...collections.map(
                (collection) => ListTile(
                  contentPadding: EdgeInsets.zero,
                  onTap: () => onOpenState(collection.id),
                  title: Text(collection.name),
                  subtitle: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(collection.id),
                      // Stays for as long as the space's metadata says so.
                      if (collection.unsnapshotted)
                        Text(
                          context.strings.text(collection.unsnapshottedTooLarge
                              ? 'unsnapshottedTooLargeNotice'
                              : 'unsnapshottedNotice'),
                          key: Key('unsnapshotted-${collection.id}'),
                        ),
                      ..._stateLines(context, statusOf(collection.id)),
                    ],
                  ),
                  trailing: Wrap(
                    children: [
                      IconButton(
                          onPressed: () => onShare(collection.id),
                          icon: const Icon(Icons.group_add_outlined)),
                      IconButton(
                          onPressed: () => onDelete(collection.id),
                          icon: const Icon(Icons.delete_outline)),
                    ],
                  ),
                ),
              ),
              // The key is gone, and the name with it. Only the edits are left.
              ...gone.map(
                (status) => ListTile(
                  contentPadding: EdgeInsets.zero,
                  onTap: () => onOpenState(status.spaceId),
                  title: Text(context.strings.text('spaceUnavailable')),
                  subtitle: Text(
                    context.strings.plural('editsCount', status.queued),
                  ),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }

  /// What the user can see of a space at a glance. A stop is shown whatever else is
  /// true, and "synced" only if nothing waits and nothing stopped.
  List<Widget> _stateLines(BuildContext context, SpaceStatus? status) {
    if (status == null) return const [];
    final strings = context.strings;
    final lines = <String>[
      if (status.stopped case final reason?)
        strings.format(
            'spaceStopped', {'reason': stopReasonText(context, reason)}),
      if (status.pending > 0)
        strings.format('spaceNotSent', {'n': status.pending}),
      if (status.blocked > 0)
        strings.format('spaceBlocked', {'n': status.blocked}),
      if (status.waitingForKeys > 0)
        strings.format('spaceWaitingForKeys', {'n': status.waitingForKeys}),
    ];
    if (lines.isEmpty) {
      // The time of the space itself: a pass that got no answer does not change it.
      final syncedAt = status.syncedAt?.toLocal();
      if (syncedAt == null) {
        lines.add(strings.text('spaceNeverSynced'));
      } else {
        final material = MaterialLocalizations.of(context);
        final time = '${material.formatCompactDate(syncedAt)} '
            '${material.formatTimeOfDay(TimeOfDay.fromDateTime(syncedAt))}';
        lines.add('${strings.text('spaceSynced')} · $time');
      }
    }
    return [for (final line in lines) Text(line)];
  }
}

class _SettingsCard extends StatelessWidget {
  const _SettingsCard(
      {required this.cloudBaseUrlController,
      required this.sqlitePath,
      required this.language,
      required this.onLanguageChanged,
      required this.onApply});

  final TextEditingController cloudBaseUrlController;
  final String sqlitePath;
  final AppLanguagePreference language;
  final ValueChanged<AppLanguagePreference> onLanguageChanged;
  final Future<void> Function() onApply;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(context.strings.text('syncSettings'),
                style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600)),
            const SizedBox(height: 8),
            TextField(
                controller: cloudBaseUrlController,
                decoration: InputDecoration(
                    labelText: context.strings.text('serviceUrl'))),
            const SizedBox(height: 8),
            SelectableText(
                '${context.strings.text('encryptedCache')}: $sqlitePath'),
            const SizedBox(height: 10),
            DropdownButtonFormField<AppLanguagePreference>(
              initialValue: language,
              decoration: InputDecoration(
                labelText: context.strings.text('language'),
              ),
              items: [
                DropdownMenuItem(
                  value: AppLanguagePreference.system,
                  child: Text(context.strings.text('system')),
                ),
                DropdownMenuItem(
                  value: AppLanguagePreference.english,
                  child: Text(context.strings.text('english')),
                ),
                DropdownMenuItem(
                  value: AppLanguagePreference.russian,
                  child: Text(context.strings.text('russian')),
                ),
              ],
              onChanged: (value) {
                if (value != null) onLanguageChanged(value);
              },
            ),
            const SizedBox(height: 10),
            FilledButton(
              onPressed: onApply,
              child: Text(context.strings.text('apply')),
            ),
          ],
        ),
      ),
    );
  }
}

class _SystemIntegrationCard extends StatelessWidget {
  const _SystemIntegrationCard({
    required this.collections,
    required this.calendarCollectionIds,
    required this.isIos,
    required this.onCalendarChanged,
    this.waitingForLocalSource = false,
    this.createFailed = false,
    this.keptCalendars = const [],
    this.onDeleteKept,
  });

  final List<CollectionEntry> collections;
  final Set<String> calendarCollectionIds;
  final bool isIos;
  final Future<void> Function(CollectionEntry, bool)? onCalendarChanged;
  final bool waitingForLocalSource;
  final bool createFailed;
  final List<KeptCalendar> keptCalendars;
  final void Function(KeptCalendar)? onDeleteKept;

  @override
  Widget build(BuildContext context) {
    final calendarNote = [
      context.strings.text('calendarPermission'),
      if (isIos) context.strings.text('calendarLocalOnly'),
    ].join('\n');
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              context.strings.text('systemIntegration'),
              style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 8),
            Text(context.strings.text('systemIntegrationBody')),
            // One calm note; syncs keep retrying without showing errors.
            if (waitingForLocalSource) ...[
              const SizedBox(height: 8),
              Text(context.strings.text('calendarWaiting')),
            ],
            if (createFailed) ...[
              const SizedBox(height: 8),
              Text(context.strings.text('calendarCreateFailed')),
            ],
            for (final kept in keptCalendars)
              ListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(context.strings
                    .format('keptCalendar.title', {'source': kept.source})),
                subtitle: Text(context.strings
                    .format('keptCalendar.body', {'source': kept.source})),
                trailing: TextButton(
                  onPressed:
                      onDeleteKept == null ? null : () => onDeleteKept!(kept),
                  child: Text(context.strings.text('keptCalendar.delete')),
                ),
              ),
            if (collections.isEmpty)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 12),
                child: Text(context.strings.text('noSpaces')),
              )
            else
              ...collections.map(
                (collection) => Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Divider(),
                    Text(
                      collection.name,
                      style: const TextStyle(fontWeight: FontWeight.w600),
                    ),
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      value: calendarCollectionIds.contains(collection.id),
                      onChanged: onCalendarChanged == null
                          ? null
                          : (enabled) =>
                              onCalendarChanged!(collection, enabled),
                      title: Text(context.strings.text('calendarProjection')),
                      subtitle: Text(calendarNote),
                    ),
                    // Paused until Kamori has a contacts store of its own.
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      value: false,
                      onChanged: null,
                      title: Text(context.strings.text('contactsProjection')),
                      subtitle: Text(
                        context.strings.text('contactsUnavailable'),
                      ),
                    ),
                  ],
                ),
              ),
            Text(
              context.strings.text('tasksStay'),
              style: TextStyle(fontSize: 12),
            ),
          ],
        ),
      ),
    );
  }
}
