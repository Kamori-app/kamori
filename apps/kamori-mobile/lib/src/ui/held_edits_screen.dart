import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:kamori_mobile/src/i18n/app_localizations.dart';
import 'package:kamori_mobile/src/models/bridge_models.dart';
import 'package:kamori_mobile/src/state/bridge_controller.dart';

/// The words for why a space stopped syncing.
String stopReasonText(BuildContext context, SyncStopReason reason) =>
    context.strings.text('stopReason.${reason.wireName}');

/// What other people wrote as the title of an item, safe to put into a sentence: white
/// space collapsed, cut to a length that fits, and set apart in its own text direction
/// so that it cannot reorder the words around it. Their own isolate and direction marks
/// are dropped, or one of them could close ours.
String safeTitle(String title, String untitled, {int limit = 100}) {
  final clean = title
      .replaceAll(RegExp('[\u202a-\u202e\u2066-\u2069]'), '')
      .replaceAll(RegExp(r'\s+'), ' ')
      .trim();
  if (clean.isEmpty) return untitled;
  final runes = clean.runes.toList();
  final cut = runes.length > limit
      ? '${String.fromCharCodes(runes.take(limit)).trimRight()}…'
      : clean;
  return '\u2068$cut\u2069';
}

/// The edits of one space that are not being sent, with what the user can do about them.
class HeldEditsScreen extends ConsumerStatefulWidget {
  const HeldEditsScreen({super.key, required this.spaceId});

  final String spaceId;

  @override
  ConsumerState<HeldEditsScreen> createState() => _HeldEditsScreenState();
}

class _HeldEditsScreenState extends ConsumerState<HeldEditsScreen> {
  // One action at a time: its buttons wait until the list was read again.
  bool _working = false;

  Future<void> _run(Future<void> Function() action) async {
    setState(() => _working = true);
    try {
      await action();
    } finally {
      if (mounted) setState(() => _working = false);
    }
  }

  /// Asks before an edit is deleted, with the number of edits made from it. The core
  /// deletes only that number; if the chain changed meanwhile, nothing is deleted and
  /// the user is asked again with the number read now ([changed]).
  Future<void> _confirmDelete(HeldEdit edit, {bool changed = false}) async {
    final strings = context.strings;
    final title = safeTitle(edit.title, strings.text('heldEditUntitled'));
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(strings.text('deleteEditTitle')),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (changed) ...[
                Text(strings.text('deleteEditChanged')),
                const SizedBox(height: 8),
              ],
              Text(strings.format('deleteEditBody', {'title': title})),
              if (edit.dependents > 0) ...[
                const SizedBox(height: 8),
                Text(strings.plural('deleteEditDependents', edit.dependents)),
              ],
            ],
          ),
        ),
        actions: [
          // Cancel is what a tap on the button that is in focus does.
          FilledButton(
            autofocus: true,
            onPressed: () => Navigator.pop(dialogContext, false),
            child: Text(strings.text('cancel')),
          ),
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, true),
            child: Text(strings.text('delete')),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    var outcome = DiscardOutcome.failed;
    await _run(() async {
      outcome = await ref
          .read(bridgeControllerProvider.notifier)
          .discardBlockedEdit(edit);
    });
    if (outcome != DiscardOutcome.changed || !mounted) return;
    // The edits were read again. The next tap must confirm the number shown now, or
    // nothing is deleted again.
    final fresh = ref
        .read(bridgeControllerProvider)
        .heldEdits
        .where(
          (value) =>
              value.spaceId == edit.spaceId &&
              value.operationId == edit.operationId &&
              value.state == HeldEditState.blocked,
        )
        .firstOrNull;
    if (fresh == null) return;
    await _confirmDelete(fresh, changed: true);
  }

  @override
  Widget build(BuildContext context) {
    final state = ref.watch(bridgeControllerProvider);
    final strings = context.strings;
    final edits = state.heldEdits
        .where((edit) => edit.spaceId == widget.spaceId)
        .toList(growable: false);
    final status = state.spaceStatuses
        .where((value) => value.spaceId == widget.spaceId)
        .firstOrNull;
    // The key of a space that is gone is gone with its name.
    final name = status?.available == false
        ? null
        : state.collections
            .where((collection) => collection.id == widget.spaceId)
            .firstOrNull
            ?.name;
    // Nothing is sent for a space without a key, so there is nothing to retry.
    final canRetry = name != null &&
        edits.any((edit) => edit.state == HeldEditState.blocked);

    return Scaffold(
      appBar: AppBar(title: Text(strings.text('heldEditsTitle'))),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            if (state.error case final error?) ...[
              Card(
                color: Theme.of(context).colorScheme.errorContainer,
                child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: Text(strings.message(error)),
                ),
              ),
              const SizedBox(height: 12),
            ],
            Text(
              name ?? strings.text('spaceUnavailable'),
              style: Theme.of(context).textTheme.titleMedium,
            ),
            if (canRetry) ...[
              const SizedBox(height: 8),
              Align(
                alignment: AlignmentDirectional.centerStart,
                child: OutlinedButton.icon(
                  onPressed: _working
                      ? null
                      : () => _run(
                            () => ref
                                .read(bridgeControllerProvider.notifier)
                                .releaseBlockedEdits(widget.spaceId),
                          ),
                  icon: const Icon(Icons.refresh),
                  label: Text(strings.text('retry')),
                ),
              ),
            ],
            const SizedBox(height: 8),
            if ((status?.pending ?? 0) > 0)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Text(
                  strings.format('spaceNotSent', {'n': status!.pending}),
                ),
              ),
            if (edits.isEmpty && (status?.pending ?? 0) == 0)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Text(strings.text('heldEditsEmpty')),
              )
            else
              for (final edit in edits)
                _HeldEditCard(
                  edit: edit,
                  onDelete: _working ? null : () => _confirmDelete(edit),
                ),
          ],
        ),
      ),
    );
  }
}

class _HeldEditCard extends StatelessWidget {
  const _HeldEditCard({required this.edit, required this.onDelete});

  final HeldEdit edit;
  final VoidCallback? onDelete;

  @override
  Widget build(BuildContext context) {
    final strings = context.strings;
    final waiting = edit.state == HeldEditState.waitingForKeys;
    final reason = waiting
        ? strings.text('holdWaitingForKeys')
        : strings.text('holdReason.${edit.reasonCode}') ==
                'holdReason.${edit.reasonCode}'
            ? strings.format('holdReasonUnknown', {'code': edit.reasonCode})
            : strings.text('holdReason.${edit.reasonCode}');
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Other people's words: plain text, never more than two lines.
            Text(
              safeTitle(edit.title, strings.text('heldEditUntitled')),
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 4),
            Text(
              strings.text(
                edit.deletesItem ? 'heldEditDeletion' : 'heldEditChange',
              ),
              style: Theme.of(context).textTheme.bodySmall,
            ),
            const SizedBox(height: 4),
            Text(reason),
            if (!waiting)
              Align(
                alignment: AlignmentDirectional.centerEnd,
                child: TextButton(
                  onPressed: onDelete,
                  child: Text(strings.text('deleteEdit')),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
