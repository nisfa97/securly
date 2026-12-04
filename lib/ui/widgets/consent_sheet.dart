import 'package:material_ui/material_ui.dart';

import '../../domain/models/consent_models.dart';

/// Per-item consent modal shown before any data can leave the device.
///
/// Declining returns [ConsentDecision.declined] and guarantees zero upload.
class ConsentSheet extends StatelessWidget {
  const ConsentSheet({
    super.key,
    required this.request,
  });

  final ConsentRequest request;

  static Future<ConsentDecision?> show(
    BuildContext context,
    ConsentRequest request,
  ) {
    return showModalBottomSheet<ConsentDecision>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (_) => ConsentSheet(request: request),
    );
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final item = request.item;

    return Padding(
      padding: const EdgeInsets.fromLTRB(20, 16, 20, 24),
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.privacy_tip_outlined, color: colors.primary),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    'Per-Item Investigation Consent',
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              'Nothing has been uploaded yet. Review exactly what will be shared if you approve.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
            const SizedBox(height: 14),
            Text(
              'Exact Item to Submit',
              style: Theme.of(context).textTheme.labelLarge,
            ),
            const SizedBox(height: 6),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: colors.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(12),
              ),
              child: SelectableText(
                item.displayPreview,
                maxLines: 6,
                style: Theme.of(context).textTheme.bodyMedium,
              ),
            ),
            const SizedBox(height: 12),
            _InfoRow(
              label: 'Information transmitted',
              value: request.transmittedFields.isEmpty
                  ? 'Selected item only'
                  : request.transmittedFields.join(', '),
            ),
            _InfoRow(
              label: 'AI Coordinator',
              value: request.aiProvider,
            ),
            _InfoRow(
              label: 'Sandbox Provider',
              value: request.sandboxProvider,
            ),
            _InfoRow(
              label: 'Original file upload',
              value: request.uploadsOriginalFile
                  ? 'Yes — original file will be uploaded to the private sandbox'
                  : 'No file will be uploaded',
            ),
            _InfoRow(
              label: 'Data retention',
              value: request.retentionPeriodLabel,
            ),
            const SizedBox(height: 12),
            Text(
              'Surrounding conversations remain strictly on-device.',
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: colors.primary,
                    fontWeight: FontWeight.w500,
                  ),
            ),
            const SizedBox(height: 16),
            Row(
              children: [
                Expanded(
                  child: OutlinedButton(
                    onPressed: () =>
                        Navigator.of(context).pop(ConsentDecision.declined),
                    child: const Text('Decline (Zero Upload)'),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: FilledButton(
                    onPressed: () =>
                        Navigator.of(context).pop(ConsentDecision.approved),
                    child: const Text('Approve & Submit'),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _InfoRow extends StatelessWidget {
  const _InfoRow({
    required this.label,
    required this.value,
  });

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 136,
            child: Text(
              label,
              style: Theme.of(context).textTheme.labelMedium,
            ),
          ),
          Expanded(
            child: Text(
              value,
              style: Theme.of(context).textTheme.bodySmall,
            ),
          ),
        ],
      ),
    );
  }
}
