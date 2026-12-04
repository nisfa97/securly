import 'package:material_ui/material_ui.dart';

import '../../domain/models/scan_models.dart';
import '../../state/app_controller.dart';

/// Home Dashboard (Phase 1): protection status, Share-to-Scan guidance,
/// Quick Scan CTA, and recent local scans & notification alerts.
class HomeScreen extends StatelessWidget {
  const HomeScreen({
    super.key,
    required this.controller,
    required this.onNavigateToScan,
    required this.onNavigateToSettings,
  });

  final AppController controller;
  final VoidCallback onNavigateToScan;
  final VoidCallback onNavigateToSettings;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final monitoringReady =
        controller.notificationAccessGranted && controller.monitoringEnabled;

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          color: colors.primaryContainer.withValues(alpha: 0.45),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(Icons.shield_outlined, color: colors.primary),
                    const SizedBox(width: 8),
                    Text(
                      'On-Device Protection Active',
                      style: Theme.of(context).textTheme.titleMedium,
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  'Offline EN + Bahasa Melayu scam detection is ready. Nothing leaves your phone without per-item consent.',
                  style: Theme.of(context).textTheme.bodyMedium,
                ),
                const SizedBox(height: 12),
                FilledButton.icon(
                  onPressed: onNavigateToScan,
                  icon: const Icon(Icons.search),
                  label: const Text('Quick Scan'),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: ListTile(
            leading: Icon(
              monitoringReady
                  ? Icons.notifications_active_outlined
                  : Icons.notifications_off_outlined,
              color: monitoringReady ? colors.primary : colors.outline,
            ),
            title: const Text('Notification Monitoring'),
            subtitle: Text(
              monitoringReady
                  ? 'Active on-device for selected messaging apps.'
                  : 'Off or awaiting Android Notification Access.',
            ),
            trailing: TextButton(
              onPressed: onNavigateToSettings,
              child: const Text('Configure'),
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Share-to-Scan',
                  style: Theme.of(context).textTheme.titleSmall,
                ),
                const SizedBox(height: 6),
                Text(
                  'In WhatsApp, Telegram, SMS, or Chrome, tap Share -> Securly on any suspicious message, link, image, or document.',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
              ],
            ),
          ),
        ),
        if (controller.notificationAlerts.isNotEmpty) ...[
          const SizedBox(height: 16),
          Text(
            'Recent Notification Alerts',
            style: Theme.of(context).textTheme.titleSmall,
          ),
          const SizedBox(height: 8),
          for (final alert in controller.notificationAlerts.take(5))
            Card(
              child: ListTile(
                leading: Icon(
                  alert.assessment.isSuspicious
                      ? Icons.warning_amber_rounded
                      : Icons.notifications_none,
                  color: alert.assessment.isSuspicious
                      ? colors.error
                      : colors.secondary,
                ),
                title: Text('${alert.appLabel}: ${alert.title}'),
                subtitle: Text(
                  alert.assessment.isAttachmentHintOnly
                      ? 'Attachment received — share the file to Securly to inspect.'
                      : alert.assessment.summary,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ),
        ],
        const SizedBox(height: 16),
        Text(
          'Recent On-Device Scans',
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 8),
        if (controller.recentScans.isEmpty)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Text(
                'No local scans yet. Use Quick Scan or Share-to-Scan to inspect a message, URL, or file.',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ),
          )
        else
          for (final entry in controller.recentScans.take(5))
            Card(
              child: ListTile(
                leading: Icon(_iconForType(entry.item.contentType)),
                title: Text(
                  entry.item.displayPreview,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
                subtitle: Text(
                  '${entry.assessment.riskLevel.name.toUpperCase()} • ${entry.assessment.indicators.length} indicators',
                ),
                onTap: onNavigateToScan,
              ),
            ),
      ],
    );
  }

  IconData _iconForType(ScanContentType type) {
    return switch (type) {
      ScanContentType.url => Icons.link,
      ScanContentType.file => Icons.insert_drive_file_outlined,
      ScanContentType.image => Icons.image_outlined,
      ScanContentType.notificationPreview => Icons.notifications_outlined,
      ScanContentType.text => Icons.chat_bubble_outline,
    };
  }
}
