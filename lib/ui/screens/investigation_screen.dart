import 'package:material_ui/material_ui.dart';

import '../../state/app_controller.dart';
import 'results_screen.dart';

/// Displays live progress of an active remote investigation (URL, File, AI).
class InvestigationScreen extends StatelessWidget {
  const InvestigationScreen({
    super.key,
    required this.controller,
  });

  final AppController controller;

  @override
  Widget build(BuildContext context) {
    final report = controller.activeInvestigation;
    if (report == null) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Text(
            'No active remote investigation. Submit an item from the Scan tab after approving consent.',
            textAlign: TextAlign.center,
            style: Theme.of(context).textTheme.bodyMedium,
          ),
        ),
      );
    }

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    if (!report.isTerminal)
                      const SizedBox(
                        width: 20,
                        height: 20,
                        child: CircularProgressIndicator(strokeWidth: 2.5),
                      )
                    else
                      Icon(
                        report.status == 'completed'
                            ? Icons.check_circle_outline
                            : Icons.error_outline,
                        color: report.status == 'completed'
                            ? Theme.of(context).colorScheme.primary
                            : Theme.of(context).colorScheme.error,
                      ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        'Investigation ${report.status.toUpperCase()}',
                        style: Theme.of(context).textTheme.titleMedium,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  'ID: ${report.investigationId}',
                  style: Theme.of(context).textTheme.labelSmall,
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        _StageTile(
          icon: Icons.language,
          title: 'Website / URL Sandbox',
          status: report.urlStatus,
        ),
        _StageTile(
          icon: Icons.insert_drive_file_outlined,
          title: 'Isolated File Sandbox',
          status: report.fileStatus,
        ),
        _StageTile(
          icon: Icons.psychology_outlined,
          title: 'AI Evidence Assessment',
          status: report.aiStatus,
        ),
        if (controller.investigationError != null) ...[
          const SizedBox(height: 12),
          Card(
            color: Theme.of(context).colorScheme.errorContainer,
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Text(
                controller.investigationError!,
                style: TextStyle(
                  color: Theme.of(context).colorScheme.onErrorContainer,
                ),
              ),
            ),
          ),
        ],
        const SizedBox(height: 16),
        if (report.isTerminal)
          FilledButton.icon(
            onPressed: () {
              Navigator.of(context).push(
                MaterialPageRoute<void>(
                  builder: (_) => ResultsScreen(report: report),
                ),
              );
            },
            icon: const Icon(Icons.assignment_outlined),
            label: const Text('View Full Results'),
          )
        else
          OutlinedButton.icon(
            onPressed: () =>
                controller.pollInvestigationOnce(report.investigationId),
            icon: const Icon(Icons.refresh),
            label: const Text('Refresh Status'),
          ),
      ],
    );
  }
}

class _StageTile extends StatelessWidget {
  const _StageTile({
    required this.icon,
    required this.title,
    required this.status,
  });

  final IconData icon;
  final String title;
  final String status;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final (badgeColor, textColor) = switch (status) {
      'completed' || 'analyzed' || 'executed' || 'static_only' => (
          colors.primaryContainer,
          colors.onPrimaryContainer
        ),
      'failed' || 'failed_or_timed_out' || 'provider_unavailable' => (
          colors.errorContainer,
          colors.onErrorContainer
        ),
      'encrypted_or_inaccessible' || 'unsupported' => (
          colors.tertiaryContainer,
          colors.onTertiaryContainer
        ),
      'not_applicable' => (
          colors.surfaceContainerHighest,
          colors.onSurfaceVariant
        ),
      _ => (colors.secondaryContainer, colors.onSecondaryContainer),
    };

    return Card(
      child: ListTile(
        leading: Icon(icon),
        title: Text(title),
        trailing: Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
          decoration: BoxDecoration(
            color: badgeColor,
            borderRadius: BorderRadius.circular(12),
          ),
          child: Text(
            status,
            style: TextStyle(
              color: textColor,
              fontSize: 12,
              fontWeight: FontWeight.w600,
            ),
          ),
        ),
      ),
    );
  }
}
