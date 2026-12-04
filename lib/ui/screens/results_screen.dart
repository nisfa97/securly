import 'package:material_ui/material_ui.dart';

import '../../domain/models/investigation_models.dart';

/// Phase 3 & 4 structured Risk Assessment & Results screen.
class ResultsScreen extends StatelessWidget {
  const ResultsScreen({
    super.key,
    required this.report,
  });

  final InvestigationReport report;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final (bg, fg, icon) = switch (report.verdict) {
      InvestigationVerdict.confirmedThreat => (
          colors.errorContainer,
          colors.onErrorContainer,
          Icons.gpp_bad_outlined
        ),
      InvestigationVerdict.likelyScam => (
          colors.errorContainer.withValues(alpha: 0.8),
          colors.onErrorContainer,
          Icons.warning_amber_rounded
        ),
      InvestigationVerdict.couldntVerify => (
          colors.tertiaryContainer,
          colors.onTertiaryContainer,
          Icons.help_outline
        ),
      InvestigationVerdict.likelyLegitimate => (
          colors.primaryContainer,
          colors.onPrimaryContainer,
          Icons.verified_user_outlined
        ),
    };

    return Scaffold(
      appBar: AppBar(title: const Text('Investigation Results')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Card(
            color: bg,
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(icon, color: fg, size: 28),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          report.verdict.label,
                          style:
                              Theme.of(context).textTheme.titleLarge?.copyWith(
                                    color: fg,
                                    fontWeight: FontWeight.bold,
                                  ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Text(
                    report.summary,
                    style: Theme.of(context)
                        .textTheme
                        .bodyMedium
                        ?.copyWith(color: fg),
                  ),
                  const SizedBox(height: 10),
                  Wrap(
                    spacing: 8,
                    children: [
                      Chip(
                        label: Text('Risk: ${report.riskLevel.toUpperCase()}'),
                        visualDensity: VisualDensity.compact,
                      ),
                      Chip(
                        label: Text('Type: ${report.contentType}'),
                        visualDensity: VisualDensity.compact,
                      ),
                    ],
                  ),
                ],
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
                    'Recommended Action',
                    style: Theme.of(context).textTheme.titleSmall,
                  ),
                  const SizedBox(height: 6),
                  Text(report.recommendedAction),
                ],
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
                    'Investigation Coverage & Sandbox Status',
                    style: Theme.of(context).textTheme.titleSmall,
                  ),
                  const SizedBox(height: 8),
                  _DetailRow('Coverage', report.investigationCoverage),
                  _DetailRow('Sandbox Status', report.sandboxExecutionStatus),
                  _DetailRow('URL Sandbox', report.urlStatus),
                  _DetailRow('File Sandbox', report.fileStatus),
                  if (report.providerInfo != null) ...[
                    _DetailRow(
                      'AI Coordinator',
                      report.providerInfo!['ai_coordinator']?.toString() ?? '-',
                    ),
                    _DetailRow(
                      'Sandbox Provider',
                      report.providerInfo!['sandbox_provider']?.toString() ?? '-',
                    ),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          Text(
            'Supporting Evidence',
            style: Theme.of(context).textTheme.titleSmall,
          ),
          const SizedBox(height: 8),
          if (report.evidence.isEmpty)
            const Card(
              child: Padding(
                padding: EdgeInsets.all(16),
                child: Text('No additional sandbox evidence items recorded.'),
              ),
            )
          else
            for (final ev in report.evidence)
              Card(
                child: ListTile(
                  leading: Icon(
                    ev.severity == 'critical' || ev.severity == 'high'
                        ? Icons.report_problem_outlined
                        : Icons.info_outline,
                  ),
                  title: Text(ev.title),
                  subtitle: Text('${ev.detail}\nSource: ${ev.source}'),
                  isThreeLine: true,
                ),
              ),
          const SizedBox(height: 12),
          Text(
            'Investigation ID: ${report.investigationId}\nTimestamp: ${report.createdAt.toLocal()}',
            style: Theme.of(context).textTheme.bodySmall,
          ),
        ],
      ),
    );
  }
}

class _DetailRow extends StatelessWidget {
  const _DetailRow(this.label, this.value);

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 128,
            child: Text(
              label,
              style: Theme.of(context).textTheme.labelMedium,
            ),
          ),
          Expanded(child: Text(value)),
        ],
      ),
    );
  }
}
