import 'package:material_ui/material_ui.dart';

import '../../domain/models/investigation_models.dart';
import '../widgets/concept_widgets.dart';
import '../widgets/severity.dart';

/// Friendly traffic-light results screen: a big colored verdict panel,
/// one clear "what you should do" line, and a plain-language list of
/// how each agent checked the item.
class ResultsScreen extends StatelessWidget {
  const ResultsScreen({
    super.key,
    required this.report,
  });

  final InvestigationReport report;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final severity = severityFromVerdict(report.verdict);

    return Scaffold(
      appBar: AppBar(title: const Text('Check results')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          // Big traffic-light verdict panel.
          Card(
            color: severity.background(colors),
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(severity.icon, color: severity.foreground(colors), size: 44),
                  const SizedBox(height: 8),
                  Text(
                    report.verdict.label,
                    style: conceptText(
                      context,
                      32,
                      38,
                      bold: true,
                      color: severity.foreground(colors),
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    report.summary,
                    style: conceptText(
                      context,
                      19,
                      26,
                      color: severity.foreground(colors),
                    ),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),

          // What you should do.
          if (report.recommendedAction.isNotEmpty)
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'What you should do',
                      style: conceptText(context, 22, 30, bold: true),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      report.recommendedAction,
                      style: conceptText(
                        context,
                        19,
                        26,
                        color: severity.isDanger
                            ? colors.error
                            : colors.onSurfaceVariant,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          const SizedBox(height: 12),

          // How we checked this: plain-language agent findings.
          if (report.evidence.isNotEmpty) ...[
            Text(
              'How we checked this',
              style: conceptText(context, 22, 30, bold: true),
            ),
            const SizedBox(height: 8),
            for (final ev in report.evidence)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(
                      _evidenceIcon(ev),
                      size: 22,
                      color: colors.primary,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          if (_agentDisplayName(ev) != null)
                            Text(
                              '${_agentDisplayName(ev)}: ',
                              style: conceptText(
                                context,
                                18,
                                25,
                                bold: true,
                                color: colors.onSurfaceVariant,
                              ),
                            ),
                          Text(
                            ev.detail,
                            style: conceptText(
                              context,
                              18,
                              25,
                              color: colors.onSurfaceVariant,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
          ],
        ],
      ),
    );
  }

  String? _agentDisplayName(InvestigationEvidenceItem ev) {
    if (!ev.source.startsWith('agent_')) return null;
    return switch (ev.source) {
      'agent_link' => 'Link Agent',
      'agent_message' => 'Message Agent',
      'agent_file' => 'File Agent',
      'agent_verdict' => 'Verdict Agent',
      _ => ev.title,
    };
  }

  IconData _evidenceIcon(InvestigationEvidenceItem ev) {
    if (ev.source.startsWith('agent_')) return Icons.check_circle_outline;
    if (ev.severity == 'critical' || ev.severity == 'high') {
      return Icons.report_problem_outlined;
    }
    return Icons.info_outline;
  }
}
