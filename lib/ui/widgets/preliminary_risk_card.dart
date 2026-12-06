import 'package:material_ui/material_ui.dart';

import '../../domain/models/scan_models.dart';

/// Displays the immediate offline risk assessment for a scanned item.
class PreliminaryRiskCard extends StatelessWidget {
  const PreliminaryRiskCard({
    super.key,
    required this.item,
    required this.assessment,
    required this.onRequestDeepInvestigation,
  });

  final ScanItem item;
  final PreliminaryRiskAssessment assessment;
  final VoidCallback? onRequestDeepInvestigation;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final (badgeColor, badgeTextColor, label) = switch (assessment.riskLevel) {
      PreliminaryRiskLevel.critical => (
        colors.errorContainer,
        colors.onErrorContainer,
        'Critical Preliminary Risk',
      ),
      PreliminaryRiskLevel.high => (
        colors.errorContainer,
        colors.onErrorContainer,
        'High Preliminary Risk',
      ),
      PreliminaryRiskLevel.medium => (
        colors.tertiaryContainer,
        colors.onTertiaryContainer,
        'Medium Preliminary Risk',
      ),
      PreliminaryRiskLevel.low => (
        colors.secondaryContainer,
        colors.onSecondaryContainer,
        'Low Preliminary Risk',
      ),
    };

    final languageLabel = switch (assessment.language) {
      DetectedLanguage.english => 'English',
      DetectedLanguage.bahasaMelayu => 'Bahasa Melayu',
      DetectedLanguage.mixed => 'Mixed (EN + BM)',
      DetectedLanguage.unknown => 'Unclassified',
    };

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Wrap(
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 10,
              runSpacing: 6,
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 10,
                    vertical: 6,
                  ),
                  decoration: BoxDecoration(
                    color: badgeColor,
                    borderRadius: BorderRadius.circular(20),
                  ),
                  child: Text(
                    label,
                    style: TextStyle(
                      color: badgeTextColor,
                      fontWeight: FontWeight.w600,
                      fontSize: 12,
                    ),
                  ),
                ),
                Text(
                  'Offline • ${assessment.latencyMs} ms',
                  style: Theme.of(context).textTheme.labelSmall,
                ),
              ],
            ),
            const SizedBox(height: 12),
            Text(
              assessment.summary,
              style: Theme.of(context).textTheme.titleSmall,
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 4,
              children: [
                Chip(
                  label: Text('Language: $languageLabel'),
                  visualDensity: VisualDensity.compact,
                ),
                Chip(
                  label: Text('Score: ${assessment.score}/100'),
                  visualDensity: VisualDensity.compact,
                ),
              ],
            ),
            if (assessment.indicators.isNotEmpty) ...[
              const SizedBox(height: 12),
              Text(
                'Detected Indicators',
                style: Theme.of(context).textTheme.labelLarge,
              ),
              const SizedBox(height: 6),
              for (final indicator in assessment.indicators)
                Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(
                        Icons.warning_amber_rounded,
                        size: 18,
                        color: colors.error,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              indicator.title,
                              style: const TextStyle(
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            Text(
                              indicator.detail,
                              style: Theme.of(context).textTheme.bodySmall,
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
            ],
            const SizedBox(height: 8),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: colors.surfaceContainerHighest.withValues(alpha: 0.5),
                borderRadius: BorderRadius.circular(12),
              ),
              child: Text(
                'Recommended: ${assessment.recommendedAction}',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ),
            const SizedBox(height: 12),
            SizedBox(
              width: double.infinity,
              child: FilledButton.icon(
                onPressed: onRequestDeepInvestigation,
                icon: const Icon(Icons.verified_user_outlined),
                label: const Text('Review what to share'),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
