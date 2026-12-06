import 'package:material_ui/material_ui.dart';

import '../../domain/models/investigation_models.dart';
import '../../domain/models/scan_models.dart';

/// Traffic-light severity for warnings and results: red = danger,
/// yellow = unsure, green = safe. Driven by the AI verdict/risk when
/// available, with the offline assessment as fallback.
enum Severity { danger, caution, safe }

extension SeverityX on Severity {
  bool get isDanger => this == Severity.danger;

  IconData get icon => switch (this) {
        Severity.danger => Icons.gpp_bad_outlined,
        Severity.caution => Icons.help_outline,
        Severity.safe => Icons.verified_user_outlined,
      };

  Color background(ColorScheme colors) => switch (this) {
        Severity.danger => colors.errorContainer,
        Severity.caution => colors.tertiaryContainer,
        Severity.safe => const Color(0xFFC9E6D9),
      };

  Color foreground(ColorScheme colors) => switch (this) {
        Severity.danger => colors.onErrorContainer,
        Severity.caution => colors.onTertiaryContainer,
        Severity.safe => const Color(0xFF26243E),
      };
}

/// Maps an AI verdict to a severity.
Severity severityFromVerdict(InvestigationVerdict verdict) => switch (verdict) {
      InvestigationVerdict.confirmedThreat => Severity.danger,
      InvestigationVerdict.likelyScam => Severity.danger,
      InvestigationVerdict.couldntVerify => Severity.caution,
      InvestigationVerdict.likelyLegitimate => Severity.safe,
    };

/// Maps a backend risk level string (low/medium/high/critical/unknown).
Severity severityFromRiskLevel(String? riskLevel) => switch (riskLevel?.toLowerCase()) {
      'high' || 'critical' => Severity.danger,
      'medium' => Severity.caution,
      'low' => Severity.safe,
      _ => Severity.caution,
    };

/// Maps the offline preliminary risk level.
Severity severityFromPreliminary(PreliminaryRiskLevel level) => switch (level) {
      PreliminaryRiskLevel.critical || PreliminaryRiskLevel.high => Severity.danger,
      PreliminaryRiskLevel.medium => Severity.caution,
      PreliminaryRiskLevel.low => Severity.safe,
    };

/// Combines: AI result wins when present, otherwise offline assessment.
Severity combinedSeverity({
  required InvestigationVerdict? aiVerdict,
  String? aiRiskLevel,
  PreliminaryRiskLevel? offlineLevel,
}) {
  if (aiVerdict != null) {
    // A scam verdict stays red even if the risk string says less.
    if (aiVerdict == InvestigationVerdict.confirmedThreat ||
        aiVerdict == InvestigationVerdict.likelyScam) {
      return Severity.danger;
    }
    return severityFromRiskLevel(aiRiskLevel) == Severity.safe
        ? Severity.safe
        : severityFromVerdict(aiVerdict);
  }
  if (aiRiskLevel != null) return severityFromRiskLevel(aiRiskLevel);
  if (offlineLevel != null) return severityFromPreliminary(offlineLevel);
  return Severity.caution;
}
