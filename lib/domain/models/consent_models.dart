import 'scan_models.dart';

/// Explicit user decision for a single item's remote investigation.
enum ConsentDecision {
  approved,
  declined,
}

/// Per-item consent disclosure presented before any upload can occur.
class ConsentRequest {
  const ConsentRequest({
    required this.item,
    required this.transmittedFields,
    required this.aiProvider,
    required this.sandboxProvider,
    required this.uploadsOriginalFile,
    required this.retentionPeriodLabel,
  });

  final ScanItem item;
  final List<String> transmittedFields;
  final String aiProvider;
  final String sandboxProvider;
  final bool uploadsOriginalFile;
  final String retentionPeriodLabel;
}

/// Recorded consent decision. Declining guarantees zero network uploads.
class ConsentRecord {
  const ConsentRecord({
    required this.itemId,
    required this.decision,
    required this.decidedAt,
    required this.request,
  });

  final String itemId;
  final ConsentDecision decision;
  final DateTime decidedAt;
  final ConsentRequest request;

  bool get isApproved => decision == ConsentDecision.approved;
}

/// A notification preview inspected locally on-device (Android listener).
class NotificationAlert {
  const NotificationAlert({
    required this.id,
    required this.packageName,
    required this.appLabel,
    required this.title,
    required this.bodyPreview,
    required this.receivedAt,
    required this.assessment,
    this.investigationId,
    this.aiVerdict,
    this.aiSummary,
    this.aiRiskLevel,
    this.agentFindings = const [],
  });

  final String id;
  final String packageName;
  final String appLabel;
  final String title;
  final String bodyPreview;
  final DateTime receivedAt;
  final PreliminaryRiskAssessment assessment;

  /// Backend investigation started automatically for the detected URL
  /// (only the URL leaves the device — never the message body).
  final String? investigationId;
  final String? aiVerdict;
  final String? aiSummary;

  /// Backend risk level (low/medium/high/critical/unknown) for the AI check.
  final String? aiRiskLevel;

  /// Per-agent plain-language findings ("How we checked this"),
  /// e.g. [("Link Agent", "The link pretends to be a bank login page.")].
  final List<(String, String)> agentFindings;

  NotificationAlert copyWith({
    String? investigationId,
    String? aiVerdict,
    String? aiSummary,
    String? aiRiskLevel,
    List<(String, String)>? agentFindings,
  }) {
    return NotificationAlert(
      id: id,
      packageName: packageName,
      appLabel: appLabel,
      title: title,
      bodyPreview: bodyPreview,
      receivedAt: receivedAt,
      assessment: assessment,
      investigationId: investigationId ?? this.investigationId,
      aiVerdict: aiVerdict ?? this.aiVerdict,
      aiSummary: aiSummary ?? this.aiSummary,
      aiRiskLevel: aiRiskLevel ?? this.aiRiskLevel,
      agentFindings: agentFindings ?? this.agentFindings,
    );
  }

  /// True while the automatic URL investigation is still pending.
  bool get aiPending => investigationId != null && aiVerdict == null;
}

/// Supported messaging app metadata for user-configurable monitoring.
class MonitoredAppOption {
  const MonitoredAppOption({
    required this.packageName,
    required this.displayName,
    required this.enabled,
  });

  final String packageName;
  final String displayName;
  final bool enabled;

  MonitoredAppOption copyWith({bool? enabled}) {
    return MonitoredAppOption(
      packageName: packageName,
      displayName: displayName,
      enabled: enabled ?? this.enabled,
    );
  }
}

/// Abstracts OS-specific intake capabilities so iOS Share Extensions and
/// SMS filtering can be added without redesigning Flutter or backend logic.
class PlatformCapabilities {
  const PlatformCapabilities({
    required this.supportsNotificationListener,
    required this.supportsShareToScan,
    required this.supportsSmsFilterExtension,
    required this.platformSummary,
  });

  final bool supportsNotificationListener;
  final bool supportsShareToScan;
  final bool supportsSmsFilterExtension;
  final String platformSummary;
}
