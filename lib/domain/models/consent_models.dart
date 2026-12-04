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
  });

  final String id;
  final String packageName;
  final String appLabel;
  final String title;
  final String bodyPreview;
  final DateTime receivedAt;
  final PreliminaryRiskAssessment assessment;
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
