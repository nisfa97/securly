import '../domain/models/consent_models.dart';
import '../domain/models/scan_models.dart';

/// Builds per-item consent disclosures and enforces zero-upload on decline.
class ConsentService {
  ConsentService({
    this.aiProviderName = 'Securly may use AI to help explain the findings.',
    this.sandboxProviderName = 'Eligible links or files may be checked by VirusTotal.',
    this.defaultRetentionLabel = '7 days (configurable in Settings)',
  });

  final String aiProviderName;
  final String sandboxProviderName;
  final String defaultRetentionLabel;

  final List<ConsentRecord> _records = [];

  List<ConsentRecord> get history => List.unmodifiable(_records);

  /// Creates a disclosure describing exactly what will leave the device.
  ConsentRequest buildRequest(ScanItem item) {
    final fields = <String>[];
    final uploadsOriginalFile =
        item.contentType == ScanContentType.file ||
        item.contentType == ScanContentType.image;

    if (item.textContent != null && item.textContent!.trim().isNotEmpty) {
      fields.add('Selected message text');
    }
    if (item.url != null && item.url!.trim().isNotEmpty) {
      fields.add('Selected URL');
    }
    if (uploadsOriginalFile) {
      fields.add('Original file (${item.fileName ?? 'attachment'})');
      if (item.fileSha256 != null) {
        fields.add('File SHA-256 hash');
      }
    }

    return ConsentRequest(
      item: item,
      transmittedFields: fields,
      aiProvider: aiProviderName,
      sandboxProvider: sandboxProviderName,
      uploadsOriginalFile: uploadsOriginalFile,
      retentionPeriodLabel: defaultRetentionLabel,
    );
  }

  /// Records the user's explicit decision.
  ///
  /// Returns the approved [ScanItem] ONLY when [decision] is
  /// [ConsentDecision.approved]. Returns `null` when declined so callers
  /// cannot accidentally upload a declined item.
  ScanItem? recordDecision({
    required ConsentRequest request,
    required ConsentDecision decision,
  }) {
    final record = ConsentRecord(
      itemId: request.item.id,
      decision: decision,
      decidedAt: DateTime.now(),
      request: request,
    );
    _records.insert(0, record);

    if (decision == ConsentDecision.declined) {
      return null;
    }
    return request.item;
  }
}
