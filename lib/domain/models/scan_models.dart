/// Supported content types that can be scanned or shared into Securly.
enum ScanContentType {
  text,
  url,
  file,
  image,
  notificationPreview,
}

/// Preliminary risk levels produced by the offline on-device engine.
enum PreliminaryRiskLevel {
  low,
  medium,
  high,
  critical,
}

/// Detected language profile of a scanned message.
enum DetectedLanguage {
  english,
  bahasaMelayu,
  mixed,
  unknown,
}

/// Category of a locally detected suspicious indicator.
enum IndicatorCategory {
  suspiciousPhrase,
  suspiciousUrl,
  suspiciousPhone,
  paymentOrCredentialRequest,
  attachmentHintOnly,
}

/// A single explainable indicator found by the on-device engine.
class DetectedIndicator {
  const DetectedIndicator({
    required this.category,
    required this.title,
    required this.detail,
    required this.weight,
    this.matchedValue,
  });

  final IndicatorCategory category;
  final String title;
  final String detail;
  final int weight;
  final String? matchedValue;
}

/// Result of an immediate, offline on-device preliminary scan.
class PreliminaryRiskAssessment {
  const PreliminaryRiskAssessment({
    required this.riskLevel,
    required this.score,
    required this.language,
    required this.indicators,
    required this.extractedUrls,
    required this.extractedPhones,
    required this.summary,
    required this.recommendedAction,
    required this.isAttachmentHintOnly,
    required this.latencyMs,
    required this.evaluatedAt,
  });

  final PreliminaryRiskLevel riskLevel;
  final int score;
  final DetectedLanguage language;
  final List<DetectedIndicator> indicators;
  final List<String> extractedUrls;
  final List<String> extractedPhones;
  final String summary;
  final String recommendedAction;
  final bool isAttachmentHintOnly;
  final int latencyMs;
  final DateTime evaluatedAt;

  bool get isSuspicious =>
      riskLevel == PreliminaryRiskLevel.medium ||
      riskLevel == PreliminaryRiskLevel.high ||
      riskLevel == PreliminaryRiskLevel.critical;
}

/// Represents a user-supplied or shared item ready for inspection.
class ScanItem {
  const ScanItem({
    required this.id,
    required this.contentType,
    required this.createdAt,
    this.textContent,
    this.url,
    this.fileName,
    this.mimeType,
    this.fileSizeBytes,
    this.fileUri,
    this.fileSha256,
    this.sourceLabel,
  });

  final String id;
  final ScanContentType contentType;
  final DateTime createdAt;
  final String? textContent;
  final String? url;
  final String? fileName;
  final String? mimeType;
  final int? fileSizeBytes;
  final String? fileUri;
  final String? fileSha256;
  final String? sourceLabel;

  /// Human-readable preview of the exact item that would be submitted.
  String get displayPreview {
    if (contentType == ScanContentType.file ||
        contentType == ScanContentType.image) {
      final sizeLabel = fileSizeBytes != null
          ? ' (${_formatBytes(fileSizeBytes!)})'
          : '';
      return '${fileName ?? 'Unnamed attachment'}$sizeLabel'
          '${mimeType != null ? ' • $mimeType' : ''}';
    }
    if (contentType == ScanContentType.url && url != null && url!.isNotEmpty) {
      return url!;
    }
    return textContent ?? '';
  }

  /// Determines which remote investigation types apply if the user consents.
  List<String> get availableInvestigationTypes {
    final types = <String>[];
    if (textContent != null && textContent!.trim().isNotEmpty) {
      types.add('AI Message & Social-Engineering Analysis');
    }
    if (url != null && url!.trim().isNotEmpty) {
      types.add('URL & Website Sandbox Investigation');
    }
    if (contentType == ScanContentType.file ||
        contentType == ScanContentType.image) {
      types.add('Isolated File Sandbox Analysis');
    }
    return types;
  }

  static String _formatBytes(int bytes) {
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
    return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
  }
}
