/// Friendly label for a raw backend check status.
String checkStatusLabel(String status) => switch (status) {
      'completed' || 'analyzed' || 'executed' => 'Checked',
      'static_only' => 'Contents reviewed',
      'encrypted_or_inaccessible' => 'Couldn’t open file',
      'unsupported' => 'File type not supported',
      'failed' || 'failed_or_timed_out' || 'provider_unavailable' =>
        'Couldn’t check',
      'not_applicable' || 'skipped' => 'Not needed',
      'running' => 'Checking',
      _ => 'Waiting',
    };

/// Verdict categories enforced by the backend verdict guard.
enum InvestigationVerdict {
  likelyLegitimate('Looks safe'),
  likelyScam('Looks like a scam'),
  confirmedThreat('Dangerous'),
  couldntVerify("We're not sure");

  const InvestigationVerdict(this.label);
  final String label;

  static InvestigationVerdict fromString(String? raw) {
    return switch (raw) {
      'Likely legitimate' => InvestigationVerdict.likelyLegitimate,
      'Likely scam' => InvestigationVerdict.likelyScam,
      'Confirmed threat' => InvestigationVerdict.confirmedThreat,
      _ => InvestigationVerdict.couldntVerify,
    };
  }
}

/// Supporting evidence item returned by the backend investigation pipeline.
class InvestigationEvidenceItem {
  const InvestigationEvidenceItem({
    required this.id,
    required this.source,
    required this.category,
    required this.title,
    required this.detail,
    required this.severity,
    required this.createdAt,
    this.rawData,
  });

  final String id;
  final String source;
  final String category;
  final String title;
  final String detail;
  final String severity;
  final DateTime createdAt;
  final Map<String, dynamic>? rawData;

  factory InvestigationEvidenceItem.fromJson(Map<String, dynamic> json) {
    return InvestigationEvidenceItem(
      id: json['id'] as String? ?? '',
      source: json['source'] as String? ?? 'unknown',
      category: json['category'] as String? ?? 'general',
      title: json['title'] as String? ?? '',
      detail: json['detail'] as String? ?? '',
      severity: json['severity'] as String? ?? 'info',
      createdAt: DateTime.tryParse(json['created_at'] as String? ?? '') ??
          DateTime.now(),
      rawData: json['raw_data'] is Map<String, dynamic>
          ? json['raw_data'] as Map<String, dynamic>
          : null,
    );
  }
}

/// Full Phase 3 investigation report returned by `GET /api/v1/investigations/{id}`.
class InvestigationReport {
  const InvestigationReport({
    required this.investigationId,
    required this.contentType,
    required this.status,
    required this.urlStatus,
    required this.fileStatus,
    required this.aiStatus,
    required this.verdict,
    required this.riskLevel,
    required this.summary,
    required this.recommendedAction,
    required this.investigationCoverage,
    required this.sandboxExecutionStatus,
    required this.evidence,
    required this.createdAt,
    required this.updatedAt,
    this.providerInfo,
    this.submittedText,
    this.submittedUrl,
    this.submittedFileName,
  });

  final String investigationId;
  final String contentType;
  final String status; // pending | running | completed | failed
  final String urlStatus;
  final String fileStatus;
  final String aiStatus;
  final InvestigationVerdict verdict;
  final String riskLevel;
  final String summary;
  final String recommendedAction;
  final String investigationCoverage;
  final String sandboxExecutionStatus;
  final List<InvestigationEvidenceItem> evidence;
  final DateTime createdAt;
  final DateTime updatedAt;
  final Map<String, dynamic>? providerInfo;
  final String? submittedText;
  final String? submittedUrl;
  final String? submittedFileName;

  bool get isTerminal => status == 'completed' || status == 'failed';

  factory InvestigationReport.fromJson(Map<String, dynamic> json) {
    final rawEvidence = json['evidence'] as List<dynamic>? ?? const [];
    return InvestigationReport(
      investigationId: json['id'] as String? ?? '',
      contentType: json['content_type'] as String? ?? 'text',
      status: json['status'] as String? ?? 'pending',
      urlStatus: json['url_status'] as String? ?? 'not_applicable',
      fileStatus: json['file_status'] as String? ?? 'not_applicable',
      aiStatus: json['ai_status'] as String? ?? 'pending',
      verdict: InvestigationVerdict.fromString(json['verdict'] as String?),
      riskLevel: json['risk_level'] as String? ?? 'unknown',
      summary: json['summary'] as String? ?? '',
      recommendedAction: json['recommended_action'] as String? ?? '',
      investigationCoverage: json['investigation_coverage'] as String? ?? '',
      sandboxExecutionStatus:
          json['sandbox_execution_status'] as String? ?? 'not_applicable',
      providerInfo: json['provider_info'] is Map<String, dynamic>
          ? json['provider_info'] as Map<String, dynamic>
          : null,
      submittedText: json['submitted_text'] as String?,
      submittedUrl: json['submitted_url'] as String?,
      submittedFileName: json['submitted_file_name'] as String?,
      evidence: rawEvidence
          .whereType<Map<String, dynamic>>()
          .map(InvestigationEvidenceItem.fromJson)
          .toList(growable: false),
      createdAt: DateTime.tryParse(json['created_at'] as String? ?? '') ??
          DateTime.now(),
      updatedAt: DateTime.tryParse(json['updated_at'] as String? ?? '') ??
          DateTime.now(),
    );
  }
}

/// Lightweight summary row for Scan History (`GET /api/v1/investigations`).
class InvestigationHistoryItem {
  const InvestigationHistoryItem({
    required this.id,
    required this.contentType,
    required this.status,
    required this.verdict,
    required this.riskLevel,
    required this.summary,
    required this.createdAt,
    this.submittedUrl,
    this.submittedFileName,
  });

  final String id;
  final String contentType;
  final String status;
  final InvestigationVerdict verdict;
  final String riskLevel;
  final String summary;
  final DateTime createdAt;
  final String? submittedUrl;
  final String? submittedFileName;

  factory InvestigationHistoryItem.fromJson(Map<String, dynamic> json) {
    return InvestigationHistoryItem(
      id: json['id'] as String? ?? '',
      contentType: json['content_type'] as String? ?? 'text',
      status: json['status'] as String? ?? 'pending',
      verdict: InvestigationVerdict.fromString(json['verdict'] as String?),
      riskLevel: json['risk_level'] as String? ?? 'unknown',
      summary: json['summary'] as String? ?? '',
      submittedUrl: json['submitted_url'] as String?,
      submittedFileName: json['submitted_file_name'] as String?,
      createdAt: DateTime.tryParse(json['created_at'] as String? ?? '') ??
          DateTime.now(),
    );
  }
}
