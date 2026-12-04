import '../domain/models/scan_models.dart';

class _PhraseRule {
  const _PhraseRule({
    required this.pattern,
    required this.title,
    required this.detail,
    required this.weight,
    required this.category,
    required this.language,
  });

  final RegExp pattern;
  final String title;
  final String detail;
  final int weight;
  final IndicatorCategory category;
  final DetectedLanguage language;
}

/// Offline, lightweight on-device scam detection engine.
///
/// Supports English, Bahasa Melayu, and mixed-language (code-switched) content
/// with zero network calls or AI API dependencies.
class OnDeviceDetector {
  OnDeviceDetector();

  static final RegExp _urlRegex = RegExp(
    r'((?:https?:\/\/|www\.)[^\s<>"{}|\\^`\[\]]+)',
    caseSensitive: false,
  );

  static final RegExp _ipUrlRegex = RegExp(
    r'^https?:\/\/\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:\/|$)',
    caseSensitive: false,
  );

  static final RegExp _shortenerRegex = RegExp(
    r'(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|cutt\.ly|is\.gd|shorturl\.at|s\.id)',
    caseSensitive: false,
  );

  static final RegExp _suspiciousTldRegex = RegExp(
    r'\.(?:xyz|top|buzz|click|club|icu|tk|ml|ga|cf|gq|work|vip|cam|loan)(?:\/|\?|$)',
    caseSensitive: false,
  );

  static final RegExp _phoneRegex = RegExp(
    r'(?:\+?60|01\d)[-\s]?\d{3,4}[-\s]?\d{4}|\+\d{1,3}[-\s]?\d{6,12}',
  );

  static final RegExp _attachmentOnlyHintRegex = RegExp(
    r'\b(?:sent (?:you )?(?:a|an) (?:document|file|pdf|attachment|apk|zip)|'
    r'menghantar (?:dokumen|fail|lampiran)|'
    r'received (?:a )?(?:document|file|attachment)|'
    r'📄\s*(?:document|pdf|file)|\.apk\b|\.zip\b)\b',
    caseSensitive: false,
  );

  static final List<RegExp> _englishMarkers = [
    RegExp(r'\b(?:your|account|verify|urgent|click|bank|suspended|winner|parcel|payment|transfer)\b', caseSensitive: false),
  ];

  static final List<RegExp> _bmMarkers = [
    RegExp(r'\b(?:anda|akaun|sila|segera|pautan|tekan|klik|kemaskini|bayaran|hadiah|menang|disekat|digantung|pengesahan|kurier|kastam)\b', caseSensitive: false),
  ];

  static final List<_PhraseRule> _rules = [
    // English urgency & impersonation
    _PhraseRule(
      pattern: RegExp(r'\b(?:account\s+(?:suspended|locked|blocked|compromised|restricted)|verify\s+your\s+(?:account|identity)|urgent\s+action\s+required)\b', caseSensitive: false),
      title: 'Account suspension / urgency lure',
      detail: 'Uses urgent account-suspension language typical of phishing.',
      weight: 30,
      category: IndicatorCategory.suspiciousPhrase,
      language: DetectedLanguage.english,
    ),
    _PhraseRule(
      pattern: RegExp(r'\b(?:otp|tac|verification\s+code|one[-\s]?time\s+password|pin\s+number|cvv|security\s+code)\b', caseSensitive: false),
      title: 'Sensitive code / credential request',
      detail: 'References OTP, TAC, PIN, CVV, or verification codes.',
      weight: 35,
      category: IndicatorCategory.paymentOrCredentialRequest,
      language: DetectedLanguage.english,
    ),
    _PhraseRule(
      pattern: RegExp(r'\b(?:congratulations|you\s+(?:have\s+)?won|claim\s+your\s+prize|lottery|lucky\s+draw)\b', caseSensitive: false),
      title: 'Prize / lottery lure',
      detail: 'Promises an unexpected prize or lucky-draw reward.',
      weight: 28,
      category: IndicatorCategory.suspiciousPhrase,
      language: DetectedLanguage.english,
    ),
    _PhraseRule(
      pattern: RegExp(r'\b(?:parcel|delivery|customs|courier)\s+(?:fee|tax|held|pending|clearance)\b', caseSensitive: false),
      title: 'Parcel / customs fee lure',
      detail: 'Claims a delivery or customs fee is required.',
      weight: 28,
      category: IndicatorCategory.suspiciousPhrase,
      language: DetectedLanguage.english,
    ),
    _PhraseRule(
      pattern: RegExp(r'\b(?:guaranteed\s+(?:profit|return)|instant\s+loan|crypto\s+giveaway|double\s+your\s+money)\b', caseSensitive: false),
      title: 'Investment / loan scam pattern',
      detail: 'Promises guaranteed profits, instant loans, or unrealistic returns.',
      weight: 30,
      category: IndicatorCategory.suspiciousPhrase,
      language: DetectedLanguage.english,
    ),
    _PhraseRule(
      pattern: RegExp(r'\b(?:transfer\s+(?:now|immediately)|duitnow|wire\s+transfer|gift\s+card|usdt|wallet\s+address)\b', caseSensitive: false),
      title: 'Payment / transfer request',
      detail: 'Requests an immediate funds transfer, gift card, or crypto payment.',
      weight: 25,
      category: IndicatorCategory.paymentOrCredentialRequest,
      language: DetectedLanguage.english,
    ),

    // Bahasa Melayu patterns
    _PhraseRule(
      pattern: RegExp(r'\b(?:akaun\s+(?:anda\s+)?(?:digantung|disekat|dibekukan|ditutup)|kemaskini\s+maklumat\s+(?:akaun|perbankan)|pengesahan\s+segera)\b', caseSensitive: false),
      title: 'Amaran penggantungan akaun (BM)',
      detail: 'Menggunakan taktik ugutan akaun digantung atau disekat.',
      weight: 30,
      category: IndicatorCategory.suspiciousPhrase,
      language: DetectedLanguage.bahasaMelayu,
    ),
    _PhraseRule(
      pattern: RegExp(r'\b(?:kod\s+(?:pengesahan|tac|otp)|nombor\s+tac|kata\s+laluan|nombor\s+pin)\b', caseSensitive: false),
      title: 'Permintaan kod TAC / OTP / kata laluan (BM)',
      detail: 'Meminta atau merujuk kod pengesahan sensitif (TAC/OTP/PIN).',
      weight: 35,
      category: IndicatorCategory.paymentOrCredentialRequest,
      language: DetectedLanguage.bahasaMelayu,
    ),
    _PhraseRule(
      pattern: RegExp(r'\b(?:tahniah\s+(?:anda\s+)?(?:menang|memenangi)|tuntut\s+hadiah|cabutan\s+bertuah|wang\s+tunai)\b', caseSensitive: false),
      title: 'Umpan hadiah / cabutan bertuah (BM)',
      detail: 'Menjanjikan hadiah atau kemenangan yang mencurigakan.',
      weight: 28,
      category: IndicatorCategory.suspiciousPhrase,
      language: DetectedLanguage.bahasaMelayu,
    ),
    _PhraseRule(
      pattern: RegExp(r'\b(?:caj\s+(?:kurier|kastam|penghantaran)|bungkusan\s+(?:ditahan|tertunggak)|lhdn|pdrm|mahkamah|waran\s+tangkap)\b', caseSensitive: false),
      title: 'Penyamaran kurier / agensi rasmi (BM)',
      detail: 'Menyebut caj kurier/kastam atau penyamaran agensi seperti LHDN/PDRM.',
      weight: 32,
      category: IndicatorCategory.suspiciousPhrase,
      language: DetectedLanguage.bahasaMelayu,
    ),
    _PhraseRule(
      pattern: RegExp(r'\b(?:tekan\s+pautan|klik\s+(?:pautan|link)\s+(?:ini|di\s+bawah)|pelaburan\s+dijamin|pinjaman\s+(?:segera|lulus)|pindahan\s+segera)\b', caseSensitive: false),
      title: 'Pautan mendesak / tawaran pelaburan (BM)',
      detail: 'Mendesak pengguna menekan pautan atau menawarkan pelaburan/pinjaman.',
      weight: 28,
      category: IndicatorCategory.suspiciousPhrase,
      language: DetectedLanguage.bahasaMelayu,
    ),
  ];

  /// Evaluates a message, URL, or notification preview completely offline.
  PreliminaryRiskAssessment analyzeText(
    String input, {
    bool isNotificationPreview = false,
  }) {
    final stopwatch = Stopwatch()..start();
    final trimmed = input.trim();
    final indicators = <DetectedIndicator>[];
    var score = 0;

    final urls = _extractUrls(trimmed);
    final phones = _extractPhones(trimmed);
    final language = detectLanguage(trimmed);

    for (final rule in _rules) {
      final match = rule.pattern.firstMatch(trimmed);
      if (match != null) {
        score += rule.weight;
        indicators.add(
          DetectedIndicator(
            category: rule.category,
            title: rule.title,
            detail: rule.detail,
            weight: rule.weight,
            matchedValue: match.group(0),
          ),
        );
      }
    }

    for (final url in urls) {
      final urlIndicators = _inspectUrl(url);
      for (final indicator in urlIndicators) {
        score += indicator.weight;
        indicators.add(indicator);
      }
    }

    if (phones.isNotEmpty && score > 0) {
      score += 12;
      indicators.add(
        DetectedIndicator(
          category: IndicatorCategory.suspiciousPhone,
          title: 'Phone number in suspicious context',
          detail: 'Contains contact number(s): ${phones.join(', ')}.',
          weight: 12,
          matchedValue: phones.first,
        ),
      );
    }

    final isAttachmentHint = isNotificationPreview &&
        _attachmentOnlyHintRegex.hasMatch(trimmed) &&
        urls.isEmpty;

    if (isAttachmentHint) {
      indicators.add(
        const DetectedIndicator(
          category: IndicatorCategory.attachmentHintOnly,
          title: 'Attachment received (preview only)',
          detail:
              'Notification indicates a document or file was sent, but the file itself is not accessible from the notification.',
          weight: 10,
        ),
      );
      if (score < 15) score = 15;
    }

    final clampedScore = score.clamp(0, 100);
    final riskLevel = _scoreToRiskLevel(clampedScore);

    stopwatch.stop();

    return PreliminaryRiskAssessment(
      riskLevel: riskLevel,
      score: clampedScore,
      language: language,
      indicators: indicators,
      extractedUrls: urls,
      extractedPhones: phones,
      summary: _buildSummary(riskLevel, indicators, isAttachmentHint),
      recommendedAction: _buildRecommendation(riskLevel, isAttachmentHint),
      isAttachmentHintOnly: isAttachmentHint,
      latencyMs: stopwatch.elapsedMilliseconds,
      evaluatedAt: DateTime.now(),
    );
  }

  /// Evaluates a [ScanItem] offline before any remote consent is requested.
  PreliminaryRiskAssessment analyzeItem(ScanItem item) {
    final buffer = StringBuffer();
    if (item.textContent != null) buffer.writeln(item.textContent);
    if (item.url != null) buffer.writeln(item.url);
    if (item.fileName != null) buffer.writeln(item.fileName);

    final base = analyzeText(
      buffer.toString(),
      isNotificationPreview: item.contentType == ScanContentType.notificationPreview,
    );

    if ((item.contentType == ScanContentType.file ||
            item.contentType == ScanContentType.image) &&
        item.fileName != null) {
      final lower = item.fileName!.toLowerCase();
      if (lower.endsWith('.apk') ||
          lower.endsWith('.exe') ||
          lower.endsWith('.bat') ||
          lower.endsWith('.scr')) {
        final extra = DetectedIndicator(
          category: IndicatorCategory.suspiciousPhrase,
          title: 'Executable / installer file extension',
          detail: 'File "${item.fileName}" is an executable or installer package.',
          weight: 40,
          matchedValue: item.fileName,
        );
        final updatedIndicators = [...base.indicators, extra];
        final updatedScore = (base.score + 40).clamp(0, 100);
        final updatedLevel = _scoreToRiskLevel(updatedScore);
        return PreliminaryRiskAssessment(
          riskLevel: updatedLevel,
          score: updatedScore,
          language: base.language,
          indicators: updatedIndicators,
          extractedUrls: base.extractedUrls,
          extractedPhones: base.extractedPhones,
          summary: _buildSummary(updatedLevel, updatedIndicators, false),
          recommendedAction: _buildRecommendation(updatedLevel, false),
          isAttachmentHintOnly: false,
          latencyMs: base.latencyMs,
          evaluatedAt: base.evaluatedAt,
        );
      }
    }

    return base;
  }

  DetectedLanguage detectLanguage(String text) {
    if (text.trim().isEmpty) return DetectedLanguage.unknown;
    final hasEn = _englishMarkers.any((r) => r.hasMatch(text));
    final hasBm = _bmMarkers.any((r) => r.hasMatch(text));
    if (hasEn && hasBm) return DetectedLanguage.mixed;
    if (hasBm) return DetectedLanguage.bahasaMelayu;
    if (hasEn) return DetectedLanguage.english;
    return DetectedLanguage.unknown;
  }

  List<String> _extractUrls(String text) {
    return _urlRegex
        .allMatches(text)
        .map((m) => m.group(0)!)
        .toSet()
        .toList(growable: false);
  }

  List<String> _extractPhones(String text) {
    return _phoneRegex
        .allMatches(text)
        .map((m) => m.group(0)!.trim())
        .toSet()
        .toList(growable: false);
  }

  List<DetectedIndicator> _inspectUrl(String url) {
    final results = <DetectedIndicator>[];
    final lower = url.toLowerCase();

    if (_ipUrlRegex.hasMatch(lower)) {
      results.add(
        DetectedIndicator(
          category: IndicatorCategory.suspiciousUrl,
          title: 'Direct IP-address URL',
          detail: 'URL points directly to a raw IP address instead of a domain.',
          weight: 35,
          matchedValue: url,
        ),
      );
    }

    if (lower.contains('xn--')) {
      results.add(
        DetectedIndicator(
          category: IndicatorCategory.suspiciousUrl,
          title: 'Punycode / lookalike domain',
          detail: 'URL uses xn-- encoding often abused for homograph phishing.',
          weight: 35,
          matchedValue: url,
        ),
      );
    }

    if (_shortenerRegex.hasMatch(lower)) {
      results.add(
        DetectedIndicator(
          category: IndicatorCategory.suspiciousUrl,
          title: 'Shortened URL',
          detail: 'Shortened links hide the final destination.',
          weight: 20,
          matchedValue: url,
        ),
      );
    }

    if (_suspiciousTldRegex.hasMatch(lower)) {
      results.add(
        DetectedIndicator(
          category: IndicatorCategory.suspiciousUrl,
          title: 'High-risk top-level domain',
          detail: 'URL uses a TLD frequently associated with disposable scam sites.',
          weight: 20,
          matchedValue: url,
        ),
      );
    }

    if (lower.startsWith('http://')) {
      results.add(
        DetectedIndicator(
          category: IndicatorCategory.suspiciousUrl,
          title: 'Unencrypted HTTP link',
          detail: 'URL does not use HTTPS encryption.',
          weight: 15,
          matchedValue: url,
        ),
      );
    }

    if (results.isEmpty) {
      results.add(
        DetectedIndicator(
          category: IndicatorCategory.suspiciousUrl,
          title: 'External URL detected',
          detail: 'Contains a link that can be investigated in the remote sandbox.',
          weight: 10,
          matchedValue: url,
        ),
      );
    }

    return results;
  }

  PreliminaryRiskLevel _scoreToRiskLevel(int score) {
    if (score >= 70) return PreliminaryRiskLevel.critical;
    if (score >= 45) return PreliminaryRiskLevel.high;
    if (score >= 20) return PreliminaryRiskLevel.medium;
    return PreliminaryRiskLevel.low;
  }

  String _buildSummary(
    PreliminaryRiskLevel level,
    List<DetectedIndicator> indicators,
    bool isAttachmentHint,
  ) {
    if (isAttachmentHint) {
      return 'Notification indicates a document or file was received. Share the actual file into Securly to inspect it safely.';
    }
    if (indicators.isEmpty) {
      return 'No obvious scam patterns detected offline. You can still run a remote sandbox investigation if you are unsure.';
    }
    switch (level) {
      case PreliminaryRiskLevel.critical:
        return 'High-confidence scam indicators detected offline (${indicators.length} signals). Do not click links or share codes.';
      case PreliminaryRiskLevel.high:
        return 'Multiple suspicious scam indicators detected offline (${indicators.length} signals).';
      case PreliminaryRiskLevel.medium:
        return 'Some suspicious signals detected offline. Review carefully before interacting.';
      case PreliminaryRiskLevel.low:
        return 'Low preliminary risk offline, with minor signals worth noting.';
    }
  }

  String _buildRecommendation(
    PreliminaryRiskLevel level,
    bool isAttachmentHint,
  ) {
    if (isAttachmentHint) {
      return 'Open the messaging app and use Share -> Securly on the attachment itself.';
    }
    switch (level) {
      case PreliminaryRiskLevel.critical:
      case PreliminaryRiskLevel.high:
        return 'Do not reply, transfer funds, or share OTP/TAC codes. Request a consented sandbox check if needed.';
      case PreliminaryRiskLevel.medium:
        return 'Verify the sender independently before clicking any link or opening attachments.';
      case PreliminaryRiskLevel.low:
        return 'Stay cautious if the sender asks for money, credentials, or urgent action.';
    }
  }
}
