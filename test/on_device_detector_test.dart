import 'package:flutter_test/flutter_test.dart';
import 'package:securly/domain/models/scan_models.dart';
import 'package:securly/services/on_device_detector.dart';

void main() {
  late OnDeviceDetector detector;

  setUp(() {
    detector = OnDeviceDetector();
  });

  test('detects English bank phishing with OTP and shortened URL', () {
    final result = detector.analyzeText(
      'URGENT: Your account suspended. Verify your account with OTP code at https://bit.ly/fake-bank or call +6012-3456789.',
    );

    expect(result.language, DetectedLanguage.english);
    expect(result.riskLevel, PreliminaryRiskLevel.critical);
    expect(result.extractedUrls, contains('https://bit.ly/fake-bank'));
    expect(result.extractedPhones, isNotEmpty);
    expect(result.isSuspicious, isTrue);
  });

  test('detects Bahasa Melayu LHDN / account suspension scam', () {
    final result = detector.analyzeText(
      'Amaran LHDN: Akaun anda digantung. Sila tekan pautan https://192.168.1.50/kemaskini dan masukkan kod TAC segera.',
    );

    expect(result.language, DetectedLanguage.bahasaMelayu);
    expect(result.riskLevel, PreliminaryRiskLevel.critical);
    expect(result.extractedUrls, contains('https://192.168.1.50/kemaskini'));
    expect(result.isSuspicious, isTrue);
  });

  test('detects mixed-language (EN + BM) scam message', () {
    final result = detector.analyzeText(
      'Urgent! Your bank akaun anda disekat, please klik pautan ini http://verify-bank.xyz and send verification code.',
    );

    expect(result.language, DetectedLanguage.mixed);
    expect(result.riskLevel, PreliminaryRiskLevel.critical);
    expect(result.isSuspicious, isTrue);
  });

  test('rates benign everyday message as low risk', () {
    final result = detector.analyzeText(
      'Hey, are we still meeting for lunch at 1pm near KLCC?',
    );

    expect(result.riskLevel, PreliminaryRiskLevel.low);
    expect(result.isSuspicious, isFalse);
    expect(result.indicators, isEmpty);
  });

  test('flags attachment-only notification preview', () {
    final result = detector.analyzeText(
      'Ali sent you a document: invoice.pdf',
      isNotificationPreview: true,
    );

    expect(result.isAttachmentHintOnly, isTrue);
    expect(
      result.indicators.any(
        (i) => i.category == IndicatorCategory.attachmentHintOnly,
      ),
      isTrue,
    );
  });

  test('flags executable APK file extension on ScanItem', () {
    final item = ScanItem(
      id: 'file-1',
      contentType: ScanContentType.file,
      createdAt: DateTime.now(),
      fileName: 'bank-update.apk',
      mimeType: 'application/vnd.android.package-archive',
      fileSizeBytes: 204800,
    );

    final result = detector.analyzeItem(item);
    expect(result.score, greaterThanOrEqualTo(40));
    expect(result.isSuspicious, isTrue);
  });
}
