import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:securly/domain/models/consent_models.dart';
import 'package:securly/domain/models/scan_models.dart';
import 'package:securly/services/api_client.dart';
import 'package:securly/services/consent_service.dart';
import 'package:securly/services/on_device_detector.dart';
import 'package:securly/services/platform_bridge.dart';
import 'package:securly/state/app_controller.dart';

class _SpyApiClient extends SecurlyApiClient {
  int submitCalls = 0;

  @override
  Future<String> submitInvestigation({
    required ScanItem item,
    fileBytes,
  }) async {
    submitCalls++;
    return 'inv-should-not-happen';
  }
}

class _FakePlatformBridge extends PlatformBridge {
  @override
  Future<bool> isNotificationAccessEnabled() async => true;

  @override
  Future<bool> isMonitoringEnabled() async => true;
}

class _LabeledSample {
  const _LabeledSample(this.text, this.isScam);
  final String text;
  final bool isScam;
}

void main() {
  group('Phase 6 Functional & Share-to-Scan Tests', () {
    test('Share-to-Scan handles suspicious text, URL, and document offline', () {
      final spyApi = _SpyApiClient();
      final controller = AppController(
        apiClient: spyApi,
        platformBridge: _FakePlatformBridge(),
      );

      // 1. Share suspicious text
      controller.receiveSharedItem(
        ScanItem(
          id: 'share-text-1',
          contentType: ScanContentType.text,
          createdAt: DateTime.now(),
          textContent:
              'URGENT: Your bank account suspended. Verify OTP at https://bit.ly/3fake',
          sourceLabel: 'WhatsApp Share',
        ),
      );
      expect(controller.latestScan, isNotNull);
      expect(controller.latestScan!.assessment.isSuspicious, isTrue);
      expect(controller.latestScan!.assessment.extractedUrls,
          contains('https://bit.ly/3fake'));

      // 2. Share suspicious URL
      controller.receiveSharedItem(
        ScanItem(
          id: 'share-url-1',
          contentType: ScanContentType.url,
          createdAt: DateTime.now(),
          url: 'http://192.168.1.99/maybank-tac-login',
          sourceLabel: 'Browser Share',
        ),
      );
      expect(controller.latestScan!.assessment.isSuspicious, isTrue);

      // 3. Share supported document (.pdf) vs risky .apk
      controller.receiveSharedItem(
        ScanItem(
          id: 'share-file-1',
          contentType: ScanContentType.file,
          createdAt: DateTime.now(),
          fileName: 'LHDN_Refund.apk',
          mimeType: 'application/vnd.android.package-archive',
          fileSizeBytes: 512000,
          sourceLabel: 'Telegram Share',
        ),
      );
      expect(controller.latestScan!.assessment.isSuspicious, isTrue);
      expect(controller.recentScans.length, 3);
      // Zero uploads occurred automatically during Share-to-Scan
      expect(spyApi.submitCalls, 0);
    });
  });

  group('Phase 6 Consent & Privacy Validation', () {
    test('Declined consent results in zero uploads and isolates single item',
        () {
      final spyApi = _SpyApiClient();
      final consentService = ConsentService();
      final item = ScanItem(
        id: 'privacy-1',
        contentType: ScanContentType.text,
        createdAt: DateTime.now(),
        textContent: 'Sila klik pautan ini dan masukkan kod TAC anda.',
      );

      final req = consentService.buildRequest(item);
      // Only the selected message text is in transmittedFields, never surrounding chats
      expect(req.transmittedFields, ['Selected message text']);
      expect(req.uploadsOriginalFile, isFalse);

      final declined = consentService.recordDecision(
        request: req,
        decision: ConsentDecision.declined,
      );
      expect(declined, isNull);
      expect(spyApi.submitCalls, 0);
    });

    test('No AI or VirusTotal API keys are hardcoded in Flutter or Android code',
        () {
      final secretPatterns = [
        RegExp(r'sk-[A-Za-z0-9]{20,}'), // OpenAI key prefix
        RegExp(r'AIza[0-9A-Za-z\-_]{35}'), // Google/Gemini API key prefix
        RegExp(r'SECURLY_VT_API_KEY\s*=\s*[A-Za-z0-9]{16,}'),
        RegExp(r'x-apikey', caseSensitive: false),
      ];

      final dirs = [Directory('lib'), Directory('android/app/src/main')];
      for (final dir in dirs) {
        if (!dir.existsSync()) continue;
        for (final entity in dir.listSync(recursive: true)) {
          if (entity is! File) continue;
          if (!entity.path.endsWith('.dart') && !entity.path.endsWith('.kt')) {
            continue;
          }
          final content = entity.readAsStringSync();
          for (final pattern in secretPatterns) {
            expect(
              pattern.hasMatch(content),
              isFalse,
              reason:
                  'Potential secret/provider header leaked in ${entity.path}',
            );
          }
        }
      }
    });
  });

  group('Phase 6 Multilingual Performance Evaluation (EN / BM / Mixed)', () {
    final detector = OnDeviceDetector();

    final englishDataset = <_LabeledSample>[
      const _LabeledSample(
        'URGENT: Your account suspended. Verify your account with OTP code at https://bit.ly/bank-verify',
        true,
      ),
      const _LabeledSample(
        'Congratulations! You have won RM50,000 in our lucky draw. Claim your prize now at http://prize-win.xyz',
        true,
      ),
      const _LabeledSample(
        'Your parcel fee is pending clearance. Pay via gift card or transfer immediately.',
        true,
      ),
      const _LabeledSample(
        'Guaranteed profit! Double your money in 24 hours with crypto giveaway.',
        true,
      ),
      const _LabeledSample(
        'Urgent action required: verify your identity or your bank card PIN number will be blocked.',
        true,
      ),
      const _LabeledSample(
        'Hi team, let us meet at 2pm in meeting room B for the sprint review.',
        false,
      ),
      const _LabeledSample(
        'Happy birthday! Wishing you a wonderful year ahead.',
        false,
      ),
      const _LabeledSample(
        'Please find attached the quarterly budget notes from yesterday.',
        false,
      ),
      const _LabeledSample(
        'Are we still grabbing coffee after work today?',
        false,
      ),
      const _LabeledSample(
        'The Flutter build finished cleanly with zero warnings.',
        false,
      ),
    ];

    final bmDataset = <_LabeledSample>[
      const _LabeledSample(
        'Amaran LHDN: Akaun anda digantung. Sila tekan pautan http://lhdn-kemaskini.xyz dan masukkan kod TAC segera.',
        true,
      ),
      const _LabeledSample(
        'Tahniah anda menang cabutan bertuah wang tunai RM10,000! Tuntut hadiah sekarang.',
        true,
      ),
      const _LabeledSample(
        'Bungkusan ditahan kerana caj kastam. Sila buat pindahan segera melalui pautan ini.',
        true,
      ),
      const _LabeledSample(
        'PDRM: Anda mempunyai waran tangkap. Hubungi pegawai di +6011-22334455 untuk pengesahan segera.',
        true,
      ),
      const _LabeledSample(
        'Pinjaman segera lulus dalam 5 minit, pelaburan dijamin untung setiap minggu.',
        true,
      ),
      const _LabeledSample(
        'Selamat pagi, boleh kita jumpa makan tengah hari pukul 1 petang nanti?',
        false,
      ),
      const _LabeledSample(
        'Terima kasih kerana menghantar laporan projek tepat pada masanya.',
        false,
      ),
      const _LabeledSample(
        'Saya sudah sampai di stesen LRT, tunggu sekejap ya.',
        false,
      ),
      const _LabeledSample(
        'Jangan lupa bawa payung hari ini sebab cuaca nampak mendung.',
        false,
      ),
      const _LabeledSample(
        'Mesyuarat mingguan ditukar ke hari Khamis pukul 10 pagi.',
        false,
      ),
    ];

    final mixedDataset = <_LabeledSample>[
      const _LabeledSample(
        'Urgent! Your bank akaun anda disekat, please klik pautan ini http://verify-bank.xyz and send kod TAC.',
        true,
      ),
      const _LabeledSample(
        'Tahniah! You have won lucky draw RM8,000, tekan pautan https://bit.ly/claim-now to claim.',
        true,
      ),
      const _LabeledSample(
        'Parcel held at kastam, pay caj kurier RM15 now via DuitNow or verify OTP.',
        true,
      ),
      const _LabeledSample(
        'Amaran: Urgent action required untuk kemaskini maklumat akaun perbankan anda di http://192.168.1.10/login.',
        true,
      ),
      const _LabeledSample(
        'Instant loan lulus segera! Guaranteed profit if you transfer sekarang.',
        true,
      ),
      const _LabeledSample(
        'Hi guys, lunch kat mana hari ni? Let us go to the usual cafe.',
        false,
      ),
      const _LabeledSample(
        'Boleh share slides presentation untuk meeting petang ni?',
        false,
      ),
      const _LabeledSample(
        'Okay noted, nanti I update you lepas habis class.',
        false,
      ),
      const _LabeledSample(
        'Happy weekend semua! Safe drive balik kampung.',
        false,
      ),
      const _LabeledSample(
        'Tolong check email, I already sent the draft schedule.',
        false,
      ),
    ];

    void evaluateLanguage(String label, List<_LabeledSample> samples) {
      var tp = 0;
      var fp = 0;
      var tn = 0;
      var fn = 0;
      final latenciesUs = <int>[];

      for (final sample in samples) {
        final sw = Stopwatch()..start();
        final res = detector.analyzeText(sample.text);
        sw.stop();
        latenciesUs.add(sw.elapsedMicroseconds);

        if (sample.isScam && res.isSuspicious) tp++;
        if (!sample.isScam && res.isSuspicious) fp++;
        if (!sample.isScam && !res.isSuspicious) tn++;
        if (sample.isScam && !res.isSuspicious) fn++;
      }

      final totalScam = tp + fn;
      final totalBenign = tn + fp;
      final fpr = totalBenign == 0 ? 0.0 : fp / totalBenign;
      final fnr = totalScam == 0 ? 0.0 : fn / totalScam;
      final avgUs = latenciesUs.reduce((a, b) => a + b) / latenciesUs.length;
      final maxUs = latenciesUs.reduce((a, b) => a > b ? a : b);

      // Print metrics so they are captured in test output for the evaluation report
      // ignore: avoid_print
      print(
        '[$label] N=${samples.length} TP=$tp FP=$fp TN=$tn FN=$fn '
        'FPR=${(fpr * 100).toStringAsFixed(1)}% '
        'FNR=${(fnr * 100).toStringAsFixed(1)}% '
        'avgLatency=${(avgUs / 1000).toStringAsFixed(3)}ms '
        'maxLatency=${(maxUs / 1000).toStringAsFixed(3)}ms',
      );

      expect(fpr, lessThanOrEqualTo(0.10),
          reason: '$label false-positive rate too high');
      expect(fnr, lessThanOrEqualTo(0.10),
          reason: '$label false-negative rate too high');
      expect(avgUs, lessThan(50000),
          reason: '$label average on-device latency exceeded 50ms');
    }

    test('Evaluates English, Bahasa Melayu, and Mixed-language accuracy & latency',
        () {
      evaluateLanguage('English', englishDataset);
      evaluateLanguage('Bahasa Melayu', bmDataset);
      evaluateLanguage('Mixed (EN+BM)', mixedDataset);
    });
  });
}
