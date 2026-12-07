import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:securly/domain/models/investigation_models.dart';
import 'package:securly/domain/models/scan_models.dart';
import 'package:securly/main.dart';
import 'package:securly/services/api_client.dart';
import 'package:securly/state/app_controller.dart';

import 'notification_flow_test.dart' show FakePlatformBridge;

/// API client stand-in recording submissions and answering with a verdict.
class FakeApiClient extends SecurlyApiClient {
  FakeApiClient() : super(baseUrl: 'http://test.invalid');

  final List<ScanItem> submitted = <ScanItem>[];
  Completer<InvestigationReport>? firstStatus;
  int statusCalls = 0;

  @override
  Future<String> submitInvestigation({
    required ScanItem item,
    Uint8List? fileBytes,
  }) async {
    submitted.add(item);
    return 'inv-auto-1';
  }

  @override
  Future<InvestigationReport> getInvestigation(String investigationId) async {
    if (++statusCalls == 1 && firstStatus != null) return firstStatus!.future;
    return InvestigationReport(
      investigationId: investigationId,
      contentType: 'url',
      status: 'completed',
      urlStatus: 'provider_unavailable',
      fileStatus: 'not_applicable',
      aiStatus: 'completed',
      verdict: InvestigationVerdict.likelyScam,
      riskLevel: 'high',
      summary: 'AI analysis: credential-harvesting phishing page.',
      recommendedAction: 'Do not open this link.',
      investigationCoverage: 'Complete (URL: analyzed)',
      sandboxExecutionStatus: 'URL: provider_unavailable',
      evidence: const [],
      createdAt: DateTime.now(),
      updatedAt: DateTime.now(),
    );
  }

  @override
  Future<List<InvestigationHistoryItem>> listInvestigations({
    String? query,
    String? verdictFilter,
  }) async => [];

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async =>
      AuthSession(
        accessToken: 'fake-token',
        userId: 'u-1',
        email: email,
      );
}

void main() {
  testWidgets('manual check retries a 429 without submitting again', (
    WidgetTester tester,
  ) async {
    final firstStatus = Completer<InvestigationReport>();
    final api = FakeApiClient()..firstStatus = firstStatus;
    final controller = AppController(apiClient: api);
    addTearDown(controller.dispose);

    final submitted = controller.submitApprovedInvestigation(
      ScanItem(
        id: 'manual-check',
        contentType: ScanContentType.text,
        createdAt: DateTime.now(),
        sourceLabel: 'Quick check',
        textContent: 'Test message',
      ),
    );
    await tester.pump();
    await controller.pollInvestigationOnce('inv-auto-1');
    expect(api.statusCalls, 1);

    firstStatus.completeError(
      ApiException(429, 'Try again', retryAfter: const Duration(seconds: 8)),
    );
    await tester.pump();
    expect(await submitted, 'inv-auto-1');
    expect(controller.investigationError, isNull);
    await tester.pump(const Duration(seconds: 7));
    await controller.pollInvestigationOnce('inv-auto-1');
    expect(api.statusCalls, 1);

    await tester.pump(const Duration(seconds: 1));
    expect(api.statusCalls, 2);
    expect(api.submitted, hasLength(1));
    expect(controller.activeInvestigation?.isTerminal, isTrue);
    await tester.pump(const Duration(seconds: 10));
    expect(api.statusCalls, 2);
  });

  testWidgets(
    'suspicious notification with a link is auto-investigated by the AI without user input',
    (WidgetTester tester) async {
      final bridge = FakePlatformBridge(
        notificationAccessEnabled: true,
        monitoringEnabled: true,
      );
      final firstStatus = Completer<InvestigationReport>();
      final api = FakeApiClient()..firstStatus = firstStatus;
      final controller = AppController(platformBridge: bridge, apiClient: api);
      await controller.initialize();

      await tester.pumpWidget(SecurlyApp(controller: controller));
      await tester.pumpAndSettle();

      bridge.emitNotification({
        'id': 'ai_1',
        'packageName': 'com.whatsapp',
        'appLabel': 'WhatsApp',
        'title': 'Bank',
        'bodyPreview':
            'Your account is suspended. Verify now: http://bit.ly/steal',
        'postTime': 1700000000000,
      });
      await tester.pumpAndSettle();

      // Only the URL was submitted — never the message body.
      expect(api.submitted, hasLength(1));
      expect(api.submitted.first.url, 'http://bit.ly/steal');
      expect(api.submitted.first.textContent, isNull);

      final alert = controller.notificationAlerts.first;
      expect(alert.investigationId, 'inv-auto-1');

      await tester.pump(const Duration(seconds: 4));
      expect(api.statusCalls, 1);
      firstStatus.completeError(ApiException(429, 'Try again'));
      await tester.pump();
      await tester.pump(const Duration(seconds: 4));
      expect(api.statusCalls, 1);
      await tester.pump(const Duration(seconds: 1));
      await tester.pumpAndSettle();
      expect(api.statusCalls, 2);
      expect(api.submitted, hasLength(1));

      final updated = controller.notificationAlerts
          .firstWhere((a) => a.id == 'ai_1');
      expect(updated.aiVerdict, 'Looks like a scam');
      expect(updated.aiSummary, contains('phishing'));
    },
  );

  test('notification without a link is never auto-submitted', () async {
    final bridge = FakePlatformBridge(
      notificationAccessEnabled: true,
      monitoringEnabled: true,
    );
    final api = FakeApiClient();
    final controller = AppController(platformBridge: bridge, apiClient: api);
    await controller.initialize();

    controller.debugHandleNotificationPreview({
      'id': 'ai_2',
      'packageName': 'com.whatsapp',
      'appLabel': 'WhatsApp',
      'title': 'LHDN',
      'bodyPreview': 'Akaun anda digantung. Tekan pautan untuk kod TAC.',
      'postTime': 1700000000001,
    });

    expect(api.submitted, isEmpty); // suspicious but no URL to check
  });
}
