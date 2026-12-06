import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:securly/domain/models/scan_models.dart';
import 'package:securly/main.dart';
import 'package:securly/services/platform_bridge.dart';
import 'package:securly/state/app_controller.dart';

/// In-memory [PlatformBridge] stand-in for driving the automatic
/// notification-monitoring flow in tests.
class FakePlatformBridge extends PlatformBridge {
  FakePlatformBridge({
    this.notificationAccessEnabled = false,
    this.monitoringEnabled = false,
    this.notificationsEnabled = true,
    this.pendingAlertId,
  });

  bool notificationAccessEnabled;
  bool monitoringEnabled;
  bool notificationsEnabled;
  String? pendingAlertId;

  final StreamController<Map<String, dynamic>> _notifications =
      StreamController<Map<String, dynamic>>.broadcast();

  int permissionRequests = 0;

  void emitNotification(Map<String, dynamic> payload) =>
      _notifications.add(payload);

  @override
  Future<bool> isNotificationAccessEnabled() async =>
      notificationAccessEnabled;

  @override
  Future<void> openNotificationAccessSettings() async {}

  @override
  Future<bool> areNotificationsEnabled() async => notificationsEnabled;

  @override
  Future<bool> requestNotificationPermission() async {
    permissionRequests++;
    return true;
  }

  @override
  Future<String?> consumePendingAlertId() async => pendingAlertId;

  @override
  Future<bool> isMonitoringEnabled() async => monitoringEnabled;

  @override
  Future<void> setMonitoringEnabled(bool enabled) async {
    monitoringEnabled = enabled;
  }

  @override
  Future<void> setMonitoredPackages(List<String> packages) async {}

  @override
  Future<ScanItem?> consumeInitialSharedItem() async => null;

  @override
  Future<ScanItem?> pickFileForScan() async => null;

  @override
  Future<Uint8List?> readFileBytes(String fileUri) async => null;

  @override
  Stream<ScanItem> sharedItemsStream() => const Stream.empty();

  @override
  Stream<Map<String, dynamic>> notificationPreviewsStream() =>
      _notifications.stream;
}

void main() {
  testWidgets(
    'notification preview from a monitored app creates an alert and heads-up warning',
    (WidgetTester tester) async {
      final bridge = FakePlatformBridge(
        notificationAccessEnabled: true,
        monitoringEnabled: true,
      );
      final controller = AppController(platformBridge: bridge);
      await controller.initialize();

      await tester.pumpWidget(SecurlyApp(controller: controller));
      await tester.pumpAndSettle();

      expect(find.text('Turn on automatic protection'), findsNothing);

      bridge.emitNotification({
        'id': '101_1700000000000',
        'packageName': 'com.whatsapp',
        'appLabel': 'WhatsApp',
        'title': 'Bank',
        'bodyPreview':
            'Your account is suspended. Verify your account now: http://bit.ly/abc',
        'postTime': 1700000000000,
      });
      await tester.pumpAndSettle();

      expect(controller.notificationAlerts, hasLength(1));
      final alert = controller.notificationAlerts.first;
      expect(alert.assessment.isSuspicious, isTrue);
      expect(alert.appLabel, 'WhatsApp');

      // The scam heads-up card is now visible on the home screen.
      expect(find.text('Review warning'), findsOneWidget);

      await tester.tap(find.text('Review warning'));
      await tester.pumpAndSettle();
      expect(find.text('Why Securly flagged it'), findsOneWidget);
    },
  );

  testWidgets(
    'protection card appears when monitoring is disabled and hides once fully enabled',
    (WidgetTester tester) async {
      final bridge = FakePlatformBridge();
      final controller = AppController(platformBridge: bridge);
      await controller.initialize();

      await tester.pumpWidget(SecurlyApp(controller: controller));
      await tester.pumpAndSettle();

      expect(find.text('Turn on automatic protection'), findsOneWidget);

      await controller.setMonitoringEnabled(true);
      await tester.pumpAndSettle();

      // Requesting the notification permission happens on first enable.
      expect(bridge.permissionRequests, 1);
      // Notification access is still missing, so the card remains.
      expect(find.text('Turn on automatic protection'), findsOneWidget);

      bridge.notificationAccessEnabled = true;
      await controller.refreshPlatformState();
      await tester.pumpAndSettle();
      expect(find.text('Turn on automatic protection'), findsNothing);
    },
  );

  testWidgets(
    'tapping a warning notification deep-links straight to the warning screen',
    (WidgetTester tester) async {
      final bridge = FakePlatformBridge(
        notificationAccessEnabled: true,
        monitoringEnabled: true,
      );

      final controller = AppController(platformBridge: bridge);
      await controller.initialize();

      // Mount the app first so its listener is attached, then simulate the
      // persisted-alert replay a restarted activity delivers on channel
      // attach, followed by the deep-link ID from the tapped notification.
      await tester.pumpWidget(SecurlyApp(controller: controller));
      await tester.pumpAndSettle();

      bridge.emitNotification({
        'id': '101_1700000000000',
        'packageName': 'com.whatsapp',
        'appLabel': 'WhatsApp',
        'title': 'Bank',
        'bodyPreview': 'Your account is suspended. Verify your account.',
        'postTime': 1700000000000,
      });
      await tester.pumpAndSettle();
      expect(controller.notificationAlerts, hasLength(1));

      // The user tapped the system warning notification: the native side
      // hands over the alert ID and the app routes to the warning detail.
      bridge.pendingAlertId = '101_1700000000000';
      await controller.debugConsumePendingAlertId();

      await tester.pumpAndSettle();
      expect(controller.pendingAlertId, isNull);
      expect(find.text('Why Securly flagged it'), findsOneWidget);
    },
  );
}
