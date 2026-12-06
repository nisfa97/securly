import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:securly/domain/models/scan_models.dart';
import 'package:securly/main.dart';
import 'package:securly/services/platform_bridge.dart';
import 'package:securly/state/app_controller.dart';

void main() {
  testWidgets('notification preview updates the alert as agents finish', (
    tester,
  ) async {
    await tester.pumpWidget(const SecurlyApp());
    await tester.pumpAndSettle();

    final preview = find.text('Preview a notification →');
    await tester.scrollUntilVisible(preview.hitTestable(), 150);
    await tester.tap(preview);
    await tester.pumpAndSettle();
    expect(find.text('Keep your code private'), findsOneWidget);

    await tester.tap(find.text('Run sample check →'));
    await tester.pump();
    expect(find.text('Checking'), findsNWidgets(2));
    await tester.pump(const Duration(milliseconds: 1800));
    expect(find.text('Reviewing'), findsOneWidget);
    await tester.pump(const Duration(milliseconds: 1800));
    expect(find.text('Avoid this link'), findsOneWidget);
    expect(find.text('Done'), findsNWidgets(3));

    await tester.tap(find.text('Review warning →'));
    await tester.pumpAndSettle();
    expect(find.text('Why it’s a scam'), findsOneWidget);
  });

  testWidgets('Checks opens the form directly and enforces consent decline', (
    WidgetTester tester,
  ) async {
    await tester.pumpWidget(const SecurlyApp());
    await tester.pumpAndSettle();

    expect(find.text('Your safety'), findsOneWidget);

    await tester.tap(find.text('Checks'));
    await tester.pumpAndSettle();

    expect(find.byType(TextField), findsOneWidget);
    expect(
      tester.widget<FilledButton>(find.byType(FilledButton)).onPressed,
      isNull,
    );

    await tester.enterText(
      find.byType(TextField),
      'Akaun anda digantung, tekan pautan https://bit.ly/test-scam untuk kod TAC.',
    );
    await tester.pump();
    await tester.tap(find.text('Check now'));
    await tester.pumpAndSettle();

    expect(find.text('Critical Preliminary Risk'), findsOneWidget);
    expect(find.text('Message check'), findsOneWidget);
    final consentButton = find.text('Review what to share');
    expect(consentButton, findsOneWidget);

    await tester.ensureVisible(consentButton);
    await tester.pumpAndSettle();
    await tester.tap(consentButton);
    await tester.pumpAndSettle();

    expect(find.text('Allow a deeper check?'), findsOneWidget);
    final declineButton = find.text('Decline (Zero Upload)');
    await tester.ensureVisible(declineButton);
    await tester.pumpAndSettle();
    await tester.tap(declineButton);
    await tester.pumpAndSettle();

    expect(
      find.text('Consent declined. Zero data was uploaded.'),
      findsOneWidget,
    );
  });

  testWidgets('Checks recognizes a pasted link and can pick a file', (
    tester,
  ) async {
    final controller = AppController(platformBridge: _FilePickerBridge());
    addTearDown(controller.dispose);
    tester.view
      ..physicalSize = const Size(360, 760)
      ..devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    tester.binding.platformDispatcher.accessibilityFeaturesTestValue =
        const FakeAccessibilityFeatures(disableAnimations: true);
    addTearDown(
      tester.binding.platformDispatcher.clearAccessibilityFeaturesTestValue,
    );

    await tester.pumpWidget(SecurlyApp(controller: controller));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Checks'));
    await tester.pump();
    expect(find.text('Your safety'), findsNothing);

    await tester.enterText(find.byType(TextField), 'example.com/verify');
    await tester.pump();
    await tester.tap(find.text('Check now'));
    await tester.pumpAndSettle();
    expect(find.text('Link check'), findsOneWidget);
    expect(controller.latestScan?.item.url, 'https://example.com/verify');
    expect(controller.latestScan?.item.textContent, isNull);
    expect(controller.consentHistory, isEmpty);

    await tester.tap(find.text('New check'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Check a file'));
    await tester.pumpAndSettle();
    expect(find.text('File check'), findsOneWidget);
    expect(controller.latestScan?.item.fileName, 'sample.pdf');
    expect(controller.consentHistory, isEmpty);

    await tester.tap(find.text('New check'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('History'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Latest offline result'));
    await tester.pumpAndSettle();
    expect(find.text('File check'), findsOneWidget);

    await tester.pumpWidget(const SizedBox.shrink());
  });
}

class _FilePickerBridge extends PlatformBridge {
  @override
  Future<ScanItem> pickFileForScan() async => ScanItem(
    id: 'test-file',
    contentType: ScanContentType.file,
    createdAt: DateTime(2026),
    fileName: 'sample.pdf',
  );
}
