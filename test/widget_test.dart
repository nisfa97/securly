import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:securly/main.dart';

void main() {
  testWidgets('Home dashboard navigates to Scan and enforces consent decline',
      (WidgetTester tester) async {
    await tester.pumpWidget(const SecurlyApp());
    await tester.pumpAndSettle();

    expect(find.text('On-Device Protection Active'), findsOneWidget);

    await tester.tap(find.text('Quick Scan'));
    await tester.pumpAndSettle();

    await tester.enterText(
      find.byType(TextField),
      'Akaun anda digantung, tekan pautan https://bit.ly/test-scam untuk kod TAC.',
    );
    await tester.tap(find.text('Analyze Offline'));
    await tester.pumpAndSettle();

    expect(find.text('Critical Preliminary Risk'), findsOneWidget);
    final consentButton = find.text('Review Consent for Deep Investigation');
    expect(consentButton, findsOneWidget);

    await tester.ensureVisible(consentButton);
    await tester.pumpAndSettle();
    await tester.tap(consentButton);
    await tester.pumpAndSettle();

    expect(find.text('Per-Item Investigation Consent'), findsOneWidget);
    final declineButton = find.text('Decline (Zero Upload)');
    await tester.ensureVisible(declineButton);
    await tester.pumpAndSettle();
    await tester.tap(declineButton);
    await tester.pumpAndSettle();

    expect(find.text('Consent declined. Zero data was uploaded.'), findsOneWidget);
  });
}
