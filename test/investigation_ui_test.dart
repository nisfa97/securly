import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:securly/domain/models/investigation_models.dart';
import 'package:securly/main.dart';
import 'package:securly/ui/screens/results_screen.dart';

void main() {
  test('parses InvestigationReport JSON with all Phase 3 fields', () {
    final report = InvestigationReport.fromJson({
      'id': 'inv-123',
      'content_type': 'url',
      'status': 'completed',
      'url_status': 'analyzed',
      'file_status': 'not_applicable',
      'ai_status': 'completed',
      'verdict': 'Confirmed threat',
      'risk_level': 'critical',
      'summary': 'Confirmed threat — Phishing URL corroborated by sandbox.',
      'recommended_action': 'Do not open this URL.',
      'investigation_coverage': 'Complete (URL: analyzed)',
      'sandbox_execution_status': 'URL: analyzed',
      'provider_info': {
        'ai_coordinator': 'OpenAI (gpt-4o-mini)',
        'sandbox_provider': 'VirusTotal Private Scanning',
      },
      'evidence': [
        {
          'id': 'ev-1',
          'source': 'url_sandbox',
          'category': 'url_analysis',
          'title': 'URL Sandbox (analyzed)',
          'detail': 'Malicious: 5, Suspicious: 1',
          'severity': 'critical',
          'created_at': '2026-12-05T00:00:00Z',
        },
      ],
      'created_at': '2026-12-05T00:00:00Z',
      'updated_at': '2026-12-05T00:00:05Z',
    });

    expect(report.verdict, InvestigationVerdict.confirmedThreat);
    expect(report.isTerminal, isTrue);
    expect(report.evidence.length, 1);
    expect(report.evidence.first.severity, 'critical');
  });

  testWidgets(
    'ResultsScreen renders verdict, coverage, and supporting evidence',
    (WidgetTester tester) async {
      final report = InvestigationReport(
        investigationId: 'inv-456',
        contentType: 'file',
        status: 'completed',
        urlStatus: 'not_applicable',
        fileStatus: 'encrypted_or_inaccessible',
        aiStatus: 'completed',
        verdict: InvestigationVerdict.couldntVerify,
        riskLevel: 'unknown',
        summary: "Couldn't verify — This ZIP archive is encrypted and its contents could not be inspected.",
        recommendedAction:
            'Treat with caution; verification could not be completed.',
        investigationCoverage:
            'Partial / Incomplete: ZIP archive is encrypted.',
        sandboxExecutionStatus: 'File: encrypted_or_inaccessible',
        evidence: [
          InvestigationEvidenceItem(
            id: 'ev-zip',
            source: 'file_sandbox',
            category: 'file_analysis',
            title: 'File Sandbox (encrypted_or_inaccessible)',
            detail: 'Password-protected ZIP archive.',
            severity: 'info',
            createdAt: DateTime(2026, 12, 5),
          ),
        ],
        createdAt: DateTime(2026, 12, 5),
        updatedAt: DateTime(2026, 12, 5),
      );

      await tester.pumpWidget(MaterialApp(home: ResultsScreen(report: report)));
      await tester.pumpAndSettle();

      // Traffic-light hero shows the friendly verdict + summary.
      expect(find.text("We're not sure"), findsOneWidget);
      expect(find.textContaining('encrypted'), findsOneWidget);
      expect(find.text('What you should do'), findsOneWidget);

      // Evidence surfaces as a plain-language finding row.
      final evidenceFinder = find.text('Password-protected ZIP archive.');
      await tester.scrollUntilVisible(evidenceFinder, 200);
      expect(evidenceFinder, findsOneWidget);

      // Technical chips are gone.
      expect(find.textContaining('Risk:'), findsNothing);
      expect(find.textContaining('Type:'), findsNothing);
    },
  );

  testWidgets('SecurlyApp reaches history directly from Checks', (
    WidgetTester tester,
  ) async {
    await tester.pumpWidget(const SecurlyApp());
    await tester.pumpAndSettle();

    expect(find.text('Home'), findsOneWidget);
    expect(find.text('Checks'), findsOneWidget);
    expect(find.text('Privacy'), findsOneWidget);

    await tester.tap(find.text('Checks'));
    await tester.pumpAndSettle();
    expect(find.text('Quick check'), findsOneWidget);
    await tester.tap(find.text('History'));
    await tester.pumpAndSettle();
    // History is device-scoped now: no sign-in prompt, just the empty state.
    expect(find.text('Sign in'), findsNothing);
    expect(find.byType(TextField), findsOneWidget);
    expect(find.text('Backend API URL'), findsNothing);

    await tester.tap(find.byTooltip('Filter by verdict'));
    await tester.pumpAndSettle();
    await tester.tap(
      find.ancestor(
        of: find.text(InvestigationVerdict.confirmedThreat.label),
        matching: find.byType(CheckedPopupMenuItem<String>),
      ),
    );
    await tester.pumpAndSettle();
    expect(
      find.byTooltip(InvestigationVerdict.confirmedThreat.label),
      findsOneWidget,
    );
  });
}
