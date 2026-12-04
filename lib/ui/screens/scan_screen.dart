import 'package:material_ui/material_ui.dart';

import '../../domain/models/scan_models.dart';
import '../../state/app_controller.dart';
import '../widgets/consent_sheet.dart';
import '../widgets/preliminary_risk_card.dart';

/// Scan & Share-to-Scan screen: accepts text, URL, or file input,
/// runs immediate offline detection, and gates remote submission behind
/// per-item explicit consent.
class ScanScreen extends StatefulWidget {
  const ScanScreen({
    super.key,
    required this.controller,
    required this.onInvestigationStarted,
    required this.onNavigateToSettings,
  });

  final AppController controller;
  final VoidCallback onInvestigationStarted;
  final VoidCallback onNavigateToSettings;

  @override
  State<ScanScreen> createState() => _ScanScreenState();
}

class _ScanScreenState extends State<ScanScreen> {
  final TextEditingController _inputController = TextEditingController();
  ScanContentType _selectedType = ScanContentType.text;

  @override
  void dispose() {
    _inputController.dispose();
    super.dispose();
  }

  void _runLocalScan() {
    final text = _inputController.text.trim();
    if (text.isEmpty) return;

    final isUrl = _selectedType == ScanContentType.url;
    final item = ScanItem(
      id: DateTime.now().microsecondsSinceEpoch.toString(),
      contentType: _selectedType,
      createdAt: DateTime.now(),
      textContent: isUrl ? null : text,
      url: isUrl ? text : null,
      sourceLabel: 'Manual Quick Scan',
    );

    widget.controller.runPreliminaryScan(item);
  }

  Future<void> _handleConsent(ScanItem item) async {
    final request = widget.controller.buildConsentRequest(item);
    final decision = await ConsentSheet.show(context, request);
    if (decision == null || !mounted) return;

    final approvedItem = widget.controller.recordConsent(
      request: request,
      decision: decision,
    );

    if (approvedItem == null) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Consent declined. Zero data was uploaded.'),
        ),
      );
      return;
    }

    if (!widget.controller.isAuthenticated) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: const Text(
            'Consent recorded. Sign in under Settings to submit to the remote sandbox.',
          ),
          action: SnackBarAction(
            label: 'Settings',
            onPressed: widget.onNavigateToSettings,
          ),
        ),
      );
      return;
    }

    final id = await widget.controller.submitApprovedInvestigation(approvedItem);
    if (!mounted) return;
    if (id != null && id.isNotEmpty) {
      widget.onInvestigationStarted();
    } else {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            widget.controller.investigationError ?? 'Submission failed.',
          ),
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final latest = widget.controller.latestScan;

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        SegmentedButton<ScanContentType>(
          segments: const [
            ButtonSegment(
              value: ScanContentType.text,
              icon: Icon(Icons.message_outlined),
              label: Text('Message'),
            ),
            ButtonSegment(
              value: ScanContentType.url,
              icon: Icon(Icons.link),
              label: Text('URL'),
            ),
          ],
          selected: {_selectedType},
          onSelectionChanged: (selection) {
            setState(() => _selectedType = selection.first);
          },
        ),
        const SizedBox(height: 12),
        TextField(
          controller: _inputController,
          maxLines: _selectedType == ScanContentType.text ? 4 : 1,
          decoration: InputDecoration(
            labelText: _selectedType == ScanContentType.text
                ? 'Paste suspicious message (EN / BM / Mixed)'
                : 'Enter suspicious URL (https://...)',
            hintText: _selectedType == ScanContentType.text
                ? 'e.g. Akaun anda digantung, tekan pautan...'
                : 'https://example.com/verify',
          ),
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: FilledButton.icon(
                onPressed: _runLocalScan,
                icon: const Icon(Icons.bolt),
                label: const Text('Analyze Offline'),
              ),
            ),
            const SizedBox(width: 10),
            OutlinedButton.icon(
              onPressed: () async {
                final entry = await widget.controller.pickAndScanFile();
                if (entry == null && context.mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    const SnackBar(
                      content: Text(
                        'No file selected (or native file picker unavailable on this platform).',
                      ),
                    ),
                  );
                }
              },
              icon: const Icon(Icons.attach_file),
              label: const Text('Pick File'),
            ),
          ],
        ),
        if (widget.controller.isSubmitting) ...[
          const SizedBox(height: 12),
          const LinearProgressIndicator(),
        ],
        if (latest != null) ...[
          const SizedBox(height: 16),
          Text(
            'Latest Item (${latest.item.sourceLabel ?? 'Local'})',
            style: Theme.of(context).textTheme.labelLarge,
          ),
          const SizedBox(height: 6),
          PreliminaryRiskCard(
            item: latest.item,
            assessment: latest.assessment,
            onRequestDeepInvestigation: () => _handleConsent(latest.item),
          ),
        ],
      ],
    );
  }
}
