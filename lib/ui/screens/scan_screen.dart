import 'package:material_ui/material_ui.dart';

import '../../domain/models/scan_models.dart';
import '../../state/app_controller.dart';
import '../widgets/concept_widgets.dart';
import '../widgets/consent_sheet.dart';
import '../widgets/preliminary_risk_card.dart';

class ScanScreen extends StatefulWidget {
  const ScanScreen({
    super.key,
    required this.controller,
    required this.onResult,
    required this.onHistory,
    required this.onPickFile,
  });

  final AppController controller;
  final VoidCallback onResult, onHistory, onPickFile;

  @override
  State<ScanScreen> createState() => _ScanScreenState();
}

class _ScanScreenState extends State<ScanScreen> {
  static final _whitespace = RegExp(r'\s');
  static final _webScheme = RegExp(r'^https?://', caseSensitive: false);
  static final _domain = RegExp(
    r'^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+)$',
    caseSensitive: false,
  );

  final TextEditingController _inputController = TextEditingController();

  @override
  void dispose() {
    _inputController.dispose();
    super.dispose();
  }

  String? _standaloneLink(String text) {
    if (_whitespace.hasMatch(text)) return null;
    final hasScheme = _webScheme.hasMatch(text);
    final uri = Uri.tryParse(hasScheme ? text : 'https://$text');
    if (uri == null || uri.host.isEmpty) return null;
    if (hasScheme) return text;
    if (uri.authority.contains('@') || !_domain.hasMatch(uri.host)) return null;
    return uri.toString();
  }

  void _runLocalScan() {
    final text = _inputController.text.trim();
    if (text.isEmpty) return;
    final url = _standaloneLink(text);
    final now = DateTime.now();
    widget.controller.runPreliminaryScan(
      ScanItem(
        id: now.microsecondsSinceEpoch.toString(),
        contentType: url == null ? ScanContentType.text : ScanContentType.url,
        createdAt: now,
        textContent: url == null ? text : null,
        url: url,
        sourceLabel: 'Manual Quick Scan',
      ),
    );
    widget.onResult();
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;

    return ListView(
      keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
      padding: const EdgeInsets.fromLTRB(24, 8, 24, 24),
      children: [
        ConceptHeader(action: 'History', onAction: widget.onHistory),
        const SizedBox(height: 24),
        Text('Quick check', style: conceptText(context, 32, 40, bold: true)),
        const SizedBox(height: 8),
        Text(
          'Paste a message or link to check it on your device.',
          style: conceptText(context, 17, 24, color: colors.onSurfaceVariant),
        ),
        const SizedBox(height: 20),
        TextField(
          controller: _inputController,
          minLines: 3,
          maxLines: 6,
          keyboardType: TextInputType.multiline,
          decoration: const InputDecoration(
            labelText: 'Message or link',
            alignLabelWithHint: true,
            hintText: 'Paste or type here',
          ),
        ),
        const SizedBox(height: 12),
        ValueListenableBuilder(
          valueListenable: _inputController,
          builder: (context, input, _) => FilledButton(
            onPressed: input.text.trim().isEmpty ? null : _runLocalScan,
            style: FilledButton.styleFrom(
              minimumSize: const Size(0, 52),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(16),
              ),
            ),
            child: const Text('Check now'),
          ),
        ),
        const SizedBox(height: 8),
        Align(
          alignment: Alignment.centerLeft,
          child: TextButton.icon(
            onPressed: widget.onPickFile,
            icon: const Icon(Icons.attach_file, size: 20),
            label: const Text('Check a file'),
          ),
        ),
      ],
    );
  }
}

class ScanResultScreen extends StatelessWidget {
  const ScanResultScreen({
    super.key,
    required this.controller,
    required this.entry,
    required this.onNewCheck,
    required this.onInvestigationStarted,
  });

  final AppController controller;
  final LocalScanEntry entry;
  final VoidCallback onNewCheck, onInvestigationStarted;

  Future<void> _handleConsent(BuildContext context) async {
    final request = controller.buildConsentRequest(entry.item);
    final decision = await ConsentSheet.show(context, request);
    if (decision == null || !context.mounted) return;

    final approvedItem = controller.recordConsent(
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

    final id = await controller.submitApprovedInvestigation(approvedItem);
    if (!context.mounted) return;
    if (id != null && id.isNotEmpty) {
      onInvestigationStarted();
    } else {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(controller.investigationError ?? 'Submission failed.'),
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final title = switch (entry.item.contentType) {
      ScanContentType.url => 'Link check',
      ScanContentType.file || ScanContentType.image => 'File check',
      _ => 'Message check',
    };
    return ListView(
      padding: const EdgeInsets.fromLTRB(24, 8, 24, 24),
      children: [
        ConceptHeader(action: 'New check', onAction: onNewCheck),
        const SizedBox(height: 24),
        Text(title, style: conceptText(context, 30, 38, bold: true)),
        const SizedBox(height: 8),
        Text(
          entry.item.displayPreview,
          maxLines: 2,
          overflow: TextOverflow.ellipsis,
          style: Theme.of(context).textTheme.bodyMedium,
        ),
        const SizedBox(height: 12),
        if (controller.isSubmitting) const LinearProgressIndicator(),
        PreliminaryRiskCard(
          item: entry.item,
          assessment: entry.assessment,
          onRequestDeepInvestigation: controller.isSubmitting
              ? null
              : () => _handleConsent(context),
        ),
      ],
    );
  }
}
