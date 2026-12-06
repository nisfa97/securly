import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../widgets/concept_widgets.dart';
import '../widgets/warning_notification.dart';

enum _Phase { detected, checking, reviewing, complete }

class NotificationPreviewScreen extends StatefulWidget {
  const NotificationPreviewScreen({
    super.key,
    required this.onBack,
    required this.onReview,
  });

  final VoidCallback onBack, onReview;

  @override
  State<NotificationPreviewScreen> createState() =>
      _NotificationPreviewScreenState();
}

class _NotificationPreviewScreenState extends State<NotificationPreviewScreen> {
  _Phase _phase = _Phase.detected;
  Timer? _timer;

  void _start() {
    setState(() => _phase = _Phase.checking);
    _timer = Timer.periodic(const Duration(milliseconds: 1800), (timer) {
      final next = _phase == _Phase.checking
          ? _Phase.reviewing
          : _Phase.complete;
      setState(() => _phase = next);
      if (next == _Phase.complete) timer.cancel();
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final complete = _phase == _Phase.complete;
    final detected = _phase == _Phase.detected;
    final checking = _phase == _Phase.checking;

    return ListView(
      padding: const EdgeInsets.fromLTRB(24, 8, 24, 24),
      children: [
        ConceptHeader(action: 'Back', onAction: widget.onBack),
        const SizedBox(height: 20),
        Text(
          'Notification demo',
          style: conceptText(context, 30, 38, bold: true),
        ),
        const SizedBox(height: 6),
        Text(
          'Follow a sample bank scam from the first alert to the final warning.',
          style: conceptText(context, 16, 23, color: colors.onSurfaceVariant),
        ),
        const SizedBox(height: 18),
        WarningNotification(
          label: 'Simulation',
          title: complete ? 'Avoid this link' : 'Keep your code private',
          description: complete
              ? 'The sample link imitates a bank sign-in page.'
              : 'A text asks for your bank code to claim a refund.',
          action: complete
              ? 'Review warning →'
              : detected
              ? 'Run sample check →'
              : 'Checking the sample…',
          onAction: complete
              ? widget.onReview
              : detected
              ? _start
              : null,
        ),
        const SizedBox(height: 22),
        Text('Agent checks', style: conceptText(context, 20, 28, bold: true)),
        const SizedBox(height: 10),
        Material(
          color: colors.surfaceContainer,
          borderRadius: BorderRadius.circular(20),
          child: Column(
            children: [
              _AgentCheck(
                icon: Icons.chat_bubble_outline,
                name: 'Message agent',
                status: detected
                    ? 'Ready'
                    : checking
                    ? 'Checking'
                    : 'Done',
                finding: detected || checking
                    ? 'Checks the request and wording'
                    : 'Refund bait asks for a bank code',
              ),
              const Divider(height: 1, indent: 16, endIndent: 16),
              _AgentCheck(
                icon: Icons.link,
                name: 'Link agent',
                status: detected
                    ? 'Ready'
                    : checking
                    ? 'Checking'
                    : 'Done',
                finding: detected || checking
                    ? 'Checks the sample destination'
                    : 'Imitation bank sign-in page',
              ),
              const Divider(height: 1, indent: 16, endIndent: 16),
              _AgentCheck(
                icon: Icons.shield_outlined,
                name: 'Verdict agent',
                status: complete
                    ? 'Done'
                    : _phase == _Phase.reviewing
                    ? 'Reviewing'
                    : 'Waiting',
                finding: complete
                    ? 'Likely scam · avoid the link'
                    : 'Combines the message and link findings',
              ),
            ],
          ),
        ),
        const SizedBox(height: 10),
        Text(
          'Sample data stays on this device.',
          style: conceptText(context, 14, 20, color: colors.onSurfaceVariant),
        ),
        if (complete)
          Align(
            alignment: Alignment.centerLeft,
            child: ConceptLink(
              'Replay demo',
              onPressed: () => setState(() => _phase = _Phase.detected),
            ),
          ),
      ],
    );
  }
}

class _AgentCheck extends StatelessWidget {
  const _AgentCheck({
    required this.icon,
    required this.name,
    required this.status,
    required this.finding,
  });

  final IconData icon;
  final String name, status, finding;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: Icon(icon, size: 20, color: colors.primary),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(
                      child: Text(
                        name,
                        style: conceptText(context, 16, 22, bold: true),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Text(
                      status,
                      style: conceptText(
                        context,
                        13,
                        22,
                        bold: true,
                        color: colors.primary,
                      ),
                    ),
                  ],
                ),
                Text(
                  finding,
                  style: conceptText(
                    context,
                    14,
                    20,
                    color: colors.onSurfaceVariant,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
