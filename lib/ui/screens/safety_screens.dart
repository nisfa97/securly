import 'package:material_ui/material_ui.dart';

import '../../state/app_controller.dart';
import '../widgets/concept_widgets.dart';
import '../widgets/severity.dart';
import 'home_screen.dart';

enum SafetyPage { privacy, help, file }

class SafetyInfoScreen extends StatelessWidget {
  const SafetyInfoScreen({
    super.key,
    required this.page,
    required this.controller,
    required this.onBack,
    required this.onHelp,
    required this.onSettings,
    required this.onPickFile,
    required this.onPreview,
  });

  final SafetyPage page;
  final AppController controller;
  final VoidCallback onBack, onHelp, onSettings, onPickFile, onPreview;

  @override
  Widget build(BuildContext context) {
    final isGuide = page == SafetyPage.help || page == SafetyPage.file;
    final heading = switch (page) {
      SafetyPage.privacy => 'Scan privacy',
      SafetyPage.help => 'How Securly works',
      SafetyPage.file => 'Check a file',
    };
    final colors = Theme.of(context).colorScheme;
    final description = switch (page) {
      SafetyPage.help => 'Quick answers about the alerts you see.',
      SafetyPage.file =>
        'Choose a file from your phone or share one from a conversation.',
      SafetyPage.privacy => null,
    };
    return ListView(
      padding: const EdgeInsets.fromLTRB(24, 8, 24, 24),
      children: [
        ConceptHeader(
          action: page == SafetyPage.file ? 'Help' : 'Back',
          onAction: page == SafetyPage.file ? onHelp : onBack,
        ),
        SizedBox(height: isGuide ? 28 : 16),
        Text(
          heading,
          style: conceptText(
            context,
            30,
            38,
            bold: true,
            color: page == SafetyPage.privacy ? colors.primary : null,
          ),
        ),
        if (description != null) ...[
          SizedBox(height: isGuide ? 16 : 12),
          Text(
            description,
            style: conceptText(
              context,
              isGuide ? 17 : 18,
              23,
              color: colors.onSurfaceVariant,
            ),
          ),
        ],
        SizedBox(height: isGuide ? 36 : 24),
        ...switch (page) {
          SafetyPage.privacy => _privacy(),
          SafetyPage.help => [
            const _Info(
              'Can Securly reply for me?',
              'You read and reply in your messaging app. Securly checks visible notifications.',
              card: true,
            ),
            const _Info(
              'When does a warning appear?',
              'Your phone can warn you when a message preview looks suspicious.',
              card: true,
            ),
            const _Info(
              'Where do files run?',
              'Eligible files go to the configured sandbox after you approve the check.',
              card: true,
            ),
            const SizedBox(height: 24),
            ConceptButton('Preview a notification', onPressed: onPreview),
          ],
          SafetyPage.file => [
            const _Info(
              'From a chat',
              'Select the attachment, tap Share, then choose Securly.',
              card: true,
            ),
            const _Info(
              'Only have a filename?',
              'Ask for the file itself. A filename alone cannot show what is inside.',
              card: true,
            ),
            const SizedBox(height: 24),
            ConceptButton('Choose a file', onPressed: onPickFile),
          ],
        },
      ],
    );
  }

  List<Widget> _privacy() => [
    const _Info(
      'On this phone',
      'Message previews and preliminary checks stay on your phone.',
    ),
    const _Info(
      'Link and file checks',
      'Review the selected link or file before allowing a remote check. Private scanning depends on the server configuration.',
    ),
    const _Info(
      'AI explanation',
      'For an approved investigation, the AI provider may receive the selected text and scan findings.',
    ),
    _Info(
      'How long data is kept',
      'Your investigation history is set to expire after ${controller.retentionDays} days.',
    ),
    ConceptLink('Account & settings →', onPressed: onSettings),
  ];
}

class _Info extends StatelessWidget {
  const _Info(this.title, this.body, {this.card = false});

  final String title, body;
  final bool card;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Container(
      margin: EdgeInsets.only(bottom: card ? 14 : 30),
      padding: card ? const EdgeInsets.all(16) : EdgeInsets.zero,
      decoration: card
          ? BoxDecoration(
              color: colors.surfaceContainer,
              borderRadius: BorderRadius.circular(20),
            )
          : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            title,
            style: conceptText(
              context,
              20,
              26,
              bold: true,
              color: card ? null : colors.primary,
            ),
          ),
          const SizedBox(height: 8),
          Text(
            body,
            style: conceptText(
              context,
              card ? 19 : 20,
              26,
              color: colors.onSurfaceVariant,
            ),
          ),
        ],
      ),
    );
  }
}

class SafetyWarningScreen extends StatelessWidget {
  const SafetyWarningScreen({
    super.key,
    required this.warning,
    required this.onDone,
    required this.onSettings,
    required this.onScan,
  });

  final SafetyWarning warning;
  final VoidCallback onDone, onSettings;
  final VoidCallback? onScan;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final bankExample = warning == SafetyWarning.bankExample;
    final sev = warning.severity;
    return ListView(
      padding: const EdgeInsets.fromLTRB(24, 8, 24, 24),
      children: [
        const ConceptHeader(),
        const SizedBox(height: 12),
        Container(
          padding: const EdgeInsets.all(18),
          decoration: BoxDecoration(
            color: sev?.background(colors) ?? colors.primaryContainer,
            borderRadius: BorderRadius.circular(28),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              DecoratedBox(
                decoration: BoxDecoration(
                  color: sev != null
                      ? colors.surfaceContainerLowest
                      : const Color(0xFFFFDDC6),
                  borderRadius: BorderRadius.circular(18),
                ),
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 6,
                  ),
                  child: Text(
                    warning.example ? 'Example warning' : 'Safety warning',
                    style: conceptText(
                      context,
                      16,
                      20,
                      bold: true,
                      color: sev != null
                          ? sev.foreground(colors)
                          : const Color(0xFF733810),
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 12),
              Row(
                children: [
                  Expanded(
                    child: Text(
                      bankExample ? 'Keep your code private.' : warning.title,
                      style: conceptText(
                        context,
                        30,
                        38,
                        bold: true,
                        color: sev?.foreground(colors),
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  const Swallow('warning'),
                ],
              ),
              const SizedBox(height: 12),
              Text(
                bankExample
                    ? 'Check refunds in your bank app.'
                    : warning.action,
                style: conceptText(
                  context,
                  17,
                  24,
                  color: sev?.foreground(colors) ?? colors.primary,
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 24),
        Text(
          bankExample ? 'Why it’s a scam' : 'Why Securly flagged it',
          style: conceptText(context, 24, 32, bold: true),
        ),
        const SizedBox(height: 12),
        _Info(
          bankExample ? 'The message' : 'What we found',
          bankExample
              ? 'It asks for your bank code to claim a refund.'
              : warning.description,
        ),
        if (!bankExample && warning.aiVerdict != null) ...[
          const Divider(height: 1),
          const SizedBox(height: 16),
          _Info('AI check', '${warning.aiVerdict}. ${warning.aiSummary ?? ''}'),
        ],
        if (!bankExample && warning.agentFindings.isNotEmpty) ...[
          const SizedBox(height: 16),
          Text(
            'How we checked this',
            style: conceptText(context, 20, 28, bold: true),
          ),
          const SizedBox(height: 8),
          for (final (name, finding) in warning.agentFindings)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(
                    Icons.check_circle_outline,
                    size: 22,
                    color: Theme.of(context).colorScheme.primary,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      '$name: $finding',
                      style: conceptText(
                        context,
                        18,
                        25,
                        color: Theme.of(context).colorScheme.onSurfaceVariant,
                      ),
                    ),
                  ),
                ],
              ),
            ),
        ],
        if (bankExample) ...[
          const Divider(height: 1),
          const SizedBox(height: 16),
          const _Info(
            'Fake bank website',
            'The link opens a fake sign-in page that steals login details.',
          ),
        ],
        ConceptButton(
          onScan == null ? 'Got it' : 'Open check',
          onPressed: onScan ?? onDone,
        ),
        Center(child: ConceptLink('Safety settings', onPressed: onSettings)),
      ],
    );
  }
}
