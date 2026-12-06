import 'package:material_ui/material_ui.dart';

import '../../state/app_controller.dart';
import '../widgets/concept_widgets.dart';
import '../widgets/severity.dart';
import '../widgets/warning_notification.dart';

/// State of the automatic notification-monitoring pipeline, used to decide
/// whether the home screen shows the "turn on protection" guidance card.
class ProtectionStatus {
  const ProtectionStatus({
    required this.monitoringEnabled,
    required this.notificationAccessGranted,
    required this.notificationsEnabled,
  });

  final bool monitoringEnabled;
  final bool notificationAccessGranted;
  final bool notificationsEnabled;

  bool get fullyEnabled =>
      monitoringEnabled && notificationAccessGranted && notificationsEnabled;

  String get guidance {
    if (!notificationAccessGranted) {
      return 'Allow notification access so Securly can watch message alerts.';
    }
    if (!monitoringEnabled) {
      return 'Turn on message warnings to get automatic scam alerts.';
    }
    return 'Allow notifications so Securly can show you scam warnings.';
  }
}

class SafetyWarning {
  const SafetyWarning({
    required this.title,
    required this.description,
    required this.action,
    this.entry,
    this.alertId,
    this.observedAt,
    this.example = false,
    this.aiVerdict,
    this.aiSummary,
    this.aiPending = false,
    this.agentFindings = const [],
    this.severity,
  });

  final String title;
  final String description;
  final String action;
  final LocalScanEntry? entry;
  final String? alertId;
  final DateTime? observedAt;
  final bool example;

  /// AI verdict for an automatically investigated link (optional).
  final String? aiVerdict;
  final String? aiSummary;
  final bool aiPending;

  /// Per-agent plain-language findings from the backend swarm.
  final List<(String, String)> agentFindings;

  /// Traffic-light severity for this warning.
  final Severity? severity;

  static const bankExample = SafetyWarning(
    title: 'Fake bank link',
    description: 'It leads to a fake bank sign-in page.',
    action: 'Do not share your bank code.',
    example: true,
  );
}

/// Home screen with fluid entrance animations for the warning list.
class HomeScreen extends StatefulWidget {
  const HomeScreen({
    super.key,
    required this.warnings,
    required this.onHelp,
    required this.onSettings,
    required this.onFile,
    required this.onWarning,
    required this.onPreview,
    this.headsUp,
    this.protection,
  });

  final List<SafetyWarning> warnings;
  final VoidCallback onHelp;
  final VoidCallback onSettings;
  final VoidCallback onFile;
  final ValueChanged<SafetyWarning> onWarning;
  final VoidCallback onPreview;
  final SafetyWarning? headsUp;

  /// Guidance card state: show when automatic protection isn't fully on.
  final ProtectionStatus? protection;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  @override
  void initState() {
    super.initState();
    // Staggered fade for list rows starts as each row builds.
    Future.microtask(() => setState(() {}));
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final alert = widget.headsUp;
    final status = widget.protection;
    final warnings = widget.warnings;
    return ListView(
      padding: const EdgeInsets.fromLTRB(24, 8, 24, 24),
      children: [
        ConceptHeader(action: 'Help', onAction: widget.onHelp),
        if (alert != null) ...[
          const SizedBox(height: 12),
          WarningNotification(
            label: 'now',
            title: alert.title,
            description: alert.description,
            verdictLabel: alert.aiVerdict,
            action: 'Review warning',
            onAction: () => widget.onWarning(alert),
            severity: alert.severity,
          ),
        ],
        const SizedBox(height: 24),
        Text('Your safety', style: conceptText(context, 32, 40, bold: true)),
        const SizedBox(height: 16),
        if (status != null && !status.fullyEnabled) ...[
          _ProtectionCard(status: status),
          const SizedBox(height: 16),
        ],
        DecoratedBox(
          decoration: BoxDecoration(
            color: colors.primaryContainer,
            borderRadius: BorderRadius.circular(24),
          ),
          child: Padding(
            padding: const EdgeInsets.fromLTRB(20, 20, 16, 20),
            child: Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'Checks are on',
                        style: conceptText(context, 22, 28, bold: true),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        'Messages and links',
                        style: conceptText(
                          context,
                          16,
                          24,
                          color: colors.onSurfaceVariant,
                        ),
                      ),
                      const SizedBox(height: 6),
                      ConceptLink(
                        'Protection settings →',
                        onPressed: widget.onSettings,
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                const Swallow('home'),
              ],
            ),
          ),
        ),
        const SizedBox(height: 24),
        Text(
          'Not sure about a file?',
          style: conceptText(context, 20, 28, bold: true),
        ),
        const SizedBox(height: 12),
        ConceptButton('Check a file', onPressed: widget.onFile, arrow: true),
        const SizedBox(height: 12),
        Text(
          'Share the file with Securly to check it.',
          style: conceptText(context, 16, 24, color: colors.onSurfaceVariant),
        ),
        const SizedBox(height: 24),
        Text(
          'Recent warnings',
          style: conceptText(context, 20, 28, bold: true),
        ),
        const SizedBox(height: 12),
        Material(
          color: colors.surfaceContainer,
          borderRadius: BorderRadius.circular(20),
          clipBehavior: Clip.antiAlias,
          child: warnings.isEmpty
              ? Padding(
                  padding: const EdgeInsets.all(16),
                  child: Text(
                    'No warnings yet.',
                    style: conceptText(
                      context,
                      16,
                      22,
                      color: colors.onSurfaceVariant,
                    ),
                  ),
                )
              : Column(
                  children: [
                    for (final (index, warning) in warnings.indexed) ...[
                      if (index > 0) const Divider(height: 1),
                      _StaggeredRow(
                        index: index,
                        child: InkWell(
                          onTap: () => widget.onWarning(warning),
                          child: Container(
                            decoration: BoxDecoration(
                              border: Border(
                                left: BorderSide(
                                  color:
                                      warning.severity?.background(colors) ??
                                      colors.outlineVariant,
                                  width: 6,
                                ),
                              ),
                            ),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 14,
                              vertical: 14,
                            ),
                            child: Row(
                              children: [
                                Icon(
                                  warning.severity?.icon ??
                                      Icons.warning_amber_rounded,
                                  size: 20,
                                  color:
                                      warning.severity?.foreground(colors) ??
                                      colors.onSurfaceVariant,
                                ),
                                const SizedBox(width: 10),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        warning.title,
                                        style: conceptText(
                                          context,
                                          18,
                                          26,
                                          bold: true,
                                        ),
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                      ),
                                      const SizedBox(height: 4),
                                      Text(
                                        warning.action,
                                        style: conceptText(
                                          context,
                                          16,
                                          22,
                                          color: colors.onSurfaceVariant,
                                        ),
                                        maxLines: 2,
                                        overflow: TextOverflow.ellipsis,
                                      ),
                                    ],
                                  ),
                                ),
                                const SizedBox(width: 8),
                                Icon(
                                  Icons.chevron_right,
                                  size: 20,
                                  color: colors.primary,
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ],
                  ],
                ),
        ),
        const SizedBox(height: 12),
        Align(
          alignment: Alignment.centerLeft,
          child: ConceptLink(
            'Preview a notification →',
            onPressed: widget.onPreview,
          ),
        ),
      ],
    );
  }
}

class _ProtectionCard extends StatelessWidget {
  const _ProtectionCard({required this.status});

  final ProtectionStatus status;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Material(
      color: colors.surfaceContainer,
      borderRadius: BorderRadius.circular(20),
      clipBehavior: Clip.antiAlias,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Row(
          children: [
            Icon(Icons.shield_outlined, size: 22, color: colors.primary),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Turn on automatic protection',
                    style: conceptText(context, 18, 26, bold: true),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    status.guidance,
                    style: conceptText(
                      context,
                      16,
                      22,
                      color: colors.onSurfaceVariant,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Fade-slides a list row in with a small delay per index, giving the
/// recent-warnings list a fluid staggered entrance.
class _StaggeredRow extends StatefulWidget {
  const _StaggeredRow({required this.index, required this.child});

  final int index;
  final Widget child;

  @override
  State<_StaggeredRow> createState() => _StaggeredRowState();
}

class _StaggeredRowState extends State<_StaggeredRow>
    with SingleTickerProviderStateMixin {
  late final AnimationController _controller;
  late final Animation<double> _animation;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 400),
    );
    _animation = CurvedAnimation(parent: _controller, curve: Curves.easeOut);
    Future.delayed(Duration(milliseconds: 60 * widget.index.clamp(0, 6)), () {
      if (mounted) _controller.forward();
    });
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return FadeTransition(
      opacity: _animation,
      child: SlideTransition(
        position: Tween<Offset>(
          begin: const Offset(0.05, 0),
          end: Offset.zero,
        ).animate(_animation),
        child: widget.child,
      ),
    );
  }
}
