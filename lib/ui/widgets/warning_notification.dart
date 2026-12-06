import 'package:material_ui/material_ui.dart';

import 'concept_widgets.dart';
import 'severity.dart';

/// Animated heads-up warning card: slides/fades in when it appears and
/// cross-fades its content when the AI verdict swaps the headline.
class WarningNotification extends StatefulWidget {
  const WarningNotification({
    super.key,
    required this.label,
    required this.title,
    required this.description,
    required this.action,
    required this.onAction,
    this.severity,
    this.verdictLabel,
  });

  final String label, title, description, action;
  final VoidCallback? onAction;

  /// Traffic-light color for this warning; null keeps the neutral look.
  final Severity? severity;

  /// Short verdict word (e.g. "Looks like a scam") used as the card's
  /// prominent verdict line when the AI result is in.
  final String? verdictLabel;

  @override
  State<WarningNotification> createState() => _WarningNotificationState();
}

class _WarningNotificationState extends State<WarningNotification>
    with SingleTickerProviderStateMixin {
  late final AnimationController _controller;
  late final Animation<double> _entrance;
  late final Animation<double> _fade;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 900),
    );
    _entrance = CurvedAnimation(
      parent: _controller,
      curve: Curves.easeOutCubic,
    );
    _fade = CurvedAnimation(
      parent: _controller,
      curve: const Interval(0.3, 1.0, curve: Curves.easeOut),
    );
    _controller.forward();
  }

  @override
  void didUpdateWidget(WarningNotification oldWidget) {
    super.didUpdateWidget(oldWidget);
    // Content swap (offline -> AI verdict): run a quick refresh pulse.
    if (oldWidget.verdictLabel != widget.verdictLabel ||
        oldWidget.severity != widget.severity) {
      _controller.forward(from: 0.35);
    }
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final sev = widget.severity;
    final cardBg = sev?.background(colors) ?? colors.surfaceContainerLowest;
    final cardFg = sev?.foreground(colors) ?? colors.onSurface;
    return FadeTransition(
      opacity: _fade,
      child: SlideTransition(
        position: Tween<Offset>(
          begin: const Offset(0, -0.25),
          end: Offset.zero,
        ).animate(_entrance),
        child: AnimatedScale(
          scale: Tween<double>(begin: 0.94, end: 1).evaluate(_entrance),
          duration: Duration.zero,
          child: Material(
            color: cardBg,
            borderRadius: BorderRadius.circular(26),
            elevation: 3,
            shadowColor: const Color(0x241F1A40),
            child: Padding(
              padding: const EdgeInsets.fromLTRB(16, 14, 16, 16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Expanded(
                        child: _VerdictText(
                          text: (widget.verdictLabel ?? _headline).trim(),
                          style: conceptText(
                            context,
                            17,
                            21,
                            bold: true,
                            color: cardFg,
                          ),
                        ),
                      ),
                      if (sev != null) ...[
                        const SizedBox(width: 8),
                        Icon(sev.icon, size: 30, color: cardFg),
                      ],
                    ],
                  ),
                  const SizedBox(height: 8),
                  Text(
                    widget.title,
                    style: conceptText(
                      context,
                      26,
                      32,
                      bold: true,
                      color: cardFg,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    widget.description,
                    style: conceptText(context, 18, 24, color: cardFg),
                  ),
                  const SizedBox(height: 14),
                  SizedBox(
                    width: double.infinity,
                    child: TextButton(
                      onPressed: widget.onAction,
                      style: TextButton.styleFrom(
                        backgroundColor: sev != null
                            ? colors.surfaceContainerLowest
                            : colors.primaryContainer,
                        disabledBackgroundColor: colors.surfaceContainer,
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(15),
                        ),
                        alignment: Alignment.centerLeft,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 14,
                          vertical: 10,
                        ),
                      ),
                      child: Text(
                        widget.action,
                        style: conceptText(
                          context,
                          17,
                          22,
                          bold: true,
                          color: widget.onAction == null
                              ? colors.onSurfaceVariant
                              : (sev != null
                                  ? sev.foreground(colors)
                                  : colors.primary),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  /// Compact headline while no AI verdict exists yet: the severity level,
  /// never the long summary.
  String get _headline => switch (widget.severity) {
        Severity.danger => 'Suspicious message',
        Severity.caution => 'Not sure yet',
        Severity.safe => 'Looks safe',
        null => widget.label,
      };
}

/// Cross-fades between verdict lines as the AI result swaps the headline.
class _VerdictText extends StatelessWidget {
  const _VerdictText({required this.text, required this.style});

  final String text;
  final TextStyle style;

  @override
  Widget build(BuildContext context) {
    return AnimatedSwitcher(
      duration: const Duration(milliseconds: 400),
      switchInCurve: Curves.easeOut,
      switchOutCurve: Curves.easeIn,
      child: Text(
        text,
        key: ValueKey(text),
        maxLines: 2,
        overflow: TextOverflow.ellipsis,
        style: style,
      ),
    );
  }
}
