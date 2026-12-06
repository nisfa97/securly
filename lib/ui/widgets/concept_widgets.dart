import 'package:flutter_svg/flutter_svg.dart';
import 'package:material_ui/material_ui.dart';

TextStyle conceptText(
  BuildContext context,
  double size,
  double lineHeight, {
  bool bold = false,
  Color? color,
}) {
  return TextStyle(
    fontFamily: 'DM Sans',
    fontVariations: [
      FontVariation('wght', bold ? 700 : 400),
      const FontVariation('opsz', 14),
    ],
    fontWeight: bold ? FontWeight.w700 : FontWeight.w400,
    fontSize: size,
    height: lineHeight / size,
    color: color ?? Theme.of(context).colorScheme.onSurface,
  );
}

class Swallow extends StatelessWidget {
  const Swallow(this.variant, {super.key});

  final String variant;

  @override
  Widget build(BuildContext context) {
    final width = switch (variant) {
      'home' => 88.0,
      'alert' => 32.0,
      'warning' => 106.0,
      _ => 33.0,
    };
    return SizedBox(
      width: width,
      height: width * 172 / 210,
      child: Padding(
        padding: EdgeInsets.fromLTRB(
          width * .0381,
          width * .09485,
          width * .0381,
          width * .07142,
        ),
        child: SvgPicture.asset('assets/securly/swallow-$variant.svg'),
      ),
    );
  }
}

class ConceptHeader extends StatelessWidget {
  const ConceptHeader({super.key, this.action, this.onAction});

  final String? action;
  final VoidCallback? onAction;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return SizedBox(
      height: 44,
      child: Row(
        children: [
          const Swallow('brand'),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              'Securly',
              style: conceptText(context, 20, 28, bold: true),
            ),
          ),
          if (action != null)
            TextButton(
              onPressed: onAction,
              style: TextButton.styleFrom(
                backgroundColor: colors.surfaceContainer,
                foregroundColor: colors.primary,
                minimumSize: const Size(64, 44),
                tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                padding: const EdgeInsets.symmetric(horizontal: 14),
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(18),
                ),
              ),
              child: Text(
                action!,
                style: conceptText(
                  context,
                  16,
                  24,
                  bold: true,
                  color: colors.primary,
                ),
              ),
            ),
        ],
      ),
    );
  }
}

class ConceptButton extends StatelessWidget {
  const ConceptButton(
    this.label, {
    super.key,
    required this.onPressed,
    this.arrow = false,
  });

  final String label;
  final VoidCallback onPressed;
  final bool arrow;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return SizedBox(
      width: double.infinity,
      child: FilledButton(
        onPressed: onPressed,
        style: FilledButton.styleFrom(
          backgroundColor: colors.primary,
          foregroundColor: colors.onPrimary,
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 16),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(18),
          ),
        ),
        child: arrow
            ? Row(
                children: [
                  Expanded(
                    child: Text(
                      label,
                      style: conceptText(
                        context,
                        18,
                        26,
                        bold: true,
                        color: colors.onPrimary,
                      ),
                    ),
                  ),
                  const Icon(Icons.arrow_forward, size: 24),
                ],
              )
            : Text(
                label,
                style: conceptText(
                  context,
                  16,
                  22,
                  bold: true,
                  color: colors.onPrimary,
                ),
              ),
      ),
    );
  }
}

class ConceptLink extends StatelessWidget {
  const ConceptLink(this.label, {super.key, required this.onPressed});

  final String label;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) {
    final primary = Theme.of(context).colorScheme.primary;
    return TextButton(
      onPressed: onPressed,
      style: TextButton.styleFrom(
        minimumSize: const Size(0, 36),
        padding: EdgeInsets.zero,
        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
      ),
      child: Text(
        label,
        style: conceptText(context, 16, 24, bold: true, color: primary),
      ),
    );
  }
}
