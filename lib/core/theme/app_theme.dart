import 'package:material_ui/material_ui.dart';

/// Material Design 3 light and dark themes for Securly.
class AppTheme {
  AppTheme._();

  static const Color _seedColor = Color(0xFF4B3994);

  static ThemeData light() {
    final colorScheme =
        ColorScheme.fromSeed(
          seedColor: _seedColor,
          brightness: Brightness.light,
        ).copyWith(
          primary: _seedColor,
          surface: const Color(0xFFFCFBFF),
          onSurface: const Color(0xFF26243E),
          onSurfaceVariant: const Color(0xFF58566D),
          primaryContainer: const Color(0xFFEAE5FF),
          onPrimaryContainer: const Color(0xFF26243E),
          surfaceContainer: const Color(0xFFF4F1FA),
          outlineVariant: const Color(0xFFDEDDE8),
          surfaceContainerLowest: const Color(0xFFFFFFFF),
        );
    return _baseTheme(colorScheme);
  }

  static ThemeData dark() {
    final colorScheme = ColorScheme.fromSeed(
      seedColor: _seedColor,
      brightness: Brightness.dark,
    );
    return _baseTheme(colorScheme);
  }

  static ThemeData _baseTheme(ColorScheme colorScheme) {
    return ThemeData(
      useMaterial3: true,
      fontFamily: 'DM Sans',
      colorScheme: colorScheme,
      appBarTheme: AppBarTheme(
        centerTitle: false,
        backgroundColor: colorScheme.surface,
        foregroundColor: colorScheme.onSurface,
        elevation: 0,
      ),
      cardTheme: CardThemeData(
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: BorderSide(
            color: colorScheme.outlineVariant.withValues(alpha: 0.6),
          ),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
        filled: true,
      ),
    );
  }
}
