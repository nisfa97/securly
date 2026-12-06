import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'core/theme/app_theme.dart';
import 'domain/models/consent_models.dart';
import 'domain/models/scan_models.dart';
import 'domain/models/investigation_models.dart';
import 'state/app_controller.dart';
import 'ui/screens/history_screen.dart';
import 'ui/screens/home_screen.dart';
import 'ui/screens/investigation_screen.dart';
import 'ui/screens/notification_preview_screen.dart';
import 'ui/screens/safety_screens.dart';
import 'ui/screens/scan_screen.dart';
import 'ui/screens/settings_screen.dart';
import 'ui/widgets/concept_widgets.dart';
import 'ui/widgets/severity.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const SecurlyApp());
}

class SecurlyApp extends StatefulWidget {
  const SecurlyApp({super.key, this.controller});

  final AppController? controller;

  @override
  State<SecurlyApp> createState() => _SecurlyAppState();
}

enum _Page {
  home,
  checks,
  privacy,
  help,
  file,
  checkResult,
  investigation,
  history,
  settings,
  warning,
  preview,
}

class _SecurlyAppState extends State<SecurlyApp> with WidgetsBindingObserver {
  late final AppController _controller;
  _Page _page = _Page.home;
  _Page _helpBack = _Page.home;
  _Page _investigationBack = _Page.checkResult;
  ScanItem? _seenShare;
  String? _reviewedAlert;
  SafetyWarning? _warning;

  @override
  void initState() {
    super.initState();
    _controller = widget.controller ?? AppController();
    WidgetsBinding.instance.addObserver(this);
    _controller.addListener(_onControllerChanged);
    _controller.initialize();
  }

  void _onControllerChanged() {
    if (!mounted) return;
    final shared = _controller.activeSharedItem;
    final openSharedResult = shared != null && !identical(shared, _seenShare);
    _seenShare = shared;
    setState(() {
      if (openSharedResult) _page = _Page.checkResult;
    });
    _maybeRouteToPendingAlert();
  }

  /// Deep-links to the warning screen when the app was opened (or resumed)
  /// by tapping a Securly warning notification.
  void _maybeRouteToPendingAlert() {
    final alertId = _controller.pendingAlertId;
    if (alertId == null) return;
    final alert = _controller.notificationAlerts
        .where((a) => a.id == alertId)
        .firstOrNull;
    if (alert == null) return;
    _controller.clearPendingAlertId();
    _showWarning(
      SafetyWarning(
        title: alert.title.isEmpty ? alert.appLabel : alert.title,
        description: alert.assessment.summary,
        action: alert.assessment.recommendedAction,
        alertId: alert.id,
        observedAt: alert.receivedAt,
        aiVerdict: alert.aiVerdict,
        aiSummary: alert.aiSummary,
        aiPending: alert.aiPending,
        agentFindings: alert.agentFindings,
        severity: _alertSeverity(alert),
      ),
    );
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) _controller.refreshPlatformState();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _controller.removeListener(_onControllerChanged);
    if (widget.controller == null) _controller.dispose();
    super.dispose();
  }

  void _go(_Page page) {
    if (_page == page) return;
    setState(() => _page = page);
  }

  void _openHelp() {
    _helpBack = _page;
    _go(_Page.help);
  }

  void _showPreview() => _go(_Page.preview);

  Future<void> _pickFile(BuildContext context) async {
    final entry = await _controller.pickAndScanFile();
    if (entry != null || !context.mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(
        content: Text(
          'No file selected. You can also share one from another app.',
        ),
      ),
    );
  }

  void _showWarning(SafetyWarning warning) {
    _warning = warning;
    if (warning.alertId != null) _reviewedAlert = warning.alertId;
    _go(_Page.warning);
  }

  _Page get _tab => switch (_page) {
    _Page.file || _Page.help || _Page.warning || _Page.preview => _Page.home,
    _Page.checkResult || _Page.investigation || _Page.history => _Page.checks,
    _Page.settings => _Page.privacy,
    _ => _page,
  };

  Severity _alertSeverity(NotificationAlert alert) {
    if (alert.aiVerdict != null) {
      final verdict = InvestigationVerdict.fromString(alert.aiVerdict);
      return combinedSeverity(
        aiVerdict: verdict,
        aiRiskLevel: alert.aiRiskLevel,
      );
    }
    return severityFromPreliminary(alert.assessment.riskLevel);
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Securly',
      debugShowCheckedModeBanner: false,
      theme: AppTheme.light(),
      darkTheme: AppTheme.dark(),
      themeMode: _controller.themeMode,
      scrollBehavior: const MaterialScrollBehavior().copyWith(
        overscroll: false,
        physics: const ClampingScrollPhysics(),
      ),
      home: Builder(
        builder: (context) {
          final colors = Theme.of(context).colorScheme;
          final dark = colors.brightness == Brightness.dark;
          return AnnotatedRegion<SystemUiOverlayStyle>(
            value:
                (dark ? SystemUiOverlayStyle.light : SystemUiOverlayStyle.dark)
                    .copyWith(
                      statusBarColor: Colors.transparent,
                      systemNavigationBarColor: colors.surface,
                      systemNavigationBarIconBrightness: dark
                          ? Brightness.light
                          : Brightness.dark,
                    ),
            child: Scaffold(
              body: SafeArea(bottom: false, child: _content(context)),
              bottomNavigationBar: _navigation(context),
            ),
          );
        },
      ),
    );
  }

  Widget _content(BuildContext context) {
    final page = KeyedSubtree(
      key: ValueKey((
        _page,
        _page == _Page.checkResult ? _controller.latestScan?.item.id : null,
      )),
      child: _pageContent(context),
    );
    if (MediaQuery.disableAnimationsOf(context)) return page;
    return ClipRect(
      child: AnimatedSwitcher(
        duration: const Duration(milliseconds: 280),
        reverseDuration: const Duration(milliseconds: 180),
        switchInCurve: Curves.easeOutCubic,
        switchOutCurve: Curves.easeIn,
        transitionBuilder: (child, animation) => FadeTransition(
          opacity: animation,
          child: AnimatedBuilder(
            animation: animation,
            child: child,
            builder: (context, child) => Transform.translate(
              offset: Offset(0, 14 * (1 - animation.value)),
              transformHitTests: false,
              child: child,
            ),
          ),
        ),
        layoutBuilder: (current, previous) => Stack(
          fit: StackFit.expand,
          children: [
            for (final page in previous)
              IgnorePointer(
                child: ExcludeFocus(child: ExcludeSemantics(child: page)),
              ),
            ?current,
          ],
        ),
        child: page,
      ),
    );
  }

  Widget _pageContent(BuildContext context) {
    switch (_page) {
      case _Page.home:
        final notifications = _controller.notificationAlerts
            .where(
              (alert) =>
                  alert.assessment.isSuspicious ||
                  alert.assessment.isAttachmentHintOnly,
            )
            .map(
              (alert) => SafetyWarning(
                title: alert.title.isEmpty ? alert.appLabel : alert.title,
                description: alert.assessment.summary,
                action: alert.assessment.recommendedAction,
                alertId: alert.id,
                observedAt: alert.receivedAt,
                aiVerdict: alert.aiVerdict,
                aiSummary: alert.aiSummary,
                aiPending: alert.aiPending,
                agentFindings: alert.agentFindings,
                severity: _alertSeverity(alert),
              ),
            )
            .toList();
        final recent = [
          ...notifications,
          for (final entry in _controller.recentScans)
            if (entry.assessment.isSuspicious ||
                entry.assessment.isAttachmentHintOnly)
              SafetyWarning(
                title:
                    entry.item.fileName ??
                    (entry.assessment.extractedUrls.isEmpty
                        ? 'Suspicious message'
                        : 'Suspicious link'),
                description: entry.assessment.summary,
                action: entry.assessment.recommendedAction,
                entry: entry,
                observedAt: entry.item.createdAt,
                severity: severityFromPreliminary(entry.assessment.riskLevel),
              ),
        ]..sort((a, b) => b.observedAt!.compareTo(a.observedAt!));
        final latest = notifications.firstOrNull;
        final protection = ProtectionStatus(
          monitoringEnabled: _controller.monitoringEnabled,
          notificationAccessGranted: _controller.notificationAccessGranted,
          notificationsEnabled: _controller.notificationsEnabled,
        );
        return HomeScreen(
          warnings: recent.take(5).toList(),
          headsUp: latest?.alertId == _reviewedAlert ? null : latest,
          protection: protection,
          onHelp: _openHelp,
          onSettings: () => _go(_Page.settings),
          onFile: () => _go(_Page.file),
          onWarning: _showWarning,
          onPreview: _showPreview,
        );
      case _Page.preview:
        return NotificationPreviewScreen(
          onBack: () => _go(_Page.home),
          onReview: () => _showWarning(SafetyWarning.bankExample),
        );
      case _Page.checks:
        return ScanScreen(
          controller: _controller,
          onResult: () => _go(_Page.checkResult),
          onHistory: () => _go(_Page.history),
          onPickFile: () => _pickFile(context),
        );
      case _Page.privacy:
      case _Page.help:
      case _Page.file:
        return SafetyInfoScreen(
          key: ValueKey(_page),
          page: switch (_page) {
            _Page.privacy => SafetyPage.privacy,
            _Page.help => SafetyPage.help,
            _ => SafetyPage.file,
          },
          controller: _controller,
          onBack: () => _go(_page == _Page.help ? _helpBack : _Page.home),
          onHelp: _openHelp,
          onSettings: () => _go(_Page.settings),
          onPickFile: () => _pickFile(context),
          onPreview: _showPreview,
        );
      case _Page.warning:
        final warning = _warning!;
        final entry = warning.entry;
        return SafetyWarningScreen(
          warning: warning,
          onDone: () => _go(_Page.home),
          onSettings: () => _go(_Page.settings),
          onScan: entry == null
              ? null
              : () {
                  _controller.selectScan(entry);
                  _go(_Page.checkResult);
                },
        );
      case _Page.checkResult:
        return ScanResultScreen(
          controller: _controller,
          entry: _controller.latestScan!,
          onNewCheck: () => _go(_Page.checks),
          onInvestigationStarted: () {
            if (_page == _Page.checkResult) {
              _openInvestigation(_Page.checkResult);
            }
          },
        );
      case _Page.investigation:
        return _withHeader(
          InvestigationScreen(controller: _controller),
          _investigationBack,
        );
      case _Page.history:
        return _withHeader(
          HistoryScreen(
            controller: _controller,
            onLatestScan: () => _go(_Page.checkResult),
            onActiveInvestigation: () => _openInvestigation(_Page.history),
          ),
          _Page.checks,
        );
      case _Page.settings:
        return _withHeader(
          SettingsScreen(controller: _controller),
          _Page.privacy,
        );
    }
  }

  void _openInvestigation(_Page parent) {
    _investigationBack = parent;
    _go(_Page.investigation);
  }

  Widget _withHeader(Widget child, _Page parent) => Column(
    children: [
      Padding(
        padding: const EdgeInsets.fromLTRB(24, 8, 24, 8),
        child: ConceptHeader(action: 'Back', onAction: () => _go(parent)),
      ),
      Expanded(child: child),
    ],
  );

  Widget _navigation(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final reduceMotion = MediaQuery.disableAnimationsOf(context);
    const tabs = {
      _Page.home: 'Home',
      _Page.checks: 'Checks',
      _Page.privacy: 'Privacy',
    };
    return Material(
      color: colors.surface,
      child: DecoratedBox(
        decoration: BoxDecoration(
          border: Border(top: BorderSide(color: colors.outlineVariant)),
        ),
        child: SafeArea(
          top: false,
          child: Padding(
            padding: const EdgeInsets.fromLTRB(24, 6, 24, 6),
            child: LayoutBuilder(
              builder: (context, constraints) => Stack(
                children: [
                  Positioned.fill(
                    child: AnimatedAlign(
                      duration: reduceMotion
                          ? Duration.zero
                          : const Duration(milliseconds: 280),
                      curve: Curves.easeInOutCubic,
                      alignment: AlignmentDirectional(
                        (tabs.keys.toList().indexOf(_tab) - 1).toDouble(),
                        0,
                      ),
                      child: Container(
                        width: (constraints.maxWidth - 16) / tabs.length,
                        decoration: BoxDecoration(
                          color: colors.primaryContainer,
                          borderRadius: BorderRadius.circular(16),
                        ),
                      ),
                    ),
                  ),
                  Material(
                    type: MaterialType.transparency,
                    child: Row(
                      spacing: 8,
                      children: [
                        for (final tab in tabs.entries)
                          Expanded(
                            child: Semantics(
                              selected: _tab == tab.key,
                              child: TextButton(
                                onPressed: () => _go(tab.key),
                                style: TextButton.styleFrom(
                                  foregroundColor: _tab == tab.key
                                      ? colors.primary
                                      : colors.onSurfaceVariant,
                                  minimumSize: const Size(0, 48),
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 4,
                                  ),
                                  tapTargetSize:
                                      MaterialTapTargetSize.shrinkWrap,
                                  shape: RoundedRectangleBorder(
                                    borderRadius: BorderRadius.circular(16),
                                  ),
                                ),
                                child: Text(
                                  tab.value,
                                  style: const TextStyle(
                                    fontSize: 16,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                              ),
                            ),
                          ),
                      ],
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
}
