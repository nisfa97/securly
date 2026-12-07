import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import '../domain/models/consent_models.dart';
import '../domain/models/investigation_models.dart';
import '../domain/models/scan_models.dart';
import '../services/api_client.dart';
import '../services/consent_service.dart';
import '../services/on_device_detector.dart';
import '../services/platform_bridge.dart';

/// Pairs a [ScanItem] with its offline [PreliminaryRiskAssessment].
class LocalScanEntry {
  const LocalScanEntry({
    required this.item,
    required this.assessment,
  });

  final ScanItem item;
  final PreliminaryRiskAssessment assessment;
}

/// Central application state coordinating offline detection, Share-to-Scan,
/// per-item consent, notification monitoring, and backend investigation polling.
class AppController extends ChangeNotifier {
  AppController({
    OnDeviceDetector? detector,
    ConsentService? consentService,
    PlatformBridge? platformBridge,
    SecurlyApiClient? apiClient,
  })  : _detector = detector ?? OnDeviceDetector(),
        _consentService = consentService ?? ConsentService(),
        _platformBridge = platformBridge ?? PlatformBridge(),
        _apiClient = apiClient ?? SecurlyApiClient();

  final OnDeviceDetector _detector;
  final ConsentService _consentService;
  final PlatformBridge _platformBridge;
  final SecurlyApiClient _apiClient;

  StreamSubscription<ScanItem>? _shareSub;
  StreamSubscription<Map<String, dynamic>>? _notificationSub;
  Timer? _pollTimer;
  ({String investigationId, Object token})? _statusPoll;
  static const _pollInterval = Duration(seconds: 2);
  static const _pollRetryDelay = Duration(seconds: 5);

  ThemeMode _themeMode = ThemeMode.system;
  bool _notificationAccessGranted = false;
  bool _monitoringEnabled = false;
  bool _notificationsEnabled = true;
  String? _pendingAlertId;
  List<MonitoredAppOption> _monitoredApps =
      List.of(PlatformBridge.defaultMonitoredApps);
  String _preferredLanguage = 'Auto (EN + BM)';
  int _retentionDays = 7;

  AuthSession? _session;
  String? _authError;
  bool _isSubmitting = false;
  String? _investigationError;

  ScanItem? _activeSharedItem;
  LocalScanEntry? _latestScan;
  final List<LocalScanEntry> _recentScans = [];
  final List<NotificationAlert> _notificationAlerts = [];

  InvestigationReport? _activeInvestigation;
  List<InvestigationHistoryItem> _historyItems = [];
  bool _historyLoading = false;

  ThemeMode get themeMode => _themeMode;
  bool get notificationAccessGranted => _notificationAccessGranted;
  bool get monitoringEnabled => _monitoringEnabled;
  bool get notificationsEnabled => _notificationsEnabled;
  String? get pendingAlertId => _pendingAlertId;
  List<MonitoredAppOption> get monitoredApps =>
      List.unmodifiable(_monitoredApps);
  String get preferredLanguage => _preferredLanguage;
  int get retentionDays => _retentionDays;
  AuthSession? get session => _session;
  bool get isAuthenticated => _session != null && _apiClient.isAuthenticated;
  String? get authError => _authError;
  bool get isSubmitting => _isSubmitting;
  String? get investigationError => _investigationError;

  PlatformCapabilities get capabilities => _platformBridge.getCapabilities();
  ScanItem? get activeSharedItem => _activeSharedItem;
  LocalScanEntry? get latestScan => _latestScan;
  List<LocalScanEntry> get recentScans => List.unmodifiable(_recentScans);
  List<NotificationAlert> get notificationAlerts =>
      List.unmodifiable(_notificationAlerts);
  List<ConsentRecord> get consentHistory => _consentService.history;

  InvestigationReport? get activeInvestigation => _activeInvestigation;
  List<InvestigationHistoryItem> get historyItems =>
      List.unmodifiable(_historyItems);
  bool get historyLoading => _historyLoading;

  Future<void> initialize() async {
    await refreshPlatformState();

    final initialShare = await _platformBridge.consumeInitialSharedItem();
    if (initialShare != null) {
      receiveSharedItem(initialShare);
    }

    _shareSub = _platformBridge.sharedItemsStream().listen(receiveSharedItem);
    _notificationSub = _platformBridge
        .notificationPreviewsStream()
        .listen(_handleNotificationPreview);

    _pendingAlertId = await _platformBridge.consumePendingAlertId();
    if (_pendingAlertId != null) {
      notifyListeners();
    }
  }

  /// Marks a deep-linked alert as consumed (after the UI has routed to it).
  void clearPendingAlertId() {
    _pendingAlertId = null;
    notifyListeners();
  }

  /// Test hook simulating consumption of the alert ID handed over by the
  /// native side when the user taps a Securly warning notification.
  @visibleForTesting
  Future<void> debugConsumePendingAlertId() async {
    _pendingAlertId = await _platformBridge.consumePendingAlertId();
    notifyListeners();
  }

  Future<void> refreshPlatformState() async {
    _notificationAccessGranted =
        await _platformBridge.isNotificationAccessEnabled();
    _monitoringEnabled = await _platformBridge.isMonitoringEnabled();
    _notificationsEnabled = await _platformBridge.areNotificationsEnabled();

    final resumedShare = await _platformBridge.consumeInitialSharedItem();
    if (resumedShare != null) {
      receiveSharedItem(resumedShare);
    }

    final resumedAlertId = await _platformBridge.consumePendingAlertId();
    if (resumedAlertId != null) {
      _pendingAlertId = resumedAlertId;
    }

    notifyListeners();
  }

  void setThemeMode(ThemeMode mode) {
    _themeMode = mode;
    notifyListeners();
  }

  Future<void> setPreferredLanguage(String language) async {
    _preferredLanguage = language;
    notifyListeners();
    if (isAuthenticated) {
      await _apiClient.updatePreferences(
        preferredLanguage: _preferredLanguage,
        retentionDays: _retentionDays,
      );
    }
  }

  Future<void> setRetentionDays(int days) async {
    _retentionDays = days;
    notifyListeners();
    if (isAuthenticated) {
      await _apiClient.updatePreferences(
        preferredLanguage: _preferredLanguage,
        retentionDays: _retentionDays,
      );
    }
  }

  Future<bool> register(String email, String password) async {
    _authError = null;
    notifyListeners();
    try {
      _session = await _apiClient.register(email: email, password: password);
      await refreshHistory();
      notifyListeners();
      return true;
    } on ApiException catch (e) {
      _authError = switch (e.statusCode) {
        409 => 'An account already exists for this email. Sign in instead.',
        422 => 'Check your email and use a password with at least 8 characters.',
        _ => 'Couldn’t create your account right now. Please try again.',
      };
      notifyListeners();
      return false;
    } catch (_) {
      _authError = 'Couldn’t connect to Securly. Please try again.';
      notifyListeners();
      return false;
    }
  }

  Future<bool> login(String email, String password) async {
    _authError = null;
    notifyListeners();
    try {
      _session = await _apiClient.login(email: email, password: password);
      await refreshHistory();
      notifyListeners();
      return true;
    } on ApiException catch (e) {
      _authError = switch (e.statusCode) {
        401 || 422 => 'Check your email and password and try again.',
        _ => 'Couldn’t sign in right now. Please try again.',
      };
      notifyListeners();
      return false;
    } catch (_) {
      _authError = 'Couldn’t connect to Securly. Please try again.';
      notifyListeners();
      return false;
    }
  }

  void logout() {
    _pollTimer?.cancel();
    _statusPoll = null;
    _session = null;
    _apiClient.setAccessToken(null);
    _historyItems = [];
    _activeInvestigation = null;
    notifyListeners();
  }

  Future<void> openNotificationAccessSettings() {
    return _platformBridge.openNotificationAccessSettings();
  }

  Future<void> setMonitoringEnabled(bool enabled) async {
    if (enabled) {
      // Warning notifications are silently blocked on Android 13+ without
      // this runtime permission, so request it before arming monitoring.
      await _platformBridge.requestNotificationPermission();
      _notificationsEnabled =
          await _platformBridge.areNotificationsEnabled();
    }
    _monitoringEnabled = enabled;
    await _platformBridge.setMonitoringEnabled(enabled);
    notifyListeners();
  }

  Future<void> toggleMonitoredApp(String packageName, bool enabled) async {
    _monitoredApps = _monitoredApps
        .map((app) => app.packageName == packageName
            ? app.copyWith(enabled: enabled)
            : app)
        .toList(growable: false);
    final activePackages = _monitoredApps
        .where((app) => app.enabled)
        .map((app) => app.packageName)
        .toList(growable: false);
    await _platformBridge.setMonitoredPackages(activePackages);
    notifyListeners();
  }

  /// Runs offline preliminary detection on a manually entered or shared item.
  LocalScanEntry runPreliminaryScan(ScanItem item) {
    final assessment = _detector.analyzeItem(item);
    final entry = LocalScanEntry(item: item, assessment: assessment);
    _latestScan = entry;
    _recentScans.insert(0, entry);
    notifyListeners();
    return entry;
  }

  Future<LocalScanEntry?> pickAndScanFile() async {
    final item = await _platformBridge.pickFileForScan();
    if (item == null) return null;
    _activeSharedItem = item;
    return runPreliminaryScan(item);
  }

  void selectScan(LocalScanEntry entry) {
    _latestScan = entry;
    notifyListeners();
  }

  void receiveSharedItem(ScanItem item) {
    _activeSharedItem = item;
    runPreliminaryScan(item);
  }

  void clearActiveSharedItem() {
    _activeSharedItem = null;
    notifyListeners();
  }

  ConsentRequest buildConsentRequest(ScanItem item) {
    return _consentService.buildRequest(item);
  }

  /// Records explicit user consent. Declining returns `null` (zero upload).
  ScanItem? recordConsent({
    required ConsentRequest request,
    required ConsentDecision decision,
  }) {
    final approved = _consentService.recordDecision(
      request: request,
      decision: decision,
    );
    notifyListeners();
    return approved;
  }

  /// Submits an explicitly approved [ScanItem] to the backend and starts polling.
  Future<String?> submitApprovedInvestigation(ScanItem approvedItem) async {
    _isSubmitting = true;
    _investigationError = null;
    notifyListeners();

    try {
      Uint8List? fileBytes;
      if (approvedItem.fileUri != null) {
        fileBytes = await _platformBridge.readFileBytes(approvedItem.fileUri!);
      }

      final investigationId = await _apiClient.submitInvestigation(
        item: approvedItem,
        fileBytes: fileBytes,
      );

      _activeInvestigation = InvestigationReport(
        investigationId: investigationId,
        contentType: approvedItem.contentType.name,
        status: 'pending',
        urlStatus:
            approvedItem.url != null ? 'pending' : 'not_applicable',
        fileStatus: approvedItem.contentType == ScanContentType.file ||
                approvedItem.contentType == ScanContentType.image
            ? 'pending'
            : 'not_applicable',
        aiStatus: 'pending',
        verdict: InvestigationVerdict.couldntVerify,
        riskLevel: 'unknown',
        summary: 'Investigation queued...',
        recommendedAction: 'Please wait while analysis completes.',
        investigationCoverage: 'Pending',
        sandboxExecutionStatus: 'pending',
        evidence: const [],
        createdAt: DateTime.now(),
        updatedAt: DateTime.now(),
      );
      _isSubmitting = false;
      notifyListeners();

      await pollInvestigationOnce(investigationId, retryOnError: true);
      return investigationId;
    } on ApiException catch (e) {
      _investigationError = switch (e.statusCode) {
        400 => 'Securly couldn’t check this item. Try a different message, link, or file.',
        401 => 'Please sign in again to run this check.',
        413 => 'This file is too large to check.',
        429 => 'Too many checks at once. Please try again in a moment.',
        _ => 'Couldn’t start the check. Please try again.',
      };
      _isSubmitting = false;
      notifyListeners();
      return null;
    } catch (_) {
      _investigationError = 'Couldn’t connect to Securly. Please try again.';
      _isSubmitting = false;
      notifyListeners();
      return null;
    }
  }

  Future<void> pollInvestigationOnce(
    String investigationId, {
    bool retryOnError = false,
  }) async {
    if (_statusPoll?.investigationId == investigationId) return;
    _pollTimer?.cancel();
    final poll = (investigationId: investigationId, token: Object());
    _statusPoll = poll;
    Duration? nextPoll;
    var rateLimited = false;
    try {
      final report = await _apiClient.getInvestigation(investigationId);
      if (_statusPoll != poll) return;
      _activeInvestigation = report;
      _investigationError = null;
      notifyListeners();
      if (report.isTerminal) {
        await refreshHistory();
      } else {
        nextPoll = _pollInterval;
      }
    } catch (error) {
      if (_statusPoll != poll) return;
      if (error is ApiException && error.statusCode == 429) {
        rateLimited = true;
        nextPoll = error.retryAfter ?? _pollRetryDelay;
      } else {
        if (retryOnError) nextPoll = _pollInterval;
        _investigationError = 'Couldn’t update the check. Try refreshing.';
        notifyListeners();
      }
    } finally {
      if (_statusPoll == poll) {
        if (!rateLimited) _statusPoll = null;
        if (nextPoll != null) {
          _pollTimer = Timer(nextPoll, () {
            _statusPoll = null;
            unawaited(pollInvestigationOnce(investigationId));
          });
        }
      }
    }
  }

  Future<void> refreshHistory({String? query, String? verdictFilter}) async {
    _historyLoading = true;
    notifyListeners();
    try {
      _historyItems = await _apiClient.listInvestigations(
        query: query,
        verdictFilter: verdictFilter,
      );
    } catch (_) {
      // Keep existing list on transient error
    } finally {
      _historyLoading = false;
      notifyListeners();
    }
  }

  Future<InvestigationReport?> loadInvestigationReport(String id) async {
    try {
      final report = await _apiClient.getInvestigation(id);
      _activeInvestigation = report;
      notifyListeners();
      return report;
    } catch (_) {
      _investigationError = 'Couldn’t open the results. Please try again.';
      notifyListeners();
      return null;
    }
  }

  Future<void> deleteInvestigation(String id) async {
    await _apiClient.deleteInvestigation(id);
    _historyItems =
        _historyItems.where((item) => item.id != id).toList(growable: false);
    if (_activeInvestigation?.investigationId == id) {
      _activeInvestigation = null;
    }
    notifyListeners();
  }

  /// Test hook simulating a replayed notification payload, as the native
  /// side delivers stored alerts when the Flutter UI re-attaches.
  @visibleForTesting
  void debugHandleNotificationPreview(Map<String, dynamic> raw) =>
      _handleNotificationPreview(raw);

  void _handleNotificationPreview(Map<String, dynamic> raw) {
    final title = raw['title'] as String? ?? '';
    final body = raw['bodyPreview'] as String? ?? '';
    final combined = '$title\n$body'.trim();
    if (combined.isEmpty) return;

    final id = raw['id'] as String? ??
        DateTime.now().microsecondsSinceEpoch.toString();

    // Persisted-alert replay after restart can re-deliver an alert the
    // controller already holds; keep the original to avoid duplicates.
    if (_notificationAlerts.any((alert) => alert.id == id)) return;

    final assessment = _detector.analyzeText(
      combined,
      isNotificationPreview: true,
    );

    final alert = NotificationAlert(
      id: id,
      packageName: raw['packageName'] as String? ?? 'unknown',
      appLabel: raw['appLabel'] as String? ?? 'Messaging App',
      title: title,
      bodyPreview: body,
      receivedAt: DateTime.now(),
      assessment: assessment,
    );

    _notificationAlerts.insert(0, alert);
    notifyListeners();

    // Automatic AI link check: when a flagged notification contains a URL,
    // submit ONLY the URL (never the message text) for backend AI analysis
    // so the user gets a verdict without pasting anything manually.
    if (assessment.isSuspicious && assessment.extractedUrls.isNotEmpty) {
      _autoInvestigateAlertUrl(alert, assessment.extractedUrls.first);
    }
  }

  Future<void> _autoInvestigateAlertUrl(
    NotificationAlert alert,
    String url,
  ) async {
    // Account-less flow: the API client sends X-Device-ID so the backend
    // provisions an anonymous device user. No sign-in needed.
    try {
      final item = ScanItem(
        id: 'notif_${alert.id}',
        contentType: ScanContentType.url,
        createdAt: DateTime.now(),
        url: url,
        sourceLabel: 'Auto Link Check (${alert.appLabel})',
      );
      final investigationId = await _apiClient.submitInvestigation(item: item);
      _updateAlert(alert.id, (a) => a.copyWith(investigationId: investigationId));

      // Poll until the AI verdict arrives, then attach it to the alert.
      const pollInterval = Duration(seconds: 3);
      var nextPoll = pollInterval;
      for (var attempt = 0; attempt < 20; attempt++) {
        await Future<void>.delayed(nextPoll);
        final InvestigationReport report;
        try {
          report = await _apiClient.getInvestigation(investigationId);
        } on ApiException catch (error) {
          if (error.statusCode != 429) rethrow;
          nextPoll = error.retryAfter ?? _pollRetryDelay;
          continue;
        }
        nextPoll = pollInterval;
        if (report.isTerminal) {
          // Non-technical display: keep only the first sentence of the AI
          // explanation so warnings stay short and readable.
          final fullSummary = report.summary.trim();
          final firstSentence = fullSummary.contains('. ')
              ? fullSummary.substring(0, fullSummary.indexOf('. ') + 1)
              : fullSummary;

          // Per-agent findings from the backend swarm ("How we checked this").
          final agentFindings = [
            for (final e in report.evidence)
              if (e.source.startsWith('agent_') && e.detail.isNotEmpty)
                (e.title, e.detail),
          ];

          _updateAlert(
            alert.id,
            (a) => a.copyWith(
              aiVerdict: report.verdict.label,
              aiSummary: firstSentence,
              aiRiskLevel: report.riskLevel,
              agentFindings: agentFindings,
            ),
          );
          return;
        }
      }
    } catch (_) {
      // AI verdict is an enhancement; the offline warning already stands.
    }
  }

  void _updateAlert(
    String alertId,
    NotificationAlert Function(NotificationAlert alert) transform,
  ) {
    final index = _notificationAlerts.indexWhere((a) => a.id == alertId);
    if (index == -1) return;
    _notificationAlerts[index] = transform(_notificationAlerts[index]);
    notifyListeners();
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    _statusPoll = null;
    _shareSub?.cancel();
    _notificationSub?.cancel();
    super.dispose();
  }
}
