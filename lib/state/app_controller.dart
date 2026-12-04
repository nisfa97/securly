import 'dart:async';
import 'dart:typed_data';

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

  ThemeMode _themeMode = ThemeMode.system;
  bool _notificationAccessGranted = false;
  bool _monitoringEnabled = false;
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
  List<MonitoredAppOption> get monitoredApps =>
      List.unmodifiable(_monitoredApps);
  String get preferredLanguage => _preferredLanguage;
  int get retentionDays => _retentionDays;
  String get backendBaseUrl => _apiClient.baseUrl;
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
  }

  Future<void> refreshPlatformState() async {
    _notificationAccessGranted =
        await _platformBridge.isNotificationAccessEnabled();
    _monitoringEnabled = await _platformBridge.isMonitoringEnabled();
    notifyListeners();
  }

  void setThemeMode(ThemeMode mode) {
    _themeMode = mode;
    notifyListeners();
  }

  void setBackendBaseUrl(String url) {
    _apiClient.setBaseUrl(url);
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
      _authError = e.message;
      notifyListeners();
      return false;
    } catch (e) {
      _authError = 'Could not reach backend: $e';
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
      _authError = e.message;
      notifyListeners();
      return false;
    } catch (e) {
      _authError = 'Could not reach backend: $e';
      notifyListeners();
      return false;
    }
  }

  void logout() {
    _pollTimer?.cancel();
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

      await pollInvestigationOnce(investigationId);
      _startPolling(investigationId);
      return investigationId;
    } on ApiException catch (e) {
      _investigationError = e.message;
      _isSubmitting = false;
      notifyListeners();
      return null;
    } catch (e) {
      _investigationError = 'Failed to submit investigation: $e';
      _isSubmitting = false;
      notifyListeners();
      return null;
    }
  }

  void _startPolling(String investigationId) {
    _pollTimer?.cancel();
    if (_activeInvestigation?.isTerminal == true) {
      refreshHistory();
      return;
    }
    _pollTimer = Timer.periodic(const Duration(seconds: 2), (_) async {
      await pollInvestigationOnce(investigationId);
    });
  }

  Future<void> pollInvestigationOnce(String investigationId) async {
    try {
      final report = await _apiClient.getInvestigation(investigationId);
      _activeInvestigation = report;
      notifyListeners();
      if (report.isTerminal) {
        _pollTimer?.cancel();
        await refreshHistory();
      }
    } catch (e) {
      _investigationError = 'Status check failed: $e';
      _pollTimer?.cancel();
      notifyListeners();
    }
  }

  Future<void> refreshHistory({String? query, String? verdictFilter}) async {
    if (!isAuthenticated) return;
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
    } catch (e) {
      _investigationError = 'Failed to load report: $e';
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

  void _handleNotificationPreview(Map<String, dynamic> raw) {
    final title = raw['title'] as String? ?? '';
    final body = raw['bodyPreview'] as String? ?? '';
    final combined = '$title\n$body'.trim();
    if (combined.isEmpty) return;

    final assessment = _detector.analyzeText(
      combined,
      isNotificationPreview: true,
    );

    final alert = NotificationAlert(
      id: raw['id'] as String? ??
          DateTime.now().microsecondsSinceEpoch.toString(),
      packageName: raw['packageName'] as String? ?? 'unknown',
      appLabel: raw['appLabel'] as String? ?? 'Messaging App',
      title: title,
      bodyPreview: body,
      receivedAt: DateTime.now(),
      assessment: assessment,
    );

    _notificationAlerts.insert(0, alert);
    notifyListeners();
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    _shareSub?.cancel();
    _notificationSub?.cancel();
    super.dispose();
  }
}
