import 'dart:async';
import 'dart:io' show Platform;

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../domain/models/consent_models.dart';
import '../domain/models/scan_models.dart';

/// Abstracts platform-specific Share-to-Scan, file picking, and notification
/// monitoring channels.
///
/// Android uses `NotificationListenerService` and `ACTION_SEND` intents.
/// Future iOS support will plug in via Swift Share Extensions and
/// `ILMessageFilterExtension` without changing business logic.
class PlatformBridge {
  PlatformBridge({
    MethodChannel? methodChannel,
    EventChannel? shareEventChannel,
    EventChannel? notificationEventChannel,
  })  : _methodChannel =
            methodChannel ?? const MethodChannel('com.example.securly/platform'),
        _shareEventChannel = shareEventChannel ??
            const EventChannel('com.example.securly/shared_items'),
        _notificationEventChannel = notificationEventChannel ??
            const EventChannel('com.example.securly/notifications');

  final MethodChannel _methodChannel;
  final EventChannel _shareEventChannel;
  final EventChannel _notificationEventChannel;

  static const List<MonitoredAppOption> defaultMonitoredApps = [
    MonitoredAppOption(
      packageName: 'com.whatsapp',
      displayName: 'WhatsApp',
      enabled: true,
    ),
    MonitoredAppOption(
      packageName: 'org.telegram.messenger',
      displayName: 'Telegram',
      enabled: true,
    ),
    MonitoredAppOption(
      packageName: 'com.google.android.apps.messaging',
      displayName: 'Google Messages (SMS)',
      enabled: true,
    ),
    MonitoredAppOption(
      packageName: 'com.facebook.orca',
      displayName: 'Messenger',
      enabled: false,
    ),
  ];

  PlatformCapabilities getCapabilities() {
    if (!kIsWeb && Platform.isAndroid) {
      return const PlatformCapabilities(
        supportsNotificationListener: true,
        supportsShareToScan: true,
        supportsSmsFilterExtension: false,
        platformSummary:
            'Android: Share-to-Scan & user-consented Notification Listener.',
      );
    }
    if (!kIsWeb && Platform.isIOS) {
      return const PlatformCapabilities(
        supportsNotificationListener: false,
        supportsShareToScan: true,
        supportsSmsFilterExtension: true,
        platformSummary:
            'iOS (planned): Swift Share Extension & SMS Message Filter.',
      );
    }
    return const PlatformCapabilities(
      supportsNotificationListener: false,
      supportsShareToScan: false,
      supportsSmsFilterExtension: false,
      platformSummary: 'Desktop/Test environment (native channels inactive).',
    );
  }

  /// Checks if Android Notification Listener permission is granted.
  Future<bool> isNotificationAccessEnabled() async {
    try {
      final result = await _methodChannel
          .invokeMethod<bool>('isNotificationAccessEnabled');
      return result ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Opens the system Notification Access settings screen on Android.
  Future<void> openNotificationAccessSettings() async {
    try {
      await _methodChannel.invokeMethod<void>('openNotificationAccessSettings');
    } on MissingPluginException {
      // No-op on non-Android / test environments.
    }
  }

  /// Returns whether the app may post local warning notifications
  /// (Android 13+ POST_NOTIFICATIONS runtime permission).
  Future<bool> areNotificationsEnabled() async {
    try {
      final result =
          await _methodChannel.invokeMethod<bool>('areNotificationsEnabled');
      return result ?? true;
    } on MissingPluginException {
      return true;
    } on PlatformException {
      return true;
    }
  }

  /// Requests the Android 13+ POST_NOTIFICATIONS runtime permission.
  /// Returns true if granted (or not required on this OS version).
  Future<bool> requestNotificationPermission() async {
    try {
      final result =
          await _methodChannel.invokeMethod<bool>('requestNotificationPermission');
      return result ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Pops the alert ID carried by a tapped warning notification, if any.
  Future<String?> consumePendingAlertId() async {
    try {
      return await _methodChannel.invokeMethod<String>('consumePendingAlertId');
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Returns whether notification monitoring is toggled on in app preferences.
  Future<bool> isMonitoringEnabled() async {
    try {
      final result =
          await _methodChannel.invokeMethod<bool>('isMonitoringEnabled');
      return result ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  /// Enables or disables local notification monitoring.
  Future<void> setMonitoringEnabled(bool enabled) async {
    try {
      await _methodChannel.invokeMethod<void>(
        'setMonitoringEnabled',
        {'enabled': enabled},
      );
    } on MissingPluginException {
      // No-op on non-Android / test environments.
    }
  }

  /// Persists the allowlisted package names for notification monitoring.
  Future<void> setMonitoredPackages(List<String> packages) async {
    try {
      await _methodChannel.invokeMethod<void>(
        'setMonitoredPackages',
        {'packages': packages},
      );
    } on MissingPluginException {
      // No-op on non-Android / test environments.
    }
  }

  /// Retrieves any pending item shared into the app at cold start.
  Future<ScanItem?> consumeInitialSharedItem() async {
    try {
      final map = await _methodChannel
          .invokeMapMethod<String, dynamic>('consumeInitialSharedItem');
      if (map == null) return null;
      return _scanItemFromMap(map);
    } on MissingPluginException {
      return null;
    }
  }

  /// Opens native document picker for selecting a file/image to scan.
  Future<ScanItem?> pickFileForScan() async {
    try {
      final map =
          await _methodChannel.invokeMapMethod<String, dynamic>('pickFile');
      if (map == null) return null;
      return _scanItemFromMap(map);
    } on MissingPluginException {
      return null;
    }
  }

  /// Reads bytes for an explicitly approved `content://` file URI.
  Future<Uint8List?> readFileBytes(String fileUri) async {
    try {
      return await _methodChannel.invokeMethod<Uint8List>(
        'readFileBytes',
        {'uri': fileUri},
      );
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Stream of items shared into Securly while the app is running.
  Stream<ScanItem> sharedItemsStream() {
    return _shareEventChannel
        .receiveBroadcastStream()
        .where((event) => event is Map)
        .map((event) => _scanItemFromMap(Map<String, dynamic>.from(event as Map)));
  }

  /// Stream of notification previews detected by the Android listener.
  Stream<Map<String, dynamic>> notificationPreviewsStream() {
    return _notificationEventChannel
        .receiveBroadcastStream()
        .where((event) => event is Map)
        .map((event) => Map<String, dynamic>.from(event as Map));
  }

  static ScanItem _scanItemFromMap(Map<String, dynamic> map) {
    final typeStr = map['contentType'] as String? ?? 'text';
    final contentType = switch (typeStr) {
      'url' => ScanContentType.url,
      'file' => ScanContentType.file,
      'image' => ScanContentType.image,
      _ => ScanContentType.text,
    };

    return ScanItem(
      id: map['id'] as String? ??
          DateTime.now().microsecondsSinceEpoch.toString(),
      contentType: contentType,
      createdAt: DateTime.now(),
      textContent: map['textContent'] as String?,
      url: map['url'] as String?,
      fileName: map['fileName'] as String?,
      mimeType: map['mimeType'] as String?,
      fileSizeBytes: (map['fileSizeBytes'] as num?)?.toInt(),
      fileUri: map['fileUri'] as String?,
      fileSha256: map['fileSha256'] as String?,
      sourceLabel: map['sourceLabel'] as String? ?? 'Share-to-Scan',
    );
  }
}
