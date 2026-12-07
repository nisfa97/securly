import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import '../domain/models/investigation_models.dart';
import '../domain/models/scan_models.dart';

class ApiException implements Exception {
  ApiException(this.statusCode, this.message, {this.retryAfter});

  final int statusCode;
  final String message;
  final Duration? retryAfter;

  @override
  String toString() => 'ApiException($statusCode): $message';
}

class AuthSession {
  const AuthSession({
    required this.accessToken,
    required this.userId,
    required this.email,
  });

  final String accessToken;
  final String userId;
  final String email;
}

/// Typed HTTP client for communicating with the Securly FastAPI backend.
class SecurlyApiClient {
  SecurlyApiClient({
    String? baseUrl,
    HttpClient? httpClient,
  })  : _baseUrl = _normalizeBaseUrl(baseUrl ?? _defaultBaseUrl),
        _httpClient = httpClient ?? HttpClient();

  static String get _defaultBaseUrl {
    const configuredUrl = String.fromEnvironment('SECURLY_SERVICE_URL');
    if (configuredUrl.isNotEmpty) return configuredUrl;
    return Platform.isAndroid ? 'http://10.0.2.2:8000' : 'http://127.0.0.1:8000';
  }

  final String _baseUrl;
  final HttpClient _httpClient;
  String? _accessToken;
  String? _deviceId;

  bool get isAuthenticated => _accessToken != null && _accessToken!.isNotEmpty;

  /// Stable identifier for account-less automatic link checks. The backend
  /// provisions an anonymous device user from this ID; no sign-in required.
  String get deviceId {
    return _deviceId ??= _generateDeviceId();
  }

  String _generateDeviceId() {
    final rand = Random.secure();
    final bytes = List<int>.generate(12, (_) => rand.nextInt(256));
    return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }

  void setAccessToken(String? token) {
    _accessToken = token;
  }

  static String _normalizeBaseUrl(String url) {
    return url.trim().replaceAll(RegExp(r'/+$'), '');
  }

  Future<AuthSession> register({
    required String email,
    required String password,
  }) async {
    final json = await _postJson('/api/v1/auth/register', {
      'email': email,
      'password': password,
    });
    return _parseAuthSession(json);
  }

  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    final json = await _postJson('/api/v1/auth/login', {
      'email': email,
      'password': password,
    });
    return _parseAuthSession(json);
  }

  AuthSession _parseAuthSession(Map<String, dynamic> json) {
    final token = json['access_token'] as String? ?? '';
    final user = json['user'] as Map<String, dynamic>? ?? const {};
    _accessToken = token;
    return AuthSession(
      accessToken: token,
      userId: user['id'] as String? ?? '',
      email: user['email'] as String? ?? '',
    );
  }

  Future<void> updatePreferences({
    required String preferredLanguage,
    required int retentionDays,
  }) async {
    await _putJson('/api/v1/users/me/preferences', {
      'preferred_language': preferredLanguage,
      'retention_days': retentionDays,
    });
  }

  /// Submits an explicitly consented [ScanItem] to `POST /api/v1/investigations`.
  Future<String> submitInvestigation({
    required ScanItem item,
    Uint8List? fileBytes,
  }) async {
    final uri = Uri.parse('$_baseUrl/api/v1/investigations');
    final request = await _httpClient.postUrl(uri);
    _applyAuth(request);
    _applyDeviceId(request);

    final boundary = '----SecurlyBoundary${DateTime.now().microsecondsSinceEpoch}';
    request.headers.set(
      HttpHeaders.contentTypeHeader,
      'multipart/form-data; boundary=$boundary',
    );

    final builder = BytesBuilder();
    void addField(String name, String value) {
      builder.add(utf8.encode('--$boundary\r\n'));
      builder.add(utf8.encode(
          'Content-Disposition: form-data; name="$name"\r\n\r\n$value\r\n'));
    }

    addField('content_type', item.contentType.name);
    addField('consent_approved', 'true');
    if (item.textContent != null && item.textContent!.trim().isNotEmpty) {
      addField('submitted_text', item.textContent!.trim());
    }
    if (item.url != null && item.url!.trim().isNotEmpty) {
      addField('submitted_url', item.url!.trim());
    }
    if (fileBytes != null) {
      final safeName = (item.fileName ?? 'attachment.bin').replaceAll('"', '');
      final mime = item.mimeType ?? 'application/octet-stream';
      builder.add(utf8.encode('--$boundary\r\n'));
      builder.add(utf8.encode(
          'Content-Disposition: form-data; name="file"; filename="$safeName"\r\n'));
      builder.add(utf8.encode('Content-Type: $mime\r\n\r\n'));
      builder.add(fileBytes);
      builder.add(utf8.encode('\r\n'));
    }
    builder.add(utf8.encode('--$boundary--\r\n'));

    final bodyBytes = builder.takeBytes();
    request.contentLength = bodyBytes.length;
    request.add(bodyBytes);

    final response = await request.close();
    final json = await _decodeResponse(response);
    return json['investigation_id'] as String? ?? '';
  }

  Future<InvestigationReport> getInvestigation(String investigationId) async {
    final json = await _getJson('/api/v1/investigations/$investigationId');
    return InvestigationReport.fromJson(json);
  }

  Future<List<InvestigationHistoryItem>> listInvestigations({
    String? query,
    String? verdictFilter,
  }) async {
    final params = <String, String>{};
    if (query != null && query.trim().isNotEmpty) {
      params['q'] = query.trim();
    }
    if (verdictFilter != null && verdictFilter.isNotEmpty) {
      params['verdict'] = verdictFilter;
    }
    final uri = Uri.parse('$_baseUrl/api/v1/investigations')
        .replace(queryParameters: params.isEmpty ? null : params);
    final request = await _httpClient.getUrl(uri);
    _applyAuth(request);
    _applyDeviceId(request);
    final response = await request.close();
    final json = await _decodeResponse(response);
    final items = json['items'] as List<dynamic>? ?? const [];
    return items
        .whereType<Map<String, dynamic>>()
        .map(InvestigationHistoryItem.fromJson)
        .toList(growable: false);
  }

  Future<void> deleteInvestigation(String investigationId) async {
    final uri = Uri.parse('$_baseUrl/api/v1/investigations/$investigationId');
    final request = await _httpClient.deleteUrl(uri);
    _applyAuth(request);
    _applyDeviceId(request);
    final response = await request.close();
    if (response.statusCode >= 400) {
      await _decodeResponse(response);
    } else {
      await response.drain<void>();
    }
  }

  Future<Map<String, dynamic>> _getJson(String path) async {
    final uri = Uri.parse('$_baseUrl$path');
    final request = await _httpClient.getUrl(uri);
    _applyAuth(request);
    _applyDeviceId(request);
    final response = await request.close();
    return _decodeResponse(response);
  }

  Future<Map<String, dynamic>> _postJson(
    String path,
    Map<String, dynamic> body,
  ) async {
    final uri = Uri.parse('$_baseUrl$path');
    final request = await _httpClient.postUrl(uri);
    _applyAuth(request);
    request.headers.contentType = ContentType.json;
    request.write(jsonEncode(body));
    final response = await request.close();
    return _decodeResponse(response);
  }

  Future<Map<String, dynamic>> _putJson(
    String path,
    Map<String, dynamic> body,
  ) async {
    final uri = Uri.parse('$_baseUrl$path');
    final request = await _httpClient.putUrl(uri);
    _applyAuth(request);
    request.headers.contentType = ContentType.json;
    request.write(jsonEncode(body));
    final response = await request.close();
    return _decodeResponse(response);
  }

  void _applyAuth(HttpClientRequest request) {
    if (_accessToken != null && _accessToken!.isNotEmpty) {
      request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $_accessToken');
    }
  }

  void _applyDeviceId(HttpClientRequest request) {
    if (_accessToken == null || _accessToken!.isEmpty) {
      request.headers.set('X-Device-ID', deviceId);
    }
  }

  Future<Map<String, dynamic>> _decodeResponse(HttpClientResponse response) async {
    final raw = await utf8.decoder.bind(response).join();
    Map<String, dynamic> decoded = {};
    if (raw.isNotEmpty) {
      try {
        final parsed = jsonDecode(raw);
        if (parsed is Map<String, dynamic>) {
          decoded = parsed;
        }
      } on FormatException {
        if (response.statusCode < 400) rethrow;
      }
    }
    if (response.statusCode >= 400) {
      final detail = decoded['detail']?.toString() ?? 'Request failed';
      final retrySeconds = int.tryParse(
        response.headers.value(HttpHeaders.retryAfterHeader) ?? '',
      );
      throw ApiException(
        response.statusCode,
        detail,
        retryAfter: retrySeconds != null && retrySeconds > 0
            ? Duration(seconds: retrySeconds)
            : null,
      );
    }
    return decoded;
  }
}
