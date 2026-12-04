import 'package:flutter_test/flutter_test.dart';
import 'package:securly/domain/models/consent_models.dart';
import 'package:securly/domain/models/scan_models.dart';
import 'package:securly/services/consent_service.dart';

void main() {
  test('declining consent returns null and guarantees zero upload', () {
    final service = ConsentService();
    final item = ScanItem(
      id: 'item-1',
      contentType: ScanContentType.text,
      createdAt: DateTime.now(),
      textContent: 'Test suspicious message',
    );

    final request = service.buildRequest(item);
    expect(request.uploadsOriginalFile, isFalse);
    expect(request.transmittedFields, contains('Selected message text'));

    final submission = service.recordDecision(
      request: request,
      decision: ConsentDecision.declined,
    );

    expect(submission, isNull);
    expect(service.history.length, 1);
    expect(service.history.first.isApproved, isFalse);
  });

  test('approving file consent discloses original file upload', () {
    final service = ConsentService();
    final item = ScanItem(
      id: 'item-2',
      contentType: ScanContentType.file,
      createdAt: DateTime.now(),
      fileName: 'statement.pdf',
      fileSha256: 'abc123',
    );

    final request = service.buildRequest(item);
    expect(request.uploadsOriginalFile, isTrue);
    expect(
      request.transmittedFields,
      containsAll(['Original file (statement.pdf)', 'File SHA-256 hash']),
    );

    final submission = service.recordDecision(
      request: request,
      decision: ConsentDecision.approved,
    );

    expect(submission, isNotNull);
    expect(submission!.id, 'item-2');
    expect(service.history.first.isApproved, isTrue);
  });
}
