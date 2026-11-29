import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

const kExpectedCertSha256 = '52967868637414a674ad1f63114b890b1592801e48739ae4e5b7db27fdfea02f';

Future<bool> apkIntegrityOk() async {
  if (!kReleaseMode) return false; // نسخة release بس
  try {
    final r = await const MethodChannel('lic/native').invokeMethod<List<dynamic>>('certs');
    return r != null && r.length == 1 && r.first.toString() == kExpectedCertSha256;
  } catch (_) {
    return false;
  }
}
