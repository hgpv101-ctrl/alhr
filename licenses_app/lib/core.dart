// صيغ الأكواد (نفس license_keygen.py وبرنامج المبيعات v15)
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';
import 'package:crypto/crypto.dart' show sha256;
import 'package:cryptography/cryptography.dart';

String b64u(List<int> b) => base64Url.encode(b).replaceAll('=', '');
Uint8List unb64u(String s) => base64Url.decode(base64Url.normalize(s.trim()));
String hexOf(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
String clean(String s) => s.replaceAll(RegExp(r'\s'), '');
String sha16(String s) => sha256.convert(utf8.encode(s)).toString().substring(0, 16);
Uint8List rnd(int n) {
  final r = Random.secure();
  return Uint8List.fromList(List.generate(n, (_) => r.nextInt(256)));
}

String fmtUtc(DateTime d) {
  final u = d.toUtc();
  String p(int v) => v.toString().padLeft(2, '0');
  return '${u.year}-${p(u.month)}-${p(u.day)}T${p(u.hour)}:${p(u.minute)}';
}

String showDate(DateTime d) => fmtUtc(d).replaceFirst('T', ' ');

final BigInt _e = BigInt.from(65537);
BigInt bigOf(List<int> b) => BigInt.parse(b.isEmpty ? '0' : hexOf(b), radix: 16);
Uint8List bytesOf(BigInt v, int len) {
  final h = v.toRadixString(16).padLeft(len * 2, '0');
  return Uint8List.fromList(List.generate(len, (i) => int.parse(h.substring(i * 2, i * 2 + 2), radix: 16)));
}

Uint8List _emsa(List<int> msg, int k) {
  const di = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];
  final t = [...di, ...sha256.convert(msg).bytes];
  return Uint8List.fromList([0, 1, ...List.filled(k - t.length - 3, 0xff), 0, ...t]);
}

Uint8List rsaSign(List<int> msg, BigInt n, BigInt d) {
  final k = (n.bitLength + 7) ~/ 8;
  return bytesOf(bigOf(_emsa(msg, k)).modPow(d, n), k);
}

bool rsaVerify(List<int> msg, List<int> sig, BigInt n) {
  final k = (n.bitLength + 7) ~/ 8;
  if (sig.length != k || bigOf(sig) >= n) return false;
  return hexOf(bytesOf(bigOf(sig).modPow(_e, n), k)) == hexOf(_emsa(msg, k));
}

Future<String> passHash(String pass, List<int> salt) async {
  final a = Pbkdf2(macAlgorithm: Hmac.sha256(), iterations: 120000, bits: 256);
  final k = await a.deriveKey(secretKey: SecretKey(utf8.encode(pass)), nonce: salt);
  return hexOf(await k.extractBytes());
}

String normHw(String s) => s.trim().toUpperCase();

const kUnits = <String, int>{'دقيقة': 1, 'ساعة': 60, 'يوم': 1440, 'أسبوع': 10080, 'شهر (30 يوم)': 43200, 'سنة (365 يوم)': 525600};
const kMaxMinutes = 100 * 366 * 24 * 60;
