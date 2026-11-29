import 'dart:convert';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';

class Native {
  static const _ch = MethodChannel('lic/native');
  static Future<String> deviceId() async {
    final id = await _ch.invokeMethod<String>('deviceId');
    if (id == null || id.isEmpty) throw 'تعذّر قراءة بصمة الجهاز';
    return sha256.convert(utf8.encode('HZM-DEV|$id')).toString().substring(0, 32);
  }

  static Future<String> publicKey() async => (await _ch.invokeMethod<String>('publicKey'))!;
  static Future<Uint8List> sign(List<int> data) async => (await _ch.invokeMethod<Uint8List>('sign', Uint8List.fromList(data)))!;
  static Future<int> getRev() async => (await _ch.invokeMethod<int>('getRev')) ?? 0;
  static Future<void> setRev(int v) => _ch.invokeMethod('setRev', v);
  static Future<bool> isUsed() async => await getRev() > 0;
}
