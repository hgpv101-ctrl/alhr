import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:share_plus/share_plus.dart';

const kNavy = Color(0xFF1E1B4B);
const kGold = Color(0xFFFBBF24);

ThemeData appTheme() => ThemeData(
      useMaterial3: true,
      colorSchemeSeed: const Color(0xFF6D28D9),
      inputDecorationTheme: InputDecorationTheme(border: OutlineInputBorder(borderRadius: BorderRadius.circular(14))),
      appBarTheme: const AppBarTheme(backgroundColor: kNavy, foregroundColor: kGold, centerTitle: true),
    );

Widget rtl(BuildContext c, Widget? w) => Directionality(textDirection: TextDirection.rtl, child: w!);

void toast(BuildContext c, String m) => ScaffoldMessenger.of(c).showSnackBar(SnackBar(content: Text(m)));

Widget field(TextEditingController c, String label, {bool pass = false, bool ltr = false, TextInputType? type, int lines = 1, ValueChanged<String>? onChanged}) => Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: TextField(
          controller: c, obscureText: pass, keyboardType: type, minLines: lines, maxLines: pass ? 1 : lines + 3,
          onChanged: onChanged, textDirection: ltr ? TextDirection.ltr : null,
          autocorrect: false, enableSuggestions: false,
          decoration: InputDecoration(labelText: label)),
    );

Widget bigButton(String text, VoidCallback? onTap, {IconData icon = Icons.check}) => Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: SizedBox(width: double.infinity, height: 50, child: FilledButton.icon(onPressed: onTap, icon: Icon(icon), label: Text(text))),
    );

Widget codeBox(BuildContext c, String code) => Card(
      child: Padding(
        padding: const EdgeInsets.all(10),
        child: Column(children: [
          SizedBox(height: 90, child: SingleChildScrollView(child: SelectableText(code, textDirection: TextDirection.ltr, style: const TextStyle(fontSize: 11)))),
          Row(mainAxisAlignment: MainAxisAlignment.center, children: [
            TextButton.icon(onPressed: () { Clipboard.setData(ClipboardData(text: code)); toast(c, 'اتنسخ'); }, icon: const Icon(Icons.copy), label: const Text('نسخ')),
            TextButton.icon(onPressed: () => Share.share(code), icon: const Icon(Icons.share), label: const Text('إرسال')),
          ]),
        ]),
      ),
    );

Future<bool> confirm(BuildContext c, String m) async =>
    await showDialog<bool>(
        context: c,
        builder: (x) => AlertDialog(content: Text(m), actions: [
              TextButton(onPressed: () => Navigator.pop(x, false), child: const Text('لأ')),
              FilledButton(onPressed: () => Navigator.pop(x, true), child: const Text('أيوه')),
            ])) ??
    false;
