// برنامج «التراخيص»: جهاز واحد (مفتاحه جوه Android Keystore) + كلمة سر من المالك + 10 تراخيص بالظبط
import 'dart:convert';
import 'dart:io';
import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:path_provider/path_provider.dart';
import 'core.dart';
import 'integrity.dart';
import 'native.dart';
import 'pub.dart';
import 'ui.dart';

const kLimit = 10;

void main() => runApp(MaterialApp(debugShowCheckedModeBanner: false, title: 'التراخيص', theme: appTheme(), builder: rtl, home: const Root()));

/// الحالة المحفوظة موقّعة بمفتاح الجهاز: أي تعديل أو مسح = البرنامج يقفل
class Store {
  static Map<String, dynamic>? data; // {act, records}
  static Map<String, dynamic> cert = {}, pw = {};
  static List<int> certBytes = [], certSig = [];

  static Future<File> _f() async => File('${(await getApplicationSupportDirectory()).path}/state.bin');

  static Future<void> checkAct(String act) async {
    final p = clean(act).split('.');
    if (p.length != 5 || p[0] != 'HZMA1') throw 'كود التفعيل غير صحيح';
    final owner = BigInt.parse(kAppPubHex, radix: 16);
    final cb = unb64u(p[1]), cs = unb64u(p[2]), wb = unb64u(p[3]), ws = unb64u(p[4]);
    if (!rsaVerify([...utf8.encode('HZR-CERT'), 0, ...cb], cs, owner) || !rsaVerify([...utf8.encode('HZ-MPW'), 0, ...wb], ws, owner)) throw 'كود التفعيل غير صالح';
    final c = Map<String, dynamic>.from(jsonDecode(utf8.decode(cb)));
    final w = Map<String, dynamic>.from(jsonDecode(utf8.decode(wb)));
    if (c['k'] != 'M' || w['tid'] != c['tid']) throw 'كود التفعيل غير صالح';
    if (c['dev'] != await Native.deviceId() || c['n'] != await Native.publicKey()) throw 'الكود ده لجهاز تاني';
    cert = c;
    pw = w;
    certBytes = cb;
    certSig = cs;
  }

  /// بيرجّع false لو لسه مفيش تفعيل. بيرمي خطأ لو الملف متلاعب فيه.
  static Future<bool> load() async {
    final f = await _f();
    // لو البرنامج اتقفل وسط الحفظ: النسخة الجديدة لسه في الملف المؤقت
    final t = File('${f.path}.tmp');
    if (await t.exists()) {
      try {
        final x = jsonDecode(jsonDecode(await t.readAsString())['b'] as String);
        if (x['rev'] == await Native.getRev()) await t.rename(f.path);
      } catch (_) {}
    }
    if (!await f.exists()) {
      if (await Native.isUsed()) throw 'بيانات البرنامج ناقصة — البرنامج مقفول';
      return false;
    }
    final j = jsonDecode(await f.readAsString());
    final body = j['b'] as String;
    if (!rsaVerify(utf8.encode('HZ-STATE\u0000$body'), base64Decode(j['s']), BigInt.parse(await Native.publicKey(), radix: 16))) throw 'ملف البيانات متلاعب فيه';
    final d = Map<String, dynamic>.from(jsonDecode(body));
    // العدّاد المحفوظ برّه الملف لازم يطابق: رجوع نسخة قديمة من الملف = قفل
    if (d['rev'] != await Native.getRev()) throw 'البيانات مش آخر نسخة — البرنامج مقفول';
    await checkAct(d['act']);
    data = d;
    return true;
  }

  static Future<void> save() async {
    final rev = await Native.getRev() + 1;
    data!['rev'] = rev;
    final body = jsonEncode(data);
    final sig = await Native.sign(utf8.encode('HZ-STATE\u0000$body'));
    final f = await _f();
    final t = File('${f.path}.tmp');
    await t.writeAsString(jsonEncode({'b': body, 's': base64Encode(sig)}), flush: true);
    await Native.setRev(rev);
    await t.rename(f.path);
  }

  static List get records => data!['records'] as List;
  static int get left => kLimit - records.length;
}

class Root extends StatefulWidget {
  const Root({super.key});
  @override
  State<Root> createState() => _RootState();
}

class _RootState extends State<Root> with WidgetsBindingObserver {
  String stage = 'load', error = '', request = '';
  final act = TextEditingController(), pass = TextEditingController();
  bool busy = false;
  int fails = 0;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _start();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState s) {
    if (s == AppLifecycleState.paused && stage == 'home') setState(() => stage = 'login');
  }

  Future<void> _start() async {
    try {
      if (!await apkIntegrityOk()) throw 'نسخة معدّلة — البرنامج مقفول';
      if (await Store.load()) {
        stage = 'login';
      } else {
        request = 'HZMR1.${b64u(utf8.encode(jsonEncode({'dev': await Native.deviceId(), 'n': await Native.publicKey()})))}';
        stage = 'activate';
      }
    } catch (e) {
      error = '$e';
      stage = 'locked';
    }
    if (mounted) setState(() {});
  }

  Future<void> _activate() async {
    try {
      await Store.checkAct(act.text);
      Store.data = {'act': clean(act.text), 'records': []};
      await Store.save();
      act.clear();
      setState(() => stage = 'login');
    } catch (e) {
      if (mounted) toast(context, e is String ? e : 'كود التفعيل غير صحيح');
    }
  }

  Future<void> _login() async {
    setState(() => busy = true);
    final salt = Store.pw['s'] as String;
    final bytes = List<int>.generate(salt.length ~/ 2, (i) => int.parse(salt.substring(i * 2, i * 2 + 2), radix: 16));
    if (await passHash(pass.text, bytes) == Store.pw['h']) {
      fails = 0;
      stage = 'home';
      pass.clear();
    } else {
      fails++;
      await Future.delayed(Duration(seconds: fails > 3 ? fails * 5 : 1));
      if (mounted) toast(context, 'كلمة السر غلط');
    }
    if (mounted) setState(() => busy = false);
  }

  @override
  Widget build(BuildContext context) {
    if (stage == 'home') return const Home();
    return Scaffold(
      appBar: AppBar(title: const Text('التراخيص')),
      body: ListView(padding: const EdgeInsets.all(20), children: [
        if (stage == 'load') const Center(child: CircularProgressIndicator()),
        if (stage == 'locked') Text('⛔ $error', style: const TextStyle(fontSize: 18)),
        if (stage == 'activate') ...[
          const Text('ابعت «كود الطلب» ده للمالك، والصق كود التفعيل اللي هيرجعلك.'),
          codeBox(context, request),
          field(act, 'كود التفعيل', ltr: true, lines: 3),
          bigButton('تفعيل', _activate),
        ],
        if (stage == 'login') ...[
          const Icon(Icons.lock, size: 70, color: kNavy),
          const SizedBox(height: 14),
          field(pass, 'كلمة السر', pass: true),
          bigButton(busy ? 'لحظة…' : 'دخول', busy ? null : _login, icon: Icons.lock_open),
        ],
      ]),
    );
  }
}

class Home extends StatefulWidget {
  const Home({super.key});
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> {
  final hw = TextEditingController(), name = TextEditingController(), phone = TextEditingController(), amount = TextEditingController(text: '30');
  String unit = 'يوم', code = '';
  bool busy = false;

  Future<void> _issue() async {
    if (busy) return;
    final h = normHw(hw.text);
    final mins = (int.tryParse(amount.text) ?? 0) * kUnits[unit]!;
    final max = Store.cert['m'] as int;
    if (name.text.trim().isEmpty || phone.text.trim().isEmpty || h.length < 6) return toast(context, 'اكتب الاسم والموبايل وكود الجهاز');
    if (mins < 1 || mins > max) return toast(context, 'المدة المسموحة لحد ${max ~/ 1440} يوم');
    if (Store.left <= 0) return toast(context, 'التراخيص خلصت');
    if (Store.records.any((r) => r['hw'] == h)) return toast(context, 'الجهاز ده خد ترخيص قبل كده (من السجل تقدر تنسخه)');
    setState(() => busy = true);
    try {
      if (!await confirm(context, 'هيتخصم ترخيص من الـ $kLimit. نكمّل؟')) return;
      final now = DateTime.now().toUtc();
      final slot = Store.records.length + 1;
      final certHash = sha256.convert(Store.certSig).toString().substring(0, 16);
      final lic = utf8.encode(jsonEncode({'c': certHash, 't': Store.cert['tid'], 'h': h, 's': fmtUtc(now), 'd': mins, 'q': slot}));
      final rec = {'name': name.text.trim(), 'phone': phone.text.trim(), 'hw': h, 'slot': slot, 'at': showDate(now), 'dur': '${amount.text} $unit', 'code': ''};
      Store.records.add(rec); // الخانة بتتحجز وتتحفظ قبل التوقيع
      await Store.save();
      final sig = await Native.sign([...utf8.encode('HZR-LIC'), 0, ...sha256.convert(Store.certSig).bytes, ...lic]);
      rec['code'] = 'HZV1.${b64u(Store.certBytes)}.${b64u(Store.certSig)}.${b64u(lic)}.${b64u(sig)}';
      await Store.save();
      code = rec['code'] as String;
    } catch (_) {
      if (mounted) toast(context, 'حصلت مشكلة، اقفل البرنامج وافتحه');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('التراخيص')),
        body: ListView(padding: const EdgeInsets.all(14), children: [
          Card(color: kNavy, child: Padding(padding: const EdgeInsets.all(18), child: Text('المتبقي: ${Store.left} من $kLimit', textAlign: TextAlign.center, style: const TextStyle(color: kGold, fontSize: 24, fontWeight: FontWeight.bold)))),
          if (Store.left > 0) ...[
            field(hw, 'كود جهاز العميل', ltr: true),
            field(name, 'اسم العميل'),
            field(phone, 'رقم الموبايل', type: TextInputType.phone),
            Row(children: [
              Expanded(child: field(amount, 'المدة', type: TextInputType.number)),
              const SizedBox(width: 8),
              Expanded(child: Padding(padding: const EdgeInsets.only(bottom: 10), child: DropdownButtonFormField<String>(value: unit, isExpanded: true, items: [for (final u in kUnits.keys) DropdownMenuItem(value: u, child: Text(u))], onChanged: (v) => setState(() => unit = v!)))),
            ]),
            bigButton(busy ? 'لحظة…' : 'إصدار الترخيص', busy ? null : _issue, icon: Icons.vpn_key),
          ],
          if (code.isNotEmpty) codeBox(context, code),
          const Divider(),
          for (final r in Store.records.reversed)
            Card(child: ExpansionTile(title: Text('${r['slot']}) ${r['name']} — ${r['phone']}'), subtitle: Text('${r['dur']} • ${r['at']}'), children: [
              if ((r['code'] as String).isNotEmpty) codeBox(context, r['code']) else const Text('الخانة اتحجزت وماكملتش'),
            ])),
        ]),
      );
}
