// برنامج المالك: كلمة سر واحدة + مفتاحك متشفّر + إصدار تراخيص + سجل العملاء + تفعيل برنامج «التراخيص»
import 'dart:convert';
import 'dart:io';
import 'package:cryptography/cryptography.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:path_provider/path_provider.dart';
import 'package:share_plus/share_plus.dart';
import 'core.dart';
import 'integrity.dart';
import 'pub.dart';
import 'ui.dart';

// كلمة سر المالك ثابتة (متخزنة كبصمة PBKDF2 مش كنص)
const kOwnerSalt = '4a209a6ae20020615e32766d716a685a';
const kOwnerHash = 'a57417289a4d516deea90893a0c886e360770197924e47244c4af5e47032dbb3';

void main() => runApp(MaterialApp(
    debugShowCheckedModeBanner: false, title: 'تراخيص المالك', theme: appTheme(), builder: rtl, home: const Gate()));

/// كل البيانات (المفاتيح + السجل) في ملف واحد متشفّر AES-GCM بمفتاح من كلمة السر
class Vault {
  static Map<String, dynamic> data = {};
  static SecretKey? _key;
  static List<int> _salt = [];
  static final _aes = AesGcm.with256bits();
  static Future<File> file() async => File('${(await getApplicationSupportDirectory()).path}/vault.bin');
  static Future<SecretKey> _derive(String p, List<int> salt) =>
      Pbkdf2(macAlgorithm: Hmac.sha256(), iterations: 150000, bits: 256).deriveKey(secretKey: SecretKey(utf8.encode(p)), nonce: salt);

  static Future<void> create(String pass) async {
    _salt = rnd(16);
    _key = await _derive(pass, _salt);
    data = {'keys': null, 'records': [], 'marketers': []};
    await save();
  }

  static Future<void> open(String pass, [String? raw]) async {
    final j = jsonDecode(raw ?? await (await file()).readAsString());
    final salt = base64Decode(j['s']);
    final key = await _derive(pass, salt);
    final box = SecretBox(base64Decode(j['c']), nonce: base64Decode(j['n']), mac: Mac(base64Decode(j['m'])));
    final clear = await _aes.decrypt(box, secretKey: key);
    data = Map<String, dynamic>.from(jsonDecode(utf8.decode(clear)));
    _salt = salt;
    _key = key;
  }

  static Future<void> save() async {
    final box = await _aes.encrypt(utf8.encode(jsonEncode(data)), secretKey: _key!);
    final f = await file();
    final t = File('${f.path}.tmp');
    await t.writeAsString(jsonEncode({'s': base64Encode(_salt), 'n': base64Encode(box.nonce), 'c': base64Encode(box.cipherText), 'm': base64Encode(box.mac.bytes)}), flush: true);
    await t.rename(f.path);
  }

  static void lock() {
    data = {};
    _key = null;
  }

  static List get records => data['records'] as List;
  static List get marketers => data['marketers'] as List;
  static List<BigInt> keyOf(String kind) {
    final k = data['keys'][kind];
    return [BigInt.parse(k['n'], radix: 16), BigInt.parse(k['d'], radix: 16)];
  }
}

class Gate extends StatefulWidget {
  const Gate({super.key});
  @override
  State<Gate> createState() => _GateState();
}

class _GateState extends State<Gate> {
  final p1 = TextEditingController();
  bool? exists;
  bool busy = false, intact = true;
  int fails = 0;

  @override
  void initState() {
    super.initState();
    () async {
      intact = await apkIntegrityOk();
      final e = await (await Vault.file()).exists();
      if (mounted) setState(() => exists = e);
    }();
  }

  Future<void> _go() async {
    setState(() => busy = true);
    try {
      if (exists!) {
        await Vault.open(p1.text);
      } else {
        final salt = List<int>.generate(kOwnerSalt.length ~/ 2, (i) => int.parse(kOwnerSalt.substring(i * 2, i * 2 + 2), radix: 16));
        if (await passHash(p1.text, salt) != kOwnerHash) throw 'كلمة السر غلط';
        await Vault.create(p1.text);
        exists = true;
      }
      fails = 0;
      p1.clear();
      if (mounted) await Navigator.push(context, MaterialPageRoute(builder: (_) => const Home()));
      Vault.lock();
    } catch (e) {
      fails++;
      await Future.delayed(Duration(seconds: fails > 3 ? fails * 3 : 1));
      if (mounted) toast(context, e is String ? e : 'كلمة السر غلط');
    }
    if (mounted) setState(() => busy = false);
  }

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('تراخيص المالك')),
        body: !intact
            ? const Center(child: Text('نسخة معدّلة — البرنامج مقفول'))
            : exists == null
                ? const Center(child: CircularProgressIndicator())
                : ListView(padding: const EdgeInsets.all(20), children: [
                    const Icon(Icons.admin_panel_settings, size: 80, color: kNavy),
                    const SizedBox(height: 16),
                    const SizedBox(height: 10),
                    field(p1, 'كلمة السر', pass: true),
                    bigButton(busy ? 'لحظة…' : 'دخول', busy ? null : _go, icon: Icons.lock_open),
                  ]),
      );
}

class Home extends StatefulWidget {
  const Home({super.key});
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> with WidgetsBindingObserver {
  int tab = 0;
  bool picking = false;
  DateTime? paused;
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  // قفل تلقائي بعد 3 دقايق في الخلفية
  @override
  void didChangeAppLifecycleState(AppLifecycleState s) {
    if (s == AppLifecycleState.paused) paused = DateTime.now();
    if (s == AppLifecycleState.resumed && paused != null && DateTime.now().difference(paused!).inMinutes >= 3) {
      Navigator.of(context).popUntil((r) => r.isFirst);
    }
  }

  @override
  Widget build(BuildContext context) {
    final ready = Vault.data['keys'] != null;
    return Scaffold(
      appBar: AppBar(title: Text(['ترخيص جديد', 'السجل', 'التراخيص (التفعيل)', 'الإعدادات'][tab])),
      body: !ready && tab != 3
          ? const Center(child: Padding(padding: EdgeInsets.all(24), child: Text('الأول استورد ملف المفتاح من «الإعدادات»')))
          : [const IssuePage(), const RecordsPage(), const MarketerPage(), SettingsPage(onChanged: () => setState(() {}))][tab],
      bottomNavigationBar: NavigationBar(selectedIndex: tab, onDestinationSelected: (i) => setState(() => tab = i), destinations: const [
        NavigationDestination(icon: Icon(Icons.vpn_key), label: 'إصدار'),
        NavigationDestination(icon: Icon(Icons.list_alt), label: 'السجل'),
        NavigationDestination(icon: Icon(Icons.phonelink_lock), label: 'التراخيص'),
        NavigationDestination(icon: Icon(Icons.settings), label: 'الإعدادات'),
      ]),
    );
  }
}

class IssuePage extends StatefulWidget {
  const IssuePage({super.key});
  @override
  State<IssuePage> createState() => _IssuePageState();
}

class _IssuePageState extends State<IssuePage> {
  final name = TextEditingController(), phone = TextEditingController(), hw = TextEditingController(), note = TextEditingController();
  final amount = TextEditingController(text: '1'), seq = TextEditingController(text: '1'), prev = TextEditingController();
  String kind = 'app', unit = 'سنة (365 يوم)', code = '';
  bool life = false;

  void _autoSeq() {
    var top = 0;
    String last = '';
    for (final r in Vault.records) {
      if (r['hw'] == normHw(hw.text) && r['kind'] == kind && r['seq'] >= top) {
        top = r['seq'];
        last = r['code'];
        if (name.text.isEmpty) name.text = r['name'];
        if (phone.text.isEmpty) phone.text = r['phone'];
      }
    }
    seq.text = '${top + 1}';
    prev.text = kind == 'hareef' ? last : '';
    setState(() => code = '');
  }

  Future<void> _issue() async {
    final h = normHw(hw.text), n = int.tryParse(seq.text) ?? 0;
    final mins = (int.tryParse(amount.text) ?? 0) * kUnits[unit]!;
    if (name.text.trim().isEmpty || phone.text.trim().isEmpty || h.length < 6) return toast(context, 'اكتب الاسم والموبايل وكود الجهاز');
    if (n < 1) return toast(context, 'رقم الترخيص غلط');
    if (!life && (mins < 1 || mins > kMaxMinutes)) return toast(context, 'المدة غلط');
    if (kind == 'hareef' && n > 1 && prev.text.trim().isEmpty) return toast(context, 'تجديد الحريف محتاج الكود القديم');
    if (life && !await confirm(context, 'ترخيص مدى الحياة لـ ${name.text}؟ مينفعش يتلغي بعد ما يتفعّل بدون نت.')) return;
    final now = DateTime.now().toUtc();
    final payload = <String, dynamic>{'v': kind == 'app' ? 2 : 1, 'h': h, 'n': n, 's': fmtUtc(now), if (life) 'lt': 1 else 'd': mins, 'i': note.text.trim().characters.take(24).toString()};
    if (kind == 'hareef') payload['p'] = n > 1 ? sha16(clean(prev.text)) : '';
    final k = Vault.keyOf(kind);
    final body = utf8.encode(jsonEncode(payload));
    final c = '${kind == 'app' ? 'HZ2' : 'HZA1'}.${b64u(body)}.${b64u(rsaSign(body, k[0], k[1]))}';
    Vault.records.insert(0, {
      'name': name.text.trim(), 'phone': phone.text.trim(), 'hw': h, 'kind': kind, 'seq': n, 'at': showDate(now),
      'dur': life ? 'مدى الحياة' : '${amount.text} $unit', 'end': life ? '—' : showDate(now.add(Duration(minutes: mins))), 'note': note.text.trim(), 'code': c,
    });
    await Vault.save();
    if (mounted) setState(() => code = c);
  }

  @override
  Widget build(BuildContext context) => ListView(padding: const EdgeInsets.all(14), children: [
        SegmentedButton<String>(
            segments: const [ButtonSegment(value: 'app', label: Text('البرنامج')), ButtonSegment(value: 'hareef', label: Text('الحريف'))],
            selected: {kind},
            onSelectionChanged: (s) { kind = s.first; _autoSeq(); }),
        const SizedBox(height: 10),
        field(hw, 'كود جهاز العميل', ltr: true, onChanged: (_) => _autoSeq()),
        field(name, 'اسم العميل'),
        field(phone, 'رقم الموبايل', type: TextInputType.phone),
        field(note, 'ملاحظة'),
        SwitchListTile(title: const Text('♾️ مدى الحياة'), value: life, onChanged: (v) => setState(() => life = v)),
        if (!life)
          Row(children: [
            Expanded(child: field(amount, 'المدة', type: TextInputType.number)),
            const SizedBox(width: 8),
            Expanded(child: Padding(padding: const EdgeInsets.only(bottom: 10), child: DropdownButtonFormField<String>(value: unit, isExpanded: true, items: [for (final u in kUnits.keys) DropdownMenuItem(value: u, child: Text(u))], onChanged: (v) => setState(() => unit = v!)))),
          ]),
        field(seq, 'رقم الترخيص (لو العميل عنده تراخيص قديمة من برّه البرنامج اكتب رقم أعلى)', type: TextInputType.number),
        if (kind == 'hareef') field(prev, 'كود الحريف القديم (للتجديد)', ltr: true, lines: 2),
        bigButton('إصدار الترخيص', _issue, icon: Icons.vpn_key),
        if (code.isNotEmpty) codeBox(context, code),
      ]);
}

class RecordsPage extends StatefulWidget {
  const RecordsPage({super.key});
  @override
  State<RecordsPage> createState() => _RecordsPageState();
}

class _RecordsPageState extends State<RecordsPage> {
  final q = TextEditingController();
  @override
  Widget build(BuildContext context) {
    final list = Vault.records.where((r) => '${r['name']} ${r['phone']} ${r['hw']}'.toLowerCase().contains(q.text.trim().toLowerCase())).toList();
    return Column(children: [
      Padding(padding: const EdgeInsets.fromLTRB(12, 12, 12, 0), child: field(q, 'بحث بالاسم / الموبايل / كود الجهاز (${list.length})', onChanged: (_) => setState(() {}))),
      Expanded(
          child: ListView.builder(
              itemCount: list.length,
              itemBuilder: (c, i) {
                final r = list[i];
                return Card(
                    child: ExpansionTile(title: Text('${r['name']} — ${r['phone']}'), subtitle: Text('${r['kind'] == 'app' ? 'البرنامج' : 'الحريف'} #${r['seq']} • ${r['dur']} • ${r['at']}'), children: [
                  Text('الجهاز: ${r['hw']}\nينتهي (UTC): ${r['end']}\n${r['note']}'),
                  codeBox(c, r['code']),
                ]));
              })),
    ]);
  }
}

class MarketerPage extends StatefulWidget {
  const MarketerPage({super.key});
  @override
  State<MarketerPage> createState() => _MarketerPageState();
}

class _MarketerPageState extends State<MarketerPage> {
  final req = TextEditingController(), name = TextEditingController(), phone = TextEditingController(), pass = TextEditingController();
  final maxDays = TextEditingController(text: '365');
  String code = '';
  bool busy = false;

  Future<void> _make() async {
    Map r;
    try {
      final p = clean(req.text).split('.');
      if (p.length != 2 || p[0] != 'HZMR1') throw 0;
      r = jsonDecode(utf8.decode(unb64u(p[1])));
      if ((r['dev'] as String).length != 32 || BigInt.parse(r['n'], radix: 16).bitLength < 2048) throw 0;
    } catch (_) {
      return toast(context, 'كود الطلب غير صحيح');
    }
    final days = int.tryParse(maxDays.text) ?? 0;
    if (name.text.trim().isEmpty || phone.text.trim().isEmpty) return toast(context, 'اكتب الاسم والموبايل');
    if (pass.text.length < 6) return toast(context, 'كلمة سره لازم 6 حروف أو أكتر');
    if (days < 1 || days > 36500) return toast(context, 'أقصى مدة غلط');
    final dup = Vault.marketers.any((m) => m['dev'] == r['dev'] || m['phone'] == phone.text.trim());
    if (dup && !await confirm(context, '⚠️ الجهاز ده أو الرقم ده اتفعّل قبل كده. تفعيل جديد = 10 تراخيص جديدة. متأكد؟')) return;
    setState(() => busy = true);
    final now = DateTime.now().toUtc();
    final tid = hexOf(rnd(8));
    final cert = utf8.encode(jsonEncode({
      'tid': tid, 'rs': name.text.trim().characters.take(24).toString(), 'pk': 'M-$tid', 'n': r['n'], 'e': 65537, 'm': days * 1440,
      'nb': fmtUtc(now.subtract(const Duration(days: 2))), 'na': fmtUtc(now.add(const Duration(days: 3650))), 'k': 'M', 'q': 10, 'dev': r['dev'],
    }));
    final k = Vault.keyOf('app');
    final certSig = rsaSign([...utf8.encode('HZR-CERT'), 0, ...cert], k[0], k[1]);
    final salt = rnd(16);
    final pw = utf8.encode(jsonEncode({'tid': tid, 's': hexOf(salt), 'h': await passHash(pass.text, salt)}));
    final pwSig = rsaSign([...utf8.encode('HZ-MPW'), 0, ...pw], k[0], k[1]);
    final c = 'HZMA1.${b64u(cert)}.${b64u(certSig)}.${b64u(pw)}.${b64u(pwSig)}';
    Vault.marketers.insert(0, {'name': name.text.trim(), 'phone': phone.text.trim(), 'dev': r['dev'], 'tid': tid, 'days': days, 'at': showDate(now), 'code': c});
    await Vault.save();
    pass.clear();
    if (mounted) setState(() { code = c; busy = false; });
  }

  @override
  Widget build(BuildContext context) => ListView(padding: const EdgeInsets.all(14), children: [
        const Text('الصق «كود الطلب» اللي طالع من برنامج التراخيص. التفعيل شغّال على الجهاز ده بس، وحده 10 تراخيص.'),
        const SizedBox(height: 10),
        field(req, 'كود الطلب', ltr: true, lines: 3),
        field(name, 'الاسم'),
        field(phone, 'رقم الموبايل', type: TextInputType.phone),
        field(pass, 'كلمة السر اللي هتديهاله', ltr: true),
        field(maxDays, 'أقصى مدة للترخيص اللي يطلعه (بالأيام)', type: TextInputType.number),
        bigButton(busy ? 'لحظة…' : 'إصدار كود التفعيل', busy ? null : _make, icon: Icons.verified_user),
        if (code.isNotEmpty) codeBox(context, code),
        const Divider(),
        for (final m in Vault.marketers)
          Card(child: ExpansionTile(title: Text('${m['name']} — ${m['phone']}'), subtitle: Text('${m['at']} • أقصى ${m['days']} يوم'), children: [codeBox(context, m['code'])])),
      ]);
}

class SettingsPage extends StatelessWidget {
  const SettingsPage({super.key, required this.onChanged});
  final VoidCallback onChanged;

  Future<String?> _pick() async {
    final r = await FilePicker.platform.pickFiles(withData: true);
    final b = r?.files.single.bytes;
    return b == null ? null : utf8.decode(b).replaceFirst('\uFEFF', '');
  }

  Future<void> _importKeys(BuildContext c) async {
    try {
      final t = await _pick();
      if (t == null) return;
      final j = jsonDecode(t);
      for (final e in {'app': kAppPubHex, 'hareef': kHzaPubHex}.entries) {
        if (BigInt.parse(j[e.key]['n'], radix: 16) != BigInt.parse(e.value, radix: 16)) throw 'المفتاح ده مش بتاع برنامجك (${e.key})';
        final n = BigInt.parse(j[e.key]['n'], radix: 16), d = BigInt.parse(j[e.key]['d'], radix: 16);
        if (!rsaVerify([1, 2, 3], rsaSign([1, 2, 3], n, d), n)) throw 'المفتاح الخاص مش مطابق (${e.key})';
      }
      Vault.data['keys'] = j;
      await Vault.save();
      if (c.mounted) toast(c, 'المفتاح اتحفظ متشفّر ✅ امسح الملف الأصلي من التنزيلات');
      onChanged();
    } catch (e) {
      if (c.mounted) toast(c, e is String ? e : 'ملف المفتاح غير صحيح');
    }
  }

  Future<void> _restore(BuildContext c) async {
    final t = await _pick();
    if (t == null || !c.mounted) return;
    final pc = TextEditingController();
    final ok = await showDialog<bool>(context: c, builder: (x) => AlertDialog(title: const Text('كلمة سر النسخة'), content: field(pc, 'كلمة السر', pass: true), actions: [FilledButton(onPressed: () => Navigator.pop(x, true), child: const Text('استرجاع'))]));
    if (ok != true) return;
    try {
      await Vault.open(pc.text, t);
      await Vault.save();
      if (c.mounted) toast(c, 'اترجعت النسخة ✅');
      onChanged();
    } catch (_) {
      if (c.mounted) toast(c, 'كلمة السر أو الملف غلط');
    }
  }

  @override
  Widget build(BuildContext context) => ListView(padding: const EdgeInsets.all(16), children: [
        Text(Vault.data['keys'] == null ? '❌ المفتاح لسه ماتستوردش' : '✅ المفتاح محفوظ ومتشفّر'),
        bigButton('استيراد ملف المفتاح (keygen_private_keys.json)', () => _importKeys(context), icon: Icons.key),
        bigButton('نسخة احتياطية متشفّرة (المفتاح + السجل)', () async => Share.shareXFiles([XFile((await Vault.file()).path)], text: 'نسخة احتياطية'), icon: Icons.backup),
        bigButton('استرجاع نسخة احتياطية', () => _restore(context), icon: Icons.restore),
        bigButton('قفل البرنامج', () => Navigator.of(context).popUntil((r) => r.isFirst), icon: Icons.lock),
      ]);
}
