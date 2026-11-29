@@PACKAGE@@

import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.interfaces.RSAPublicKey

class MainActivity : FlutterActivity() {
    private val alias = "hz_licenses_key"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)   // منع تصوير الشاشة
    }

    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    // المفتاح بيتولد جوه مخزن أندرويد الآمن ومبيطلعش منه
    private fun ensureKey(): KeyStore {
        val ks = store()
        if (!ks.containsAlias(alias)) {
            val g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
            g.initialize(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setKeySize(2048)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                .build())
            g.generateKeyPair()
        }
        return store()
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "lic/native").setMethodCallHandler { call, result ->
            try {
                val prefs = getSharedPreferences("hz_s", Context.MODE_PRIVATE)
                when (call.method) {
                    "certs" -> result.success(certs())
                    "deviceId" -> result.success(Settings.Secure.getString(contentResolver, Settings.Secure.ANDROID_ID))
                    "publicKey" -> {
                        val k = ensureKey().getCertificate(alias).publicKey as RSAPublicKey
                        result.success(k.modulus.toString(16))
                    }
                    "sign" -> {
                        val s = java.security.Signature.getInstance("SHA256withRSA")
                        s.initSign(ensureKey().getKey(alias, null) as PrivateKey)
                        s.update(call.arguments as ByteArray)
                        result.success(s.sign())
                    }
                    "getRev" -> result.success(prefs.getInt("rev", 0))
                    "setRev" -> {
                        if (prefs.edit().putInt("rev", call.arguments as Int).commit()) result.success(null)
                        else result.error("ERR", "save failed", null)
                    }
                    else -> result.notImplemented()
                }
            } catch (e: Exception) {
                result.error("ERR", e.message, null)
            }
        }
    }

    private fun certs(): List<String> {
        val sigs: Array<Signature> = if (Build.VERSION.SDK_INT >= 28) {
            packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo?.apkContentsSigners ?: emptyArray()
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNATURES).signatures ?: emptyArray()
        }
        return sigs.map { s -> MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { b -> "%02x".format(b) } }
    }
}
