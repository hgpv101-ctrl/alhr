#!/bin/bash
# الاستخدام من جوه فولدر التطبيق:  ../tool/build.sh <project_name> <الاسم الظاهر>
set -e
flutter create . --platforms=android --org com.hareef --project-name "$1"
rm -rf test
M=android/app/src/main/AndroidManifest.xml
LABEL="$2" perl -pi -e 's#android:label="[^"]*"#android:label="$ENV{LABEL}" android:allowBackup="false" android:fullBackupContent="false"#' $M
F=$(find android/app/src/main -name MainActivity.kt | head -1)
PKG=$(grep -m1 '^package ' "$F")
sed "s#@@PACKAGE@@#$PKG#" ../tool/MainActivity.kt.tpl > "$F"
cp ../tool/signing.p12 android/app/signing.p12
if [ -f android/app/build.gradle.kts ]; then
cat >> android/app/build.gradle.kts <<'G'

android {
    signingConfigs {
        getByName("debug") {
            storeFile = file("signing.p12")
            storeType = "pkcs12"
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
        }
    }
}
G
cat >> android/build.gradle.kts <<'G'

subprojects {
    if (project.name != "app") {
        val applyFix: Project.() -> Unit = {
            extensions.findByName("android")?.withGroovyBuilder { setProperty("compileSdk", 36) }
        }
        if (project.state.executed) { project.applyFix() } else { project.afterEvaluate { project.applyFix() } }
    }
}
G
else
cat >> android/app/build.gradle <<'G'

android {
    signingConfigs {
        debug {
            storeFile file("signing.p12")
            storeType "pkcs12"
            storePassword "android"
            keyAlias "androiddebugkey"
            keyPassword "android"
        }
    }
}
G
fi
flutter pub get
flutter build apk --release --obfuscate --split-debug-info=build/symbols
