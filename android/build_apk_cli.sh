#!/usr/bin/env bash
# Build MeridianWorkspace.apk on Linux without Android Studio or the Android SDK manager.
# Android Studio users can ignore this and use Build > Build APK(s) instead.
#
# Needs: sudo apt install aapt zipalign apksigner dalvik-exchange gradle openjdk-17-jdk
# Usage: android/build_apk_cli.sh <keystore.p12> <keystore-password> [out.apk]
#
# Pipeline: aapt (resources) -> kotlinc/javac via Gradle (against android.jar) -> dx (dex)
#           -> zipalign -> apksigner (v2 + v3 signatures).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
keystore="$1"; password="$2"; out="${3:-$here/MeridianWorkspace.apk}"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
main="$here/app/src/main"
jars="${ANDROID_JARS:-$HOME/.cache/meridian-android-jars}"
mkdir -p "$jars"
# Compile-time framework stubs. Resources link against API 28 (aapt 1 reads it); code compiles against API 35.
for api in 28 35; do
  [ -s "$jars/android-$api.jar" ] || curl -fsSL -o "$jars/android-$api.jar" \
    "https://raw.githubusercontent.com/Reginer/aosp-android-jar/main/android-$api/android.jar"
done

version_code=$(sed -n 's/.*versionCode = \([0-9]*\).*/\1/p' "$here/app/build.gradle.kts")
version_name=$(sed -n 's/.*versionName = "\(.*\)".*/\1/p' "$here/app/build.gradle.kts")
target_sdk=$(sed -n 's/.*targetSdk = \([0-9]*\).*/\1/p' "$here/app/build.gradle.kts")
sed "s#<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\">#<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.meridian.securechat\" android:versionCode=\"$version_code\" android:versionName=\"$version_name\">\n    <uses-sdk android:minSdkVersion=\"29\" android:targetSdkVersion=\"$target_sdk\" />#" \
  "$main/AndroidManifest.xml" > "$work/AndroidManifest.xml"
mkdir -p "$work/gen" "$work/compile"
aapt package -f -m -J "$work/gen" -M "$work/AndroidManifest.xml" -S "$main/res" -I "$jars/android-28.jar" -F "$work/res.apk"

cat > "$work/compile/settings.gradle.kts" <<'EOF'
rootProject.name = "apkcompile"
EOF
cat > "$work/compile/build.gradle.kts" <<'EOF'
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
plugins { kotlin("jvm") version "2.0.21" }
repositories { mavenCentral() }
val androidJar = providers.gradleProperty("androidJar").get()
dependencies { compileOnly(files(androidJar)) }
sourceSets["main"].java.setSrcDirs(listOf(providers.gradleProperty("appSrc").get(), providers.gradleProperty("genSrc").get()))
sourceSets["main"].kotlin.setSrcDirs(listOf(providers.gradleProperty("appSrc").get(), providers.gradleProperty("genSrc").get()))
kotlin { compilerOptions {
    jvmTarget.set(JvmTarget.JVM_1_8)
    // dx predates desugaring, so lambdas become classes and string concatenation stays inline.
    freeCompilerArgs.addAll("-Xlambdas=class", "-Xsam-conversions=class", "-Xstring-concat=inline")
} }
tasks.withType<JavaCompile> { sourceCompatibility = "1.8"; targetCompatibility = "1.8"; options.bootstrapClasspath = files(androidJar) }
tasks.register<Copy>("runtimeJars") { from(configurations.runtimeClasspath); into(layout.buildDirectory.dir("runtime")) }
EOF
(cd "$work/compile" && gradle -q --no-daemon compileKotlin compileJava runtimeJars \
  -PandroidJar="$jars/android-35.jar" -PappSrc="$main/java" -PgenSrc="$work/gen")

mkdir -p "$work/classes"
cp -r "$work/compile/build/classes/kotlin/main/." "$work/compile/build/classes/java/main/." "$work/classes/"
(cd "$work/classes" && unzip -qo "$work"/compile/build/runtime/kotlin-stdlib-*.jar -x 'META-INF/*')
rm -rf "$work/classes/META-INF"
dalvik-exchange --dex --min-sdk-version=26 --output="$work/classes.dex" "$work/classes"

cp "$work/res.apk" "$work/unsigned.apk"
(cd "$work" && zip -q unsigned.apk classes.dex)
zipalign -f -p 4 "$work/unsigned.apk" "$work/aligned.apk"
apksigner sign --ks "$keystore" --ks-pass "pass:$password" --v2-signing-enabled true --v3-signing-enabled true \
  --min-sdk-version 24 --out "$out" "$work/aligned.apk"
apksigner verify "$out"
echo "Built $out"
