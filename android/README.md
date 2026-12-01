# Meridian Secure Chat (Android)

This native Android client signs in to an Enterprise Simulator hub over TLS 1.3, using the same protocol as the PC browser and the Raspberry Pi client. See [PROTOCOL.md](../PROTOCOL.md) for the protocol.

| Part | Where | What it does |
| --- | --- | --- |
| Protocol core (Java, no dependencies) | `app/src/main/java/com/meridian/securechat/core/` | Implements the protocol. `Crypto` does ECDH P-256 through `java.security`, HKDF-SHA256 over `HmacSHA256`, and AES-GCM through `javax.crypto`. `HubClient` handles TLS 1.3 with a SHA-256 pin of the hub certificate, Meridian SSO and Corvane SAML sign-in, and the envelopes. |
| UI (Kotlin) | `app/src/main/java/com/meridian/securechat/MainActivity.kt` | Shows the sign-in screen, a channel picker with each route's level and cipher, chat bubbles with initials avatars, and the Level 3 egress confirmation. It refreshes every 3 seconds. |

The protocol core is the same code that `test_interop.py` compiles with a desktop JDK. That test checks it against `interop/vectors.json` and chats through a live hub with the Python clients.

## Build

Requirements: Android Studio (Ladybug or newer), or the Android SDK with Gradle 8.9 or newer. The phone needs Android 10 or newer (API 29), the first release with TLS 1.3 in the platform.

1. In Android Studio, open the `android/` folder (**File → Open**). Let it sync. It downloads Gradle and the Android Gradle Plugin the first time.
2. Choose **Build → Build App Bundle(s) / APK(s) → Build APK(s)**. The debug APK is written to `app/build/outputs/apk/debug/app-debug.apk`.
3. Install it on the phone over USB with the Run button. Alternatively, use `adb install app-debug.apk`.

The repository does not include the `gradlew` wrapper script. Android Studio does not need it. To build from a terminal, run `gradle wrapper` once in `android/`.

## Use

1. Start a hub on the LAN: `Start_Enterprise_Hub.bat` on the PC, or `./start_pi_hub.sh` on the Raspberry Pi. It prints the hub addresses and the certificate fingerprint.
2. On the phone, enter:
   - the hub address, for example `192.168.1.20:55443`
   - the fingerprint, for example `AB:CD:…` (copy all 64 hex digits)
   - a worker's email and lab password
3. Corvane Logistics staff tick **I work for Corvane Logistics**. The app then runs the SAML 2.0 flow against the Corvane identity provider instead of Meridian SSO.

The app trusts only the pinned certificate, so it needs no certificate import on the phone. It refuses anything other than TLS 1.3 and allows no plain HTTP.
