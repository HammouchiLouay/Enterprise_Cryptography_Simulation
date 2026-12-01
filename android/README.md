# Meridian Workspace (Android)

Ready-to-install build: `MeridianWorkspace.apk` (Android 10 or newer). Open it on the phone and allow installing from that source when Android asks.

The app is the same workspace as on the PC and the Raspberry Pi. The hub serves the interface over TLS 1.3. It runs in a WebView with the identical screens, presets, animations and in-browser encryption: ECDH P-256 session key, and AES-128/256-GCM per trust level through WebCrypto. The native part, `MainActivity.kt`, adds what a phone needs:

- **Hub discovery:** it listens for the hub's DNS-SD announcement (`_meridian-hub._tcp`) on Wi-Fi and lists the hub. One tap connects. **Enter an address instead** covers networks that block multicast.
- **Pinning:** the hub's self-signed certificate is accepted only if its public key matches the announced key pin (SHA-256 of the SubjectPublicKeyInfo). The app refuses every other certificate and all plain HTTP.
- **Trust on first use:** the first time, the app shows the pin to compare with the hub's console. Afterwards it reconnects without asking. It warns and refuses if that hub ever presents a different key.

## Build

- **Android Studio:** open this folder, then choose **Build → Build APK(s)**.
- **Linux without the SDK:** run `android/build_apk_cli.sh <keystore.p12> <password>`. It uses aapt, dx, zipalign and apksigner from the distribution packages. This is how `MeridianWorkspace.apk` was built.

Sign every version with the same key, so that an update installs over the previous version.
