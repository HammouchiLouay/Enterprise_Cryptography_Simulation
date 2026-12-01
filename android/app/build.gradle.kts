plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.meridian.securechat"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.meridian.securechat"
        // API 29 (Android 10) is the first release with TLS 1.3 enabled in the platform stack.
        minSdk = 29
        // 34 keeps the classic (non edge-to-edge) window on Android 15.
        targetSdk = 34
        versionCode = 3
        versionName = "2.1"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}
