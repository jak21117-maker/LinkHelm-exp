plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.linkhelm.exp"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.linkhelm.exp"
        minSdk = 24
        targetSdk = 35
        versionCode = 91
        versionName = "v0.6.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            // v1.5.42: arm64-v8a only (same approach as the Karing mobile client; ship the mainstream ABI).
            // The original 4 ABIs each shipped a libgojni.so (tun2socks AAR), wasting ~36MB compressed
            // size; all physical phones since 2019 are arm64. Split a separate build for old devices/emulators if needed.
            abiFilters.addAll(listOf("arm64-v8a"))
        }
    }

    // beta0.4.0: the release APK is built UNSIGNED here and signed by the CI
    // workflow with the SAME keystore as the main LinkHelm app
    // (ci/debug.keystore, alias androiddebugkey, SHA-256 9E:48:BA:9F:...:C4:B1),
    // exactly as LinkHelm itself is released. Sharing that certificate means
    // the installer recognizes exp and the main app as the same developer
    // identity — no "developer identity unverified" warning for an unknown signer.
    // For a local signed build, run: apksigner sign --ks ci/debug.keystore
    // --ks-pass pass:android --key-pass pass:android --out <out>.apk
    // app/build/outputs/apk/release/app-release-unsigned.apk
    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    kotlinOptions {
        jvmTarget = "11"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.material)
    implementation(libs.androidx.activity)
    implementation(libs.androidx.constraintlayout)
    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)


    // Local AAR library - lwIP engine (hev-socks5-tunnel, official 2.19.1 build).
    // beta1.0.5: replaces tun2socks entirely. The JNI class hev.htproxy.TProxyService
    // receives the VpnService TUN fd and runs the lwIP PCB stack (TCP/UDP/DNS in one
    // kernel) — see Myvpnservicetun2socks.kt and DEPENDENCY_LOCK.md.
    implementation(files("libs/hev-socks5-tunnel.aar"))

    val composeBom = platform("androidx.compose:compose-bom:2024.02.00")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.8.2")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.7.0")
    implementation("androidx.compose.material:material-icons-extended")
}
