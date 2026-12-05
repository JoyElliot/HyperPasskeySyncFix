plugins {
    id("com.android.library")
}

android {
    enableKotlin = false
    namespace = "dev.localtest.xiaomicloudsync.core"
    compileSdk = 37

    defaultConfig {
        minSdk = 34
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
