plugins {
    id("com.android.library")
}

android {
    enableKotlin = false
    namespace = "io.github.joyelliot.hyperpasskeysyncfix.core"
    compileSdk = 37

    defaultConfig {
        minSdk = 34
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
