plugins {
    id("com.android.application")
}

val moduleVersionCode = providers.gradleProperty("MODULE_VERSION_CODE").get().toInt()
val moduleVersionName = providers.gradleProperty("MODULE_VERSION_NAME").get()

android {
    enableKotlin = false
    namespace = "io.github.joyelliot.hyperpasskeysyncfix"
    compileSdk = 37

    defaultConfig {
        applicationId = "io.github.joyelliot.hyperpasskeysyncfix"
        minSdk = 34
        targetSdk = 37
        versionCode = moduleVersionCode
        versionName = moduleVersionName
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":core"))
    compileOnly("io.github.libxposed:api:102.0.0")
}
