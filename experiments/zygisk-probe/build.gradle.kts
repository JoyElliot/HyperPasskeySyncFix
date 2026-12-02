import java.util.zip.ZipFile

plugins {
    id("com.android.application") version "9.2.1"
}

val probeAbis = listOf("arm64-v8a", "armeabi-v7a")

android {
    namespace = "dev.localtest.hpsf.probe"
    compileSdk = 37
    enableKotlin = false
    ndkVersion = "26.1.10909125"

    defaultConfig {
        applicationId = namespace
        minSdk = 34
        targetSdk = 37
        versionCode = 1
        versionName = "1"
        ndk { abiFilters += probeAbis }
        externalNativeBuild.cmake {
            arguments += "-DPROBE_JDK_INCLUDE=${System.getProperty("java.home")}/include"
        }
    }
    buildTypes {
        release {
            applicationIdSuffix = ".control"
            signingConfig = signingConfigs.getByName("debug")
        }
    }
    externalNativeBuild.cmake {
        path = file("src/main/cpp/CMakeLists.txt")
        version = "3.22.1"
    }
    packaging.jniLibs.useLegacyPackaging = true
}

val debugApk = layout.buildDirectory.file("outputs/apk/debug/${project.name}-debug.apk")
tasks.register<Zip>("probeZip") {
    dependsOn("assembleDebug")
    archiveFileName = "hpsf-zygisk-probe.zip"
    destinationDirectory = layout.buildDirectory.dir("outputs/zygisk")
    from("module/module.prop")
    from(zipTree(debugApk)) {
        include("lib/*/libhpsf_marker.so")
        eachFile { path = "zygisk/${relativePath.segments[1]}.so" }
        includeEmptyDirs = false
    }
    doLast {
        ZipFile(archiveFile.get().asFile).use { zip ->
            val files = zip.entries().asSequence().filterNot { it.isDirectory }.map { it.name }.toList()
            val expected = listOf("module.prop") + probeAbis.map { "zygisk/$it.so" }
            check(files.sorted() == expected.sorted()) { "Unexpected probe ZIP contents: $files" }
        }
    }
}
