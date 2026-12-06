import java.util.zip.ZipFile

plugins {
    id("com.android.library")
}

val moduleVersionCode = providers.gradleProperty("MODULE_VERSION_CODE").get().toInt()
val moduleVersionName = providers.gradleProperty("MODULE_VERSION_NAME").get()
val updateJsonUrl = "https://raw.githubusercontent.com/JoyElliot/HyperPasskeySyncFix/update/update.json"
val targetAbis = listOf("arm64-v8a", "armeabi-v7a")

val payloadHeaderDir = layout.buildDirectory.dir("generated/payload")
val payloadHeaderFile = payloadHeaderDir.map { it.file("payload_dex.h") }

val generatePayloadHeader = tasks.register("generatePayloadHeader") {
    val dexTask = project(":zygisk-payload").tasks.named("assemblePayloadDex")
    dependsOn(dexTask)
    val dexFile = project(":zygisk-payload").layout.buildDirectory.file("outputs/payload-dex/classes.dex")
    inputs.file(dexFile)
    outputs.file(payloadHeaderFile)

    doLast {
        val bytes = dexFile.get().asFile.readBytes()
        check(bytes.isNotEmpty()) { "Payload DEX is empty" }
        val outFile = payloadHeaderFile.get().asFile
        outFile.parentFile.mkdirs()
        val sb = StringBuilder(bytes.size * 6 + 256)
        sb.append("#pragma once\n")
        sb.append("#include <cstddef>\n")
        sb.append("#include <cstdint>\n\n")
        sb.append("inline constexpr std::uint8_t kPayloadDex[] = {\n")
        for (i in bytes.indices) {
            if (i % 16 == 0) sb.append("    ")
            sb.append("0x")
            sb.append("%02x".format(bytes[i].toInt() and 0xff))
            if (i + 1 < bytes.size) sb.append(',')
            if (i % 16 == 15 || i + 1 == bytes.size) sb.append('\n') else sb.append(' ')
        }
        sb.append("};\n")
        sb.append("inline constexpr std::size_t kPayloadDexSize = sizeof(kPayloadDex);\n")
        outFile.writeText(sb.toString())
    }
}

android {
    enableKotlin = false
    namespace = "io.github.joyelliot.hyperpasskeysyncfix.zygisk"
    compileSdk = 37
    buildToolsVersion = "36.0.0"
    ndkVersion = "30.0.16248370"

    buildFeatures {
        prefab = true
        buildConfig = false
    }

    androidResources {
        enable = false
    }

    defaultConfig {
        minSdk = 34
        ndk {
            abiFilters += targetAbis
        }
        externalNativeBuild.cmake {
            arguments += listOf(
                "-DANDROID_STL=none",
                "-DLSPLANT_STANDALONE=ON",
                "-DLSPLANT_BUILD_SHARED=OFF",
                "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON",
                "-DPAYLOAD_DEX_INCLUDE_DIR=${payloadHeaderDir.get().asFile.absolutePath.replace("\\", "/")}"
            )
        }
    }

    externalNativeBuild.cmake {
        path = file("src/main/cpp/CMakeLists.txt")
        version = "3.31.6"
    }
}

dependencies {
    implementation("org.lsposed.libcxx:libcxx:30.0.16248370")
    implementation("io.github.vvb2060.ndk:dobby:1.2")
}

tasks.matching {
    it.name.startsWith("configureCMake") ||
        it.name.startsWith("buildCMake") ||
        it.name.startsWith("externalNativeBuild")
}.configureEach {
    dependsOn(generatePayloadHeader)
}

fun registerZygiskZipTask(variantName: String) {
    val capVariant = variantName.replaceFirstChar { it.uppercaseChar() }
    val generateProp = tasks.register("generateModuleProp$capVariant") {
        val propFile = layout.buildDirectory.file("generated/module/$variantName/module.prop")
        inputs.property("versionCode", moduleVersionCode)
        inputs.property("versionName", moduleVersionName)
        inputs.property("updateJsonUrl", updateJsonUrl)
        outputs.file(propFile)
        doLast {
            val out = propFile.get().asFile
            out.parentFile.mkdirs()
            out.writeText(
                buildString {
                    append("id=hyperpasskey_sync_fix\n")
                    append("name=HyperPasskey Sync Fix\n")
                    append("version=v").append(moduleVersionName).append('\n')
                    append("versionCode=").append(moduleVersionCode).append('\n')
                    append("author=JoyElliot\n")
                    append("description=修复移植 HyperOS 上的小米密钥云同步和通行密钥服务 / Restores cloud sync for Xiaomi keys and fixes passkey services on HyperOS ports.\n")
                    append("updateJson=").append(updateJsonUrl).append('\n')
                }
            )
        }
    }

    tasks.register<Zip>("assembleZygisk$capVariant") {
        val stripTask = tasks.named("strip${capVariant}DebugSymbols")
        dependsOn(generateProp, stripTask)

        archiveFileName.set("HyperPasskeySyncFix-Zygisk-v$moduleVersionName-$variantName.zip")
        destinationDirectory.set(layout.buildDirectory.dir("outputs/zygisk/$variantName"))
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true

        from(generateProp)
        from("module")
        from(rootProject.file("LICENSE"))
        from(rootProject.file("NOTICE"))
        from(rootProject.file("THIRD_PARTY_LICENSES.txt"))
        from(rootProject.file("third_party/LSPlant/LICENSE")) {
            rename { "LICENSE.LGPL-3.0" }
        }
        from(layout.buildDirectory.dir("intermediates/stripped_native_libs/$variantName/strip${capVariant}DebugSymbols/out/lib")) {
            include("*/libhpsf_zygisk.so")
            eachFile {
                path = "zygisk/${relativePath.segments[0]}.so"
            }
            includeEmptyDirs = false
        }

        doLast {
            val zipPath = archiveFile.get().asFile
            ZipFile(zipPath).use { zip ->
                val entries = zip.entries().asSequence().filterNot { it.isDirectory }.map { it.name }.toSet()
                val required = setOf(
                    "module.prop",
                    "customize.sh",
                    "LICENSE",
                    "NOTICE",
                    "THIRD_PARTY_LICENSES.txt",
                    "LICENSE.LGPL-3.0",
                    "META-INF/com/google/android/update-binary",
                    "META-INF/com/google/android/updater-script"
                ) + targetAbis.map { "zygisk/$it.so" }
                val missing = required - entries
                check(missing.isEmpty()) { "Missing entries in Zygisk ZIP: $missing (found: $entries)" }
                for (abi in targetAbis) {
                    val entry = zip.getEntry("zygisk/$abi.so")
                    check(entry != null && entry.size > 0) { "Empty library for $abi" }
                }
            }
        }
    }
}

registerZygiskZipTask("debug")
registerZygiskZipTask("release")
