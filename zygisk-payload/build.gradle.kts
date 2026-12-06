plugins {
    id("com.android.library")
}

android {
    enableKotlin = false
    namespace = "io.github.joyelliot.hyperpasskeysyncfix.zygisk.payload"
    compileSdk = 37
    buildToolsVersion = "36.0.0"

    defaultConfig {
        minSdk = 34
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":core"))
}

val payloadClassesJar = tasks.register<Jar>("assemblePayloadClassesJar") {
    val coreCompile = project(":core").tasks.named<JavaCompile>("compileReleaseJavaWithJavac")
    val payloadCompile = tasks.named<JavaCompile>("compileReleaseJavaWithJavac")
    dependsOn(coreCompile, payloadCompile)
    from(coreCompile.map { it.destinationDirectory })
    from(payloadCompile.map { it.destinationDirectory })
    archiveFileName.set("payload-classes.jar")
    destinationDirectory.set(layout.buildDirectory.dir("intermediates/payload"))
}

val sdkDirProvider = androidComponents.sdkComponents.sdkDirectory
val bootClasspathProvider = androidComponents.sdkComponents.bootClasspath
val configuredBuildToolsVersion = android.buildToolsVersion

val assemblePayloadDex = tasks.register<Exec>("assemblePayloadDex") {
    dependsOn(payloadClassesJar)
    val dexOutDir = layout.buildDirectory.dir("outputs/payload-dex")
    val jarFile = payloadClassesJar.flatMap { it.archiveFile }
    inputs.file(jarFile)
    outputs.dir(dexOutDir)

    val isWindows = System.getProperty("os.name").lowercase().contains("win")
    val d8Name = if (isWindows) "d8.bat" else "d8"

    doFirst {
        dexOutDir.get().asFile.apply {
            deleteRecursively()
            mkdirs()
        }
        val d8Bin = sdkDirProvider.get().file("build-tools/$configuredBuildToolsVersion/$d8Name").asFile
        val androidJar = bootClasspathProvider.get().first().asFile
        commandLine(
            d8Bin.absolutePath,
            "--release",
            "--min-api", "34",
            "--lib", androidJar.absolutePath,
            "--output", dexOutDir.get().asFile.absolutePath,
            jarFile.get().asFile.absolutePath
        )
    }
}
