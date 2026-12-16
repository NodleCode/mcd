import java.io.File
import java.net.URI
import java.security.MessageDigest
import javax.inject.Inject

plugins {
    alias(libs.plugins.android.library)
    `maven-publish`
}

android {
    namespace = "com.nodle.mcd.android"
    compileSdk = 36

    defaultConfig {
        minSdk = 26
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }

    packaging {
        // Ours over ionspin's minimal build, for the instrumented tests' APK (README, "libsodium on Android").
        jniLibs.pickFirsts += "lib/*/libsodium.so"
    }
}

kotlin {
    jvmToolchain(21)
    explicitApi()
}

publishing {
    publications {
        create<MavenPublication>("release") {
            artifactId = "mcd-android"
            // The release AAR carries the full libsodium for every ABI (buildLibsodium below).
            afterEvaluate { from(components["release"]) }
            pom {
                name = "MCD client for Android"
                description = "McdClient on Android: Keystore storage, the WorkManager round worker, and a full libsodium."
            }
        }
    }
}

dependencies {
    api(project(":mcd"))
    // McdRoundWorker extends CoroutineWorker.
    api(libs.work.runtime)

    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.junit)
    androidTestImplementation(libs.junit4)
}

/**
 * libsodium for Android, built from the signed release tarball with libsodium's own
 * `dist-build/android-*.sh` and `LIBSODIUM_FULL_BUILD`. ionspin's Android AAR ships a
 * `--enable-minimal` build without ristretto255.
 */
@CacheableTask
abstract class BuildLibsodium : DefaultTask() {
    @get:Input abstract val version: Property<String>

    /** Of the tarball whose minisign signature verifies under libsodium's release key. */
    @get:Input abstract val sha256: Property<String>

    @get:Input abstract val minSdk: Property<Int>

    /** Android ABI to libsodium's build script for it. */
    @get:Input abstract val abis: MapProperty<String, String>

    @get:Input abstract val ndkPath: Property<String>

    @get:LocalState abstract val workDir: DirectoryProperty

    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    @get:Inject abstract val exec: ExecOperations

    @get:Inject abstract val fs: FileSystemOperations

    @TaskAction
    fun build() {
        val work = workDir.get().asFile.apply { mkdirs() }
        val name = "libsodium-${version.get()}"
        val tarball = work.resolve("$name.tar.gz")
        if (!tarball.isFile || digest(tarball) != sha256.get()) {
            val url = "https://github.com/jedisct1/libsodium/releases/download/${version.get()}-RELEASE/$name.tar.gz"
            URI(url).toURL().openStream().use { input -> tarball.outputStream().use { input.copyTo(it) } }
        }
        check(digest(tarball) == sha256.get()) { "${tarball.name} does not match its pinned SHA-256" }

        // configure falls back to the host's ar and ranlib, and macOS's write Mach-O symbol tables
        // into ELF archives: the CPU-specific implementations then link as unresolved symbols and
        // dlopen fails on a device.
        val llvm = File(ndkPath.get(), "toolchains/llvm/prebuilt").listFiles()!!.single().resolve("bin")
        val tools = mapOf("AR" to "llvm-ar", "RANLIB" to "llvm-ranlib", "NM" to "llvm-nm", "STRIP" to "llvm-strip", "OBJDUMP" to "llvm-objdump")
            .mapValues { (_, tool) -> llvm.resolve(tool).absolutePath }

        fs.delete { delete(outputDir) }
        for ((abi, script) in abis.get()) {
            val dir = work.resolve(abi)
            fs.delete { delete(dir) }
            dir.mkdirs()
            exec.exec { commandLine("tar", "xzf", tarball, "-C", dir) }
            val root = dir.resolve(name)
            val log = dir.resolve("build.log")
            log.outputStream().use { out ->
                val result = exec.exec {
                    workingDir = root
                    commandLine("sh", "dist-build/$script")
                    environment("ANDROID_NDK_HOME", ndkPath.get())
                    environment("NDK_PLATFORM", "android-${minSdk.get()}")
                    environment("LIBSODIUM_FULL_BUILD", "1")
                    environment(tools)
                    standardOutput = out
                    errorOutput = out
                    isIgnoreExitValue = true
                }
                check(result.exitValue == 0) { "libsodium build for $abi failed, see $log" }
            }
            val prefix = root.listFiles { f: File -> f.name.startsWith("libsodium-android-") }!!.single()
            fs.copy {
                from(prefix.resolve("lib/libsodium.so"))
                into(outputDir.dir(abi))
            }
        }
    }

    private fun digest(file: File): String =
        MessageDigest.getInstance("SHA-256").digest(file.readBytes()).toHexString()
}

/** `ANDROID_NDK_HOME`, else the newest NDK installed in the SDK. */
val ndkHome: Provider<String> = providers.environmentVariable("ANDROID_NDK_HOME").orElse(
    androidComponents.sdkComponents.sdkDirectory.map { sdk ->
        val ndks = sdk.dir("ndk").asFile.listFiles { f: File -> f.isDirectory }.orEmpty()
        val newest = ndks.maxByOrNull { ndk -> ndk.name.split('.').joinToString("") { it.padStart(10, '0') } }
            ?: error("libsodium needs an Android NDK: install one with the SDK manager or set ANDROID_NDK_HOME")
        newest.absolutePath
    },
)

val buildLibsodium = tasks.register<BuildLibsodium>("buildLibsodium") {
    // Same release as the Swift client's Clibsodium (swift-sodium 0.12.0).
    version = "1.0.22"
    sha256 = "adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349"
    minSdk = android.defaultConfig.minSdk
    abis = mapOf(
        "arm64-v8a" to "android-armv8-a.sh",
        "armeabi-v7a" to "android-armv7-a.sh",
        "x86" to "android-x86.sh",
        "x86_64" to "android-x86_64.sh",
    )
    ndkPath = ndkHome
    workDir = layout.buildDirectory.dir("libsodium")
}

androidComponents {
    onVariants { variant ->
        variant.sources.jniLibs?.addGeneratedSourceDirectory(buildLibsodium, BuildLibsodium::outputDir)
        // The corpora from their canonical files, never a copy (harness/vectors/README.md, rule 4).
        variant.androidTest?.sources?.assets?.addStaticSourceDirectory(rootDir.resolve("../../harness/vectors").canonicalPath)
    }
}
