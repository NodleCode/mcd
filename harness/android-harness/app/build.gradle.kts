import com.android.build.api.artifact.SingleArtifact
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipFile
import javax.inject.Inject

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.serialization)
}

/** A Gradle property or environment value baked into BuildConfig, empty when unset. */
fun prop(name: String): String =
    (findProperty(name) as String?) ?: System.getenv(name.uppercase().replace('.', '_')) ?: ""

android {
    namespace = "com.nodle.mcd.harness"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.nodle.mcd.harness"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1"

        // Firebase is configured from properties rather than google-services.json, so the repository
        // carries no project file. Without them the phone step accepts a pasted ID token instead.
        buildConfigField("String", "FIREBASE_API_KEY", "\"${prop("mcd.firebase.apiKey")}\"")
        buildConfigField("String", "FIREBASE_APP_ID", "\"${prop("mcd.firebase.appId")}\"")
        buildConfigField("String", "FIREBASE_PROJECT_ID", "\"${prop("mcd.firebase.projectId")}\"")
    }

    buildFeatures {
        buildConfig = true
    }

    buildTypes {
        release {
            // A harness, not a store build: debuggable off, no minification, signed by the debug key
            // only so CI can assemble it.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        resources.excludes += setOf("META-INF/versions/9/OSGI-INF/MANIFEST.MF")
        // mcd-android's full libsodium over the minimal one in ionspin's AAR (clients/kotlin/README.md,
        // "libsodium on Android"). checkLibsodium proves which one the APK got.
        jniLibs.pickFirsts += "lib/*/libsodium.so"
    }
}

kotlin {
    jvmToolchain(21)
}

dependencies {
    implementation(libs.mcd)
    implementation(libs.mcd.android)
    // Test timing for the reserved numbers: debug builds only, so the release APK has none of it.
    debugImplementation(libs.mcd.testing)
    implementation(libs.coroutines.android)
    implementation(libs.serialization.json)
    implementation(libs.work.runtime)
    implementation(platform(libs.firebase.bom))
    implementation(libs.firebase.auth)
    implementation(libs.bouncycastle)

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(kotlin("test-junit5"))
    testRuntimeOnly(libs.junit.launcher)
}

tasks.withType<Test>().configureEach { useJUnitPlatform() }

/**
 * Fails the build when an ABI's packaged `libsodium.so` lacks a ristretto255 function the client
 * calls through ionspin's `Ristretto255LowLevel`, or would not load:
 * every import the system provides is versioned (`memcpy@LIBC`), so an unversioned strong one is a
 * symbol the build left unresolved, and dlopen refuses the library.
 */
abstract class CheckLibsodium : DefaultTask() {
    @get:InputFiles @get:PathSensitive(PathSensitivity.NONE) abstract val apkDir: DirectoryProperty

    @get:Input abstract val ndkPath: Property<String>

    @get:Input abstract val abis: SetProperty<String>

    @get:Input abstract val symbols: SetProperty<String>

    @get:OutputDirectory abstract val workDir: DirectoryProperty

    @get:Inject abstract val exec: ExecOperations

    @TaskAction
    fun check() {
        val prebuilt = File(ndkPath.get(), "toolchains/llvm/prebuilt").listFiles()!!.single()
        val nm = prebuilt.resolve("bin/llvm-nm")
        val apks = apkDir.get().asFile.listFiles { f: File -> f.extension == "apk" }.orEmpty()
        check(apks.isNotEmpty()) { "no APK in ${apkDir.get()}" }
        for (apk in apks) {
            val found = mutableSetOf<String>()
            ZipFile(apk).use { zip ->
                for (entry in zip.entries().asSequence().filter { it.name.matches(Regex("lib/[^/]+/libsodium\\.so")) }) {
                    val abi = entry.name.split('/')[1]
                    val so = workDir.file("${apk.nameWithoutExtension}/$abi/libsodium.so").get().asFile
                    so.parentFile.mkdirs()
                    zip.getInputStream(entry).use { input -> so.outputStream().use { input.copyTo(it) } }
                    val missing = symbols.get() - nm(nm, "--defined-only", "--format=just-symbols", so).toSet()
                    check(missing.isEmpty()) { "${apk.name}: $abi libsodium.so lacks ${missing.sorted()}" }
                    val unresolved = nm(nm, "--undefined-only", so).map { it.trim().split(Regex("\\s+")) }
                        .filter { it.size == 2 && it[0] == "U" && '@' !in it[1] }
                        .map { it[1] }
                    check(unresolved.isEmpty()) { "${apk.name}: $abi libsodium.so leaves ${unresolved.sorted()} unresolved" }
                    found += abi
                }
            }
            check(found == abis.get()) { "${apk.name}: libsodium.so for ${found.sorted()}, expected ${abis.get().sorted()}" }
            logger.lifecycle("${apk.name}: ${symbols.get().size} ristretto255 symbols in libsodium.so for ${found.sorted()}")
        }
    }

    private fun nm(nm: File, vararg args: Any): List<String> {
        val out = ByteArrayOutputStream()
        exec.exec {
            commandLine(nm, "-D", *args)
            standardOutput = out
        }
        return out.toString().lines().filter(String::isNotBlank)
    }
}

androidComponents {
    onVariants { variant ->
        val task = tasks.register<CheckLibsodium>("check${variant.name.replaceFirstChar(Char::uppercase)}Libsodium") {
            apkDir = variant.artifacts.get(SingleArtifact.APK)
            ndkPath = providers.environmentVariable("ANDROID_NDK_HOME").orElse(
                androidComponents.sdkComponents.sdkDirectory.map { sdk ->
                    sdk.dir("ndk").asFile.listFiles { f: File -> f.isDirectory }.orEmpty()
                        .maxByOrNull { ndk -> ndk.name.split('.').joinToString("") { it.padStart(10, '0') } }
                        ?.absolutePath ?: error("checkLibsodium needs an Android NDK for llvm-nm")
                },
            )
            abis = setOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
            // Every Ristretto255LowLevel call in clients/kotlin/mcd (Ristretto.kt), by its C name.
            symbols = setOf(
                "crypto_core_ristretto255_add",
                "crypto_core_ristretto255_from_hash",
                "crypto_core_ristretto255_is_valid_point",
                "crypto_core_ristretto255_scalar_invert",
                "crypto_core_ristretto255_scalar_random",
                "crypto_core_ristretto255_scalar_reduce",
                "crypto_scalarmult_ristretto255",
                "crypto_scalarmult_ristretto255_base",
            )
            workDir = layout.buildDirectory.dir("libsodium-check/${variant.name}")
        }
        tasks.named("check") { dependsOn(task) }
    }
}
