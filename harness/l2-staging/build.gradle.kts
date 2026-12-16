import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    application
}

kotlin {
    jvmToolchain(21)
    compilerOptions {
        jvmTarget = JvmTarget.JVM_21
        allWarningsAsErrors = true
    }
}

// The Android harness's SIWE wallet is plain JVM code: compiled from there rather than copied, so
// the driver signs in exactly as the phone does. The trust-relay client is the library's.
sourceSets.main {
    kotlin.srcDirs("../android-harness/app/src/main/kotlin/com/nodle/mcd/harness/wallet")
}

dependencies {
    implementation("com.nodle.mcd:mcd")
    implementation(libs.bouncycastle)
    implementation(libs.serialization.json)

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform()
}

application {
    mainClass = "com.nodle.mcd.staging.MainKt"
}

