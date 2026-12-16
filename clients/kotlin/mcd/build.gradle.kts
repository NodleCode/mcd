import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.kover)
    `java-library`
    `maven-publish`
}

kotlin {
    jvmToolchain(21)
    explicitApi()
    compilerOptions {
        // Android consumes Java 17 bytecode.
        jvmTarget = JvmTarget.JVM_17
        allWarningsAsErrors = true
        optIn.addAll("kotlin.ExperimentalUnsignedTypes", "kotlin.ExperimentalStdlibApi")
    }
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
    withSourcesJar()
}

publishing {
    publications {
        create<MavenPublication>("release") {
            artifactId = "mcd"
            from(components["java"])
            pom {
                name = "MCD client"
                description = "Mutual contact discovery client: protocol building blocks and the McdClient facade (JVM)."
            }
        }
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 17
}

dependencies {
    api(libs.libsodium)
    implementation(libs.bouncycastle)
    // strictly: a consumer that resolves another release fails its build instead of silently
    // canonicalizing under different metadata.
    implementation(libs.libphonenumber) { version { strictly(libs.versions.libphonenumber.get()) } }
    implementation(libs.serialization.json)
    // StateFlow and SharedFlow are in McdClient's API.
    api(libs.coroutines.core)

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
    testImplementation(kotlin("test"))
    // The client's tests drive the test cadence end to end.
    testImplementation(project(":mcd-testing"))
}

tasks.test {
    useJUnitPlatform()
    // Every corpus is read from the canonical files, never copied (harness/vectors/README.md, rule 4).
    val vectors = rootDir.resolve("../../harness/vectors")
    systemProperty("mcd.vectors", vectors.canonicalPath)
    // Declared as inputs, so a changed corpus reruns the gate instead of leaving it up to date.
    inputs.files(
        listOf("l1-kat.json", "crypto-kat.json", "enroll-kat.json", "device-kat.json", "canonicalization.json").map(vectors::resolve),
    ).withPropertyName("corpora").withPathSensitivity(PathSensitivity.RELATIVE)
}

kover {
    reports {
        verify {
            rule {
                minBound(80)
            }
        }
    }
}
