import org.jetbrains.kotlin.gradle.dsl.JvmTarget

// Test-only: a faster Cadence for end-to-end tests on production. Apps add it with
// debugImplementation, so no release build carries it (integration guide, section 9.1).
plugins {
    alias(libs.plugins.kotlin.jvm)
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
            artifactId = "mcd-testing"
            from(components["java"])
            pom {
                name = "MCD client test timing"
                description = "Debug-only faster cadence for end-to-end tests of the McdClient facade on reserved test numbers."
            }
        }
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 17
}

dependencies {
    api(project(":mcd"))
}
