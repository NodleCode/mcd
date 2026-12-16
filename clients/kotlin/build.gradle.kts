plugins {
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.kover) apply false
}

/**
 * Release coordinates (docs/integration/03-releases.md). The release workflow passes
 * `-PmcdVersion=X.Y.Z` from the `vX.Y.Z` tag; local builds publish a snapshot that never leaves the
 * machine.
 */
val mcdVersion: String = providers.gradleProperty("mcdVersion").getOrElse("0.0.0-SNAPSHOT")

subprojects {
    group = "com.nodle.mcd"
    version = mcdVersion

    plugins.withId("maven-publish") {
        extensions.configure<PublishingExtension> {
            repositories {
                // Credentials from GitHubPackagesUsername and GitHubPackagesPassword, which the
                // workflow sets as ORG_GRADLE_PROJECT_ variables. Never committed.
                maven {
                    name = "GitHubPackages"
                    url = uri("https://maven.pkg.github.com/NodleCode/mcd")
                    credentials(PasswordCredentials::class)
                }
                // The dry run's target: a plain directory, inspected and uploaded as a workflow artifact.
                maven {
                    name = "DryRun"
                    url = uri(rootProject.layout.buildDirectory.dir("release-repo"))
                }
            }
            publications.withType<MavenPublication>().configureEach {
                pom {
                    url = "https://github.com/NodleCode/mcd"
                    licenses {
                        license {
                            name = "Apache License, Version 2.0"
                            url = "https://www.apache.org/licenses/LICENSE-2.0.txt"
                        }
                    }
                    scm {
                        url = "https://github.com/NodleCode/mcd"
                        connection = "scm:git:https://github.com/NodleCode/mcd.git"
                    }
                }
            }
        }
    }
}
