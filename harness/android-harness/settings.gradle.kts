pluginManagement {
    repositories {
        google()
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "mcd-android-harness"

// The Kotlin client from this repository, built from source: the harness exercises what is on the
// branch, never a published artifact.
includeBuild("../../clients/kotlin") {
    dependencySubstitution {
        substitute(module("com.nodle.mcd:mcd")).using(project(":mcd"))
        substitute(module("com.nodle.mcd:mcd-android")).using(project(":mcd-android"))
        substitute(module("com.nodle.mcd:mcd-testing")).using(project(":mcd-testing"))
    }
}

include(":app")
