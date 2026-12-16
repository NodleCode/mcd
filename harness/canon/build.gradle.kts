plugins {
    application
}

repositories {
    mavenCentral()
}

dependencies {
    // The pinned release is protocol state: bumping it changes the corpus, and the CI diff check
    // makes that a deliberate, reviewed change (harness/vectors/canonicalization.md).
    implementation("com.googlecode.libphonenumber:libphonenumber:9.0.43")
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

application {
    mainClass = "com.nodle.mcd.canon.Generator"
}

tasks.named<JavaExec>("run") {
    workingDir = rootDir
    args("../vectors/canonicalization.md", "../vectors/canonicalization.json")
}
