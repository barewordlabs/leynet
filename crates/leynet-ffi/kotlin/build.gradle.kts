plugins {
    kotlin("jvm") version "2.0.21"
    `java-library`
    `maven-publish`
}

group = "dev.bareword"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    implementation("net.java.dev.jna:jna:5.16.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.6.4")
    implementation("org.json:json:20250517")
}

kotlin {
    jvmToolchain(17)
    compilerOptions {
        allWarningsAsErrors.set(true)
    }
}

sourceSets {
    main {
        kotlin.setSrcDirs(listOf("."))
    }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            artifactId = "leynet"
            from(components["java"])
        }
    }
}
