// Toolchain chosen to match what Android Studio already cached on this PC, so the
// project builds offline: Gradle 8.9 + Android Gradle Plugin 8.7.2 + Kotlin 2.0.21.
buildscript {
    repositories {
        google()
        mavenCentral()
    }
    dependencies {
        classpath("com.android.tools.build:gradle:8.7.2")
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.0.21")
    }
}
