// @scope.begin tauri_ext.plugins.share_inbox.android_build
// @hash sha256:71592384dcd506bd
// Build the Android share-inbox plugin with Java and Kotlin targeting the same JVM bytecode level.
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}
android {
    namespace = "com.processone.shareinbox"
    compileSdk = 36
    defaultConfig { minSdk = 24 }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
}
kotlin { compilerOptions { jvmTarget = JvmTarget.JVM_1_8 } }
dependencies { implementation(project(":tauri-android")) }
// @scope.end tauri_ext.plugins.share_inbox.android_build
