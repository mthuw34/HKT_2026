import java.util.Properties
import java.net.URI
plugins {
 alias(libs.plugins.android.application)
 alias(libs.plugins.kotlin.android)
 alias(libs.plugins.kotlin.compose)
 alias(libs.plugins.kotlin.serialization)
 alias(libs.plugins.ksp)
}
val local = Properties().apply { rootProject.file("local.properties").takeIf { it.exists() }?.inputStream()?.use { load(it) } }
fun quoted(value: String) = "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
val endpoint = local.getProperty("familyshield.baseUrl", "http://10.0.2.2:8000/")
val parsed = URI(endpoint)
require(endpoint.endsWith("/") && parsed.host != null && parsed.rawUserInfo == null && parsed.rawQuery == null && parsed.rawFragment == null && (parsed.scheme == "https" || (parsed.scheme == "http" && parsed.host in listOf("10.0.2.2", "localhost")))) { "Use HTTPS, or a local debug backend; base URL must end in /" }
android {
 namespace = "vn.familyshield.app"
 compileSdk = 35
 defaultConfig {
  applicationId = "vn.familyshield.app"
  minSdk = 29
  targetSdk = 35
  versionCode = 1
  versionName = "1.0"
  buildConfigField("String", "BASE_URL", quoted(endpoint))
  buildConfigField("String", "CERTIFICATE_PINS", quoted(local.getProperty("familyshield.certificatePins", "")))
 }
 buildFeatures { compose = true; buildConfig = true }
 compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
 kotlinOptions { jvmTarget = "17" }
 buildTypes { release { isMinifyEnabled = false } }
 packaging { resources.excludes += "/META-INF/{AL2.0,LGPL2.1}" }
}
dependencies {
 implementation(platform(libs.compose.bom))
 implementation(libs.compose.ui)
 implementation(libs.compose.material3)
 implementation(libs.activity)
 implementation(libs.fragment)
 implementation(libs.navigation)
 implementation(libs.lifecycle)
 implementation(libs.lifecycle.runtime)
 implementation(libs.coroutines)
 implementation(libs.serialization)
 implementation(libs.retrofit)
 implementation(libs.retrofit.json)
 implementation(libs.okhttp)
 implementation(libs.room.runtime)
 implementation(libs.room.ktx)
 ksp(libs.room.compiler)
 implementation(libs.sqlcipher)
 implementation(libs.sqlite)
 implementation(libs.security)
 implementation(libs.biometric)
 implementation(libs.work)
 implementation(libs.ocr)
 implementation(libs.tasks)
 testImplementation(libs.junit)
}

tasks.matching { it.name == "preReleaseBuild" }.configureEach {
 doFirst { require(parsed.scheme == "https") { "Configure familyshield.baseUrl with HTTPS for release" } }
}
