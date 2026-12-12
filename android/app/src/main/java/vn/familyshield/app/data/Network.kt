package vn.familyshield.app.data

import kotlinx.coroutines.runBlocking
import okhttp3.*
import okhttp3.MediaType.Companion.toMediaType
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory
import vn.familyshield.app.BuildConfig
import java.util.concurrent.TimeUnit

class Network(private val vault: Vault) {
 private val host = java.net.URI(BuildConfig.BASE_URL).host
 private fun builder() = OkHttpClient.Builder().connectTimeout(20, TimeUnit.SECONDS).readTimeout(60, TimeUnit.SECONDS)
  .connectionSpecs(if (BuildConfig.DEBUG) listOf(ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_3).build(), ConnectionSpec.CLEARTEXT) else listOf(ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_3).build()))
  .followRedirects(false).followSslRedirects(false).apply {
   if (BuildConfig.DEBUG) addInterceptor(DebugServer.interceptor)
   // TODO deployment: provision current + backup SPKI pins before release.
   val pins = BuildConfig.CERTIFICATE_PINS.split(',').map(String::trim).filter(String::isNotEmpty)
   if (pins.isNotEmpty()) certificatePinner(CertificatePinner.Builder().add(host, *pins.toTypedArray()).build())
   if (!BuildConfig.DEBUG) require(BuildConfig.BASE_URL.startsWith("https://")) { "Release requires HTTPS" }
  }
 private fun service(client: OkHttpClient) = Retrofit.Builder().baseUrl(BuildConfig.BASE_URL).client(client)
  .addConverterFactory(WireJson.asConverterFactory("application/json".toMediaType())).build().create(Api::class.java)
 private val authApi = service(builder().build())
 val api: Api = service(builder().addInterceptor { chain ->
  val original = chain.request()
  val token = vault.access
  chain.proceed(if (original.url.encodedPath.startsWith("/v1/auth/") || token == null) original
   else original.newBuilder().header("Authorization", "Bearer $token").build())
 }.authenticator { _, response ->
  if (response.request.url.encodedPath.startsWith("/v1/auth/") || response.priorResponse != null) null
  else synchronized(this) {
   val sent = response.request.header("Authorization")
   var current = vault.access
   if (current != null && sent != "Bearer $current") response.request.newBuilder().header("Authorization", "Bearer $current").build()
   else {
    val refresh = vault.refresh
    if (refresh == null) null else {
     val tokens = try { runBlocking { authApi.refresh(RefreshRequest(refresh)) } }
      catch (e: retrofit2.HttpException) { if (e.code() in listOf(400,401,403)) vault.logout(); null }
      catch (e: java.io.IOException) { null }
     if (tokens == null) null else {
      vault.save(tokens); current = tokens.access_token
      response.request.newBuilder().header("Authorization", "Bearer $current").build()
     }
    }
   }
  }
 }.build())
}
