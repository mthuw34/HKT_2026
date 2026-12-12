package vn.familyshield.app.data

import android.content.Context
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.Interceptor
import vn.familyshield.app.BuildConfig

/** Debug builds only: lets a demo phone point at the laptop's Wi-Fi address without rebuilding. */
object DebugServer {
 @Volatile private var override: okhttp3.HttpUrl? = null
 private const val PREFS = "debug_server"
 fun load(context: Context) {
  if (!BuildConfig.DEBUG) return
  override = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("url", null)?.toHttpUrlOrNull()
 }
 fun current(): String = override?.toString() ?: BuildConfig.BASE_URL
 /** Accepts "192.168.1.5", "192.168.1.5:8000" or a full http(s) URL. Returns false if invalid. */
 fun save(context: Context, input: String): Boolean {
  if (!BuildConfig.DEBUG) return false
  val raw = input.trim().let { if (it.startsWith("http")) it else "http://$it" }.let { if (Regex(":[0-9]+/?$").containsMatchIn(it) || it.startsWith("https")) it else "$it:8000" }
  val url = raw.toHttpUrlOrNull() ?: return false
  override = url
  context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("url", url.toString()).apply()
  return true
 }
 val interceptor = Interceptor { chain ->
  val target = override
  val request = chain.request()
  if (!BuildConfig.DEBUG || target == null) chain.proceed(request)
  else chain.proceed(request.newBuilder().url(request.url.newBuilder().scheme(target.scheme).host(target.host).port(target.port).build()).build())
 }
}
