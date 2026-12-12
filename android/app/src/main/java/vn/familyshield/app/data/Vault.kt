package vn.familyshield.app.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.security.KeyStore
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@Suppress("DEPRECATION")
class Vault(context: Context) {
 private val master = MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build()
 private val prefs = EncryptedSharedPreferences.create(context, "vault", master,
  EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV, EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM)
 val authenticated = kotlinx.coroutines.flow.MutableStateFlow(prefs.getString("access", null) != null)
 var access: String?
  get() = prefs.getString("access", null)
  set(value) { prefs.edit().putString("access", value).commit(); authenticated.value = value != null }
 val refresh: String? get() = prefs.getString("refresh", null)
 @Synchronized fun save(tokens: Tokens) { prefs.edit().putString("access", tokens.access_token).putString("refresh", tokens.refresh_token).commit(); authenticated.value = true }
 @Synchronized fun logout() { prefs.edit().remove("access").remove("refresh").commit(); authenticated.value = false }
 fun forgetUser() {
  val wrapped = prefs.getString("db_wrapped", null)
  prefs.edit().clear().putString("db_wrapped", wrapped).commit()
  authenticated.value = false
 }
 val deviceId: String get() = prefs.getString("device", null) ?: UUID.randomUUID().toString().also { prefs.edit().putString("device", it).commit() }
 var consent: Long
  get() = prefs.getLong("consent", 0)
  set(value) { prefs.edit().putLong("consent", value).commit() }
 var permissionStep: Int
  get() = prefs.getInt("permission_step", 0)
  set(value) { prefs.edit().putInt("permission_step", value).commit() }
 var retention: Int
  get() = prefs.getInt("retention", 90)
  set(value) { require(value in listOf(30,60,90)); prefs.edit().putInt("retention", value).commit() }
 var speech: Boolean
  get() = prefs.getBoolean("speech", false)
  set(value) { prefs.edit().putBoolean("speech", value).commit() }
 fun enabled(source: String) = prefs.getBoolean("source_$source", true)
 fun enable(source: String, enabled: Boolean) { prefs.edit().putBoolean("source_$source", enabled).commit() }
 private fun wrappingKey(): SecretKey {
  val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
  return (store.getKey("familyshield_db", null) as? SecretKey) ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
   init(KeyGenParameterSpec.Builder("familyshield_db", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build())
  }.generateKey()
 }
 fun seal(bytes: ByteArray): ByteArray {
  val cipher = Cipher.getInstance("AES/GCM/NoPadding")
  cipher.init(Cipher.ENCRYPT_MODE, wrappingKey())
  return cipher.iv + cipher.doFinal(bytes)
 }
 fun unseal(bytes: ByteArray): ByteArray {
  require(bytes.size >= 28)
  val cipher = Cipher.getInstance("AES/GCM/NoPadding")
  cipher.init(Cipher.DECRYPT_MODE, wrappingKey(), GCMParameterSpec(128, bytes.copyOfRange(0,12)))
  return cipher.doFinal(bytes.copyOfRange(12,bytes.size))
 }
 @Synchronized fun databasePassphrase(): ByteArray {
  val cipher = Cipher.getInstance("AES/GCM/NoPadding")
  val stored = prefs.getString("db_wrapped", null)
  if (stored != null) {
   val data = Base64.decode(stored, Base64.NO_WRAP)
   cipher.init(Cipher.DECRYPT_MODE, wrappingKey(), GCMParameterSpec(128, data.copyOfRange(0, 12)))
   return cipher.doFinal(data.copyOfRange(12, data.size))
  }
  val secret = ByteArray(32).also { SecureRandom().nextBytes(it) }
  cipher.init(Cipher.ENCRYPT_MODE, wrappingKey())
  prefs.edit().putString("db_wrapped", Base64.encodeToString(cipher.iv + cipher.doFinal(secret), Base64.NO_WRAP)).commit()
  return secret
 }
}
