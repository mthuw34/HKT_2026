package vn.familyshield.app.data

import android.content.Context
import androidx.room.*
import kotlinx.coroutines.flow.Flow
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory

@Entity(tableName = "messages")
data class Message(
 @PrimaryKey val id: String, val source: String, val sender: String, val inContacts: Boolean,
 val textMasked: String, val receivedAt: Long, val level: String, val scenarioVi: String,
 val verdictJson: String? = null, val requestJson: String, val pending: Boolean = true,
 val contactPhone: String? = null
)
@Entity(tableName = "contact_profiles")
data class ContactProfile(@PrimaryKey val contactKey: String, val profileJson: String, val updatedAt: Long)
@Dao interface Store {
 @Query("SELECT * FROM messages ORDER BY receivedAt DESC") fun observe(): Flow<List<Message>>
 @Query("SELECT * FROM messages WHERE id = :id") suspend fun get(id: String): Message?
 @Insert(onConflict = OnConflictStrategy.REPLACE) suspend fun put(message: Message)
 @Query("SELECT * FROM messages WHERE pending = 1") suspend fun pending(): List<Message>
 @Query("SELECT * FROM messages WHERE sender = :sender ORDER BY receivedAt") suspend fun related(sender: String): List<Message>
 @Query("SELECT * FROM messages WHERE contactPhone = :phone ORDER BY receivedAt") suspend fun relatedContact(phone: String): List<Message>
 @Query("SELECT * FROM contact_profiles WHERE contactKey = :key") suspend fun profile(key: String): ContactProfile?
 @Insert(onConflict = OnConflictStrategy.REPLACE) suspend fun putProfile(profile: ContactProfile)
 @Query("DELETE FROM messages WHERE receivedAt < :cutoff") suspend fun pruneMessages(cutoff: Long)
 @Query("DELETE FROM contact_profiles WHERE updatedAt < :cutoff") suspend fun pruneProfiles(cutoff: Long)
 @Query("DELETE FROM messages") suspend fun clearMessages()
 @Query("DELETE FROM contact_profiles") suspend fun clearProfiles()
}
@Database(entities = [Message::class, ContactProfile::class], version = 1, exportSchema = false)
abstract class ShieldDatabase : RoomDatabase() {
 abstract fun store(): Store
 companion object {
  fun open(context: Context, vault: Vault): ShieldDatabase {
   System.loadLibrary("sqlcipher")
   val key = vault.databasePassphrase()
   // Factory owns a private copy and clears it after opening.
   return Room.databaseBuilder(context, ShieldDatabase::class.java, "shield.db")
    .openHelperFactory(SupportOpenHelperFactory(key)).addCallback(object : Callback() {
     override fun onOpen(db: androidx.sqlite.db.SupportSQLiteDatabase) { db.execSQL("PRAGMA secure_delete = ON") }
    }).build()
  }
 }
}
