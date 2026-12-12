package vn.familyshield.app

import android.app.Application
import vn.familyshield.app.data.*
import vn.familyshield.app.work.*
import androidx.work.*
import java.util.concurrent.TimeUnit

class FamilyShieldApp : Application() {
 val vault by lazy { Vault(this) }
 val db by lazy { ShieldDatabase.open(this, vault) }
 val network by lazy { Network(vault) }
 val repository by lazy { Repository(this, db.store(), vault) }
 override fun onCreate() {
  super.onCreate()
  DebugServer.load(this)
  if (vault.consent != 0L && vault.access != null) repository.schedule()
  WorkManager.getInstance(this).enqueueUniquePeriodicWork("retention", ExistingPeriodicWorkPolicy.KEEP,
   PeriodicWorkRequestBuilder<RetentionWorker>(24, TimeUnit.HOURS).build())
 }
}
val android.content.Context.shield: FamilyShieldApp get() = applicationContext as FamilyShieldApp
