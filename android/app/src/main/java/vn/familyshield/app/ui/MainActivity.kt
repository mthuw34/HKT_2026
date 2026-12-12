package vn.familyshield.app.ui

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.compose.*
import kotlinx.coroutines.launch
import vn.familyshield.app.BuildConfig
import vn.familyshield.app.R
import vn.familyshield.app.capture.SharedInput
import vn.familyshield.app.data.*
import vn.familyshield.app.shield

class MainActivity : FragmentActivity() {
 private var unlocked by mutableStateOf(false)
 private var authenticating = false
 private var incoming by mutableStateOf<Intent?>(null)
 override fun onCreate(savedInstanceState: Bundle?) {
  super.onCreate(savedInstanceState)
  window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
  incoming = intent
  setContent {
   MaterialTheme(typography = Typography(bodyLarge = androidx.compose.ui.text.TextStyle(fontSize = 20.sp), bodyMedium = androidx.compose.ui.text.TextStyle(fontSize = 20.sp))) {
    Surface(Modifier.fillMaxSize()) {
     if (!unlocked) Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(20.dp)) {
      Text(stringResource(R.string.lock_explanation), fontSize = 24.sp)
      Action(R.string.unlock) { authenticate() }
      Action(R.string.setup_lock) { startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) }
     } else ShieldRoot(this, incoming, consumed = { incoming = null })
    }
   }
  }
 }
 override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); setIntent(intent); incoming = intent }
 override fun onResume() { super.onResume(); if (!unlocked) authenticate() }
 override fun onStop() { super.onStop(); unlocked = false }
 private fun authenticate() {
  if (authenticating || unlocked) return
  val allowed = (if (Build.VERSION.SDK_INT >= 30) BiometricManager.Authenticators.BIOMETRIC_STRONG else BiometricManager.Authenticators.BIOMETRIC_WEAK) or BiometricManager.Authenticators.DEVICE_CREDENTIAL
  if (BiometricManager.from(this).canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) return
  authenticating = true
  BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
   override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) { authenticating = false; unlocked = true }
   override fun onAuthenticationError(errorCode: Int, errString: CharSequence) { authenticating = false }
  }).authenticate(BiometricPrompt.PromptInfo.Builder().setTitle(getString(R.string.unlock)).setAllowedAuthenticators(allowed).build())
 }
 fun openSafely(intent: Intent) { try { startActivity(intent) } catch (_: android.content.ActivityNotFoundException) { android.widget.Toast.makeText(this, R.string.no_handler, android.widget.Toast.LENGTH_LONG).show() } }
}
@Composable fun Action(label: Int, onClick: () -> Unit) { Button(onClick = onClick) { Text(stringResource(label), fontSize = 20.sp) } }
@Composable private fun ErrorState(vm: ShieldViewModel) {
 val busy by vm.busy.collectAsState()
 val failed by vm.failed.collectAsState()
 if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
 if (failed) Text(stringResource(R.string.operation_failed), color = MaterialTheme.colorScheme.error)
}
@Composable private fun ShieldRoot(activity: MainActivity, incoming: Intent?, consumed: () -> Unit, vm: ShieldViewModel = viewModel()) {
 val logged by vm.loggedIn.collectAsState()
 val consented by vm.consented.collectAsState()
 var step by remember { mutableIntStateOf(vm.app.vault.permissionStep) }
 Column(Modifier.fillMaxSize().padding(16.dp)) {
  ErrorState(vm)
  when {
   !logged -> Login(vm)
   !consented -> Consent(vm)
   step < 4 -> PermissionPage(activity, step) { step++; vm.app.vault.permissionStep = step }
   else -> {
    LaunchedEffect(incoming) {
     if (incoming?.action == Intent.ACTION_SEND) {
      vm.task { SharedInput.consume(activity, incoming) }; consumed()
     }
    }
    Inbox(activity, vm, incoming?.getStringExtra("message_id")) { consumed() }
   }
  }
 }
}
@Composable private fun Login(vm: ShieldViewModel) {
 var phone by rememberSaveable { mutableStateOf("") }
 var otp by remember { mutableStateOf("") }
 val request by vm.requestId.collectAsState()
 val busy by vm.busy.collectAsState()
 Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
  Text(stringResource(R.string.login), fontSize = 28.sp)
  if (vn.familyshield.app.BuildConfig.DEBUG && request == null) {
   val ctx = androidx.compose.ui.platform.LocalContext.current
   var server by rememberSaveable { mutableStateOf(vn.familyshield.app.data.DebugServer.current()) }
   var saved by remember { mutableStateOf<Boolean?>(null) }
   OutlinedTextField(server, { server = it; saved = null }, label = { Text("Địa chỉ máy chủ (bản demo), ví dụ 192.168.1.5") }, singleLine = true)
   TextButton(onClick = { saved = vn.familyshield.app.data.DebugServer.save(ctx, server); if (saved == true) server = vn.familyshield.app.data.DebugServer.current() }) {
    Text(when (saved) { true -> "✓ Đã lưu địa chỉ máy chủ"; false -> "✗ Địa chỉ không hợp lệ"; null -> "Lưu địa chỉ máy chủ" })
   }
  }
  if (request == null) {
   OutlinedTextField(phone, { phone = it }, label = { Text(stringResource(R.string.phone)) }, keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(keyboardType = androidx.compose.ui.text.input.KeyboardType.Phone))
   Button(enabled = !busy && phone.matches(Regex("\\+?[0-9]{9,15}")), onClick = { vm.requestOtp(phone) }) { Text(stringResource(R.string.request_otp)) }
  } else {
   OutlinedTextField(otp, { otp = it.filter(Char::isDigit).take(8) }, label = { Text(stringResource(R.string.otp)) }, visualTransformation = androidx.compose.ui.text.input.PasswordVisualTransformation(), keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(keyboardType = androidx.compose.ui.text.input.KeyboardType.NumberPassword))
   Button(enabled = !busy && otp.length in 4..8, onClick = { vm.verify(otp); otp = "" }) { Text(stringResource(R.string.verify)) }
   Action(R.string.change_phone) { vm.requestId.value = null }
  }
 }
}
@Composable private fun Consent(vm: ShieldViewModel) {
 Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(20.dp)) {
  Text(stringResource(R.string.consent_title), fontSize = 28.sp)
  Text(stringResource(R.string.consent_body), fontSize = 22.sp, lineHeight = 32.sp)
  Action(R.string.agree) { vm.consent() }
  Action(R.string.delete_all) { vm.erase(false) }
 }
}
@Composable private fun PermissionPage(activity: MainActivity, step: Int, next: () -> Unit) {
 val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { next() }
 val explanations = listOf(R.string.permission_notifications, R.string.permission_sms, R.string.permission_contacts, R.string.permission_listener)
 Column(verticalArrangement = Arrangement.spacedBy(24.dp)) {
  Text(stringResource(explanations[step]), fontSize = 22.sp)
  Action(R.string.grant_permission) {
   when (step) {
    0 -> if (Build.VERSION.SDK_INT >= 33) launcher.launch(arrayOf(Manifest.permission.POST_NOTIFICATIONS)) else next()
    1 -> launcher.launch(arrayOf(Manifest.permission.RECEIVE_SMS, Manifest.permission.READ_SMS))
    2 -> launcher.launch(arrayOf(Manifest.permission.READ_CONTACTS))
    3 -> activity.openSafely(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
   }
  }
  if (step == 3) Action(R.string.continue_label, next)
  Action(R.string.skip, next)
 }
}
@OptIn(ExperimentalFoundationApi::class)
@Composable private fun Inbox(activity: MainActivity, vm: ShieldViewModel, openId: String?, consumed: () -> Unit) {
 val nav = rememberNavController()
 val messages by vm.messages.collectAsState()
 LaunchedEffect(openId) { if (openId != null) { nav.navigate("detail/$openId"); consumed() } }
 NavHost(nav, startDestination = "inbox") {
  composable("inbox") {
   Column {
    Text(stringResource(R.string.inbox), fontSize = 28.sp, modifier = Modifier.combinedClickable(onClick = {}, onLongClick = { if (BuildConfig.DEBUG) nav.navigate("debug") }))
    Action(R.string.settings) { nav.navigate("settings") }
    if (messages.isEmpty()) Text(stringResource(R.string.empty_inbox))
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
     items(messages, key = { it.id }) { message ->
      Card(onClick = { nav.navigate("detail/${message.id}") }, modifier = Modifier.fillMaxWidth()) {
       Column(Modifier.padding(16.dp)) {
        RiskLabel(message)
        Text(message.sender.ifBlank { stringResource(R.string.shared_sender) })
        Text(message.textMasked, fontSize = 22.sp)
        Text(java.time.Instant.ofEpochMilli(message.receivedAt).atZone(java.time.ZoneId.systemDefault()).format(java.time.format.DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm")))
       }
      }
     }
    }
   }
  }
  composable("detail/{id}") { entry ->
   Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(14.dp)) {
    Action(R.string.back) { nav.popBackStack() }
    val message = messages.firstOrNull { it.id == entry.arguments?.getString("id") }
    if (message == null) Text(stringResource(R.string.message_missing)) else Detail(activity, vm, message)
   }
  }
  composable("settings") { SettingsPage(activity, vm) { nav.popBackStack() } }
  registerDebugDestination(vm) { nav.popBackStack() }
 }
}
@Composable private fun RiskLabel(message: Message) {
 when (message.level) {
  "RED" -> Text(stringResource(R.string.red_label, message.scenarioVi), color = Color(0xFFB71C1C), fontSize = 22.sp)
  "YELLOW" -> { Text(stringResource(R.string.yellow_label), color = Color(0xFF795000), fontSize = 22.sp); if (message.verdictJson == null) Text(message.scenarioVi) }
 }
}
@Composable private fun Detail(activity: MainActivity, vm: ShieldViewModel, message: Message) {
 RiskLabel(message)
 Text(message.sender, fontSize = 24.sp)
 Text(message.textMasked, fontSize = 22.sp)
 LaunchedEffect(message.id) { vm.evidence.value = null }
 val verdict = remember(message.verdictJson) { message.verdictJson?.let { runCatching { WireJson.decodeFromString<Verdict>(it) }.getOrNull() } }
 if (verdict != null) {
  if (verdict.hacked_contact_suspected) {
   val contact = remember(message.contactPhone) { vm.app.repository.contact(message.contactPhone ?: message.sender) }
   Text(stringResource(R.string.hacked_banner, contact?.name ?: message.sender), color = MaterialTheme.colorScheme.error, fontSize = 24.sp)
   if (contact != null) {
    Button(onClick = { activity.openSafely(Intent(Intent.ACTION_DIAL, Uri.fromParts("tel", contact.phone, null))) }) { Text(stringResource(R.string.call_contact, contact.name)) }
    Button(onClick = { activity.openSafely(Intent(Intent.ACTION_SENDTO, Uri.fromParts("smsto", contact.phone, null)).putExtra("sms_body", activity.getString(R.string.sms_warning))) }) { Text(stringResource(R.string.warn_contact, contact.name)) }
   } else Text(stringResource(R.string.contact_unavailable))
  }
  Text(stringResource(R.string.reasons), fontSize = 24.sp); verdict.reasons.forEach { Text(it) }
  Text(stringResource(R.string.next_steps), fontSize = 24.sp); verdict.next_steps_predicted.forEach { Text(it) }
  Text(stringResource(R.string.advice), fontSize = 24.sp); verdict.advice.forEach { Text(it) }
  verdict.evidence.forEach { Text("${it.value}: ${it.finding}") }
  Text(stringResource(R.string.references), fontSize = 24.sp)
  verdict.sources.forEach { source ->
   TextButton(onClick = { val uri = Uri.parse(source.url); if (uri.scheme == "https") activity.openSafely(Intent(Intent.ACTION_VIEW, uri)) }) { Text(source.title) }
  }
  if (verdict.unavailable_checks.isNotEmpty()) { Text(stringResource(R.string.unavailable_checks)); verdict.unavailable_checks.forEach { Text(it) } }
 }
 Action(R.string.save_evidence) { vm.export(message) }
 val evidence by vm.evidence.collectAsState()
 evidence?.let { file -> Text(stringResource(R.string.evidence_saved)); Action(R.string.share_evidence) { vm.task { kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) { EvidencePdf.share(activity, file) } } } }
}
@Composable private fun SettingsPage(activity: MainActivity, vm: ShieldViewModel, back: () -> Unit) {
 var revision by remember { mutableIntStateOf(0) }
 var confirmation by remember { mutableStateOf<Boolean?>(null) }
 Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
  Action(R.string.back, back)
  Text(stringResource(R.string.settings), fontSize = 28.sp)
  key(revision) {
   listOf("sms" to R.string.source_sms, "zalo" to R.string.source_zalo, "messenger" to R.string.source_messenger, "shared_text" to R.string.source_text, "shared_image" to R.string.source_image).forEach { (source, label) ->
    Row { Switch(vm.app.vault.enabled(source), { vm.app.vault.enable(source, it); revision++ }); Text(stringResource(label)) }
   }
   Row { Switch(vm.app.vault.speech, { vm.app.vault.speech = it; if (!it) Speaker.stop(); revision++ }); Text(stringResource(R.string.speech)) }
   Text(stringResource(R.string.retention, vm.app.vault.retention))
   Row { listOf(30,60,90).forEach { days -> TextButton(onClick = { vm.app.vault.retention = days; revision++; vm.task {
    androidx.work.WorkManager.getInstance(activity).enqueue(androidx.work.OneTimeWorkRequestBuilder<vn.familyshield.app.work.RetentionWorker>().build())
   } }) { Text(stringResource(R.string.days, days)) } } }
  }
  Action(R.string.system_permissions) { activity.openSafely(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${activity.packageName}"))) }
  Action(R.string.listener_settings) { activity.openSafely(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) }
  Action(R.string.delete_all) { confirmation = false }
  Action(R.string.withdraw) { confirmation = true }
 }
 confirmation?.let { withdraw -> AlertDialog(onDismissRequest = { confirmation = null }, title = { Text(stringResource(R.string.confirm_delete)) },
  text = { Text(stringResource(if (withdraw) R.string.withdraw_detail else R.string.delete_detail)) },
  confirmButton = { TextButton(onClick = { vm.erase(withdraw); confirmation = null }) { Text(stringResource(R.string.confirm)) } },
  dismissButton = { TextButton(onClick = { confirmation = null }) { Text(stringResource(R.string.cancel)) } }) }
}
