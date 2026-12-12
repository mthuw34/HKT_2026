package vn.familyshield.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import androidx.navigation.NavGraphBuilder
import androidx.navigation.compose.composable
import vn.familyshield.app.R

fun NavGraphBuilder.registerDebugDestination(vm: ShieldViewModel, back: () -> Unit) {
 composable("debug") { DebugPage(vm, back) }
}
@Composable private fun DebugPage(vm: ShieldViewModel, back: () -> Unit) {
 var sender by rememberSaveable { mutableStateOf("0909123456") }
 var text by rememberSaveable { mutableStateOf("") }
 Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
  Action(R.string.back, back)
  Text(stringResource(R.string.debug_title))
  OutlinedTextField(sender, { sender = it }, label = { Text(stringResource(R.string.sender)) })
  OutlinedTextField(text, { text = it }, label = { Text(stringResource(R.string.message_text)) })
  Action(R.string.demo_sms) { vm.task { vm.app.repository.ingest("sms", sender, text) } }
  Action(R.string.demo_zalo) { vm.task { vm.app.repository.ingest("zalo", sender, text) } }
 }
}
