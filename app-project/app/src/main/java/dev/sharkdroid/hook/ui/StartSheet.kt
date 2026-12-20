@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class, ExperimentalFoundationApi::class, ExperimentalLayoutApi::class)

package dev.sharkdroid.hook.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.FilterAlt
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Switch
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SuggestionChip
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.sharkdroid.hook.AppTarget
import dev.sharkdroid.hook.HookMode
import dev.sharkdroid.hook.IfaceInfo
import dev.sharkdroid.hook.R
import dev.sharkdroid.hook.Tools

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StartCaptureSheet(
    iface: IfaceInfo, initialFilter: String, panel: AppPanel,
    onChangeIface: () -> Unit, onPickApp: () -> Unit, onStart: (String) -> Unit, onDismiss: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        StartCaptureContent(iface, initialFilter, panel, onChangeIface, onPickApp, onStart, onDismiss)
    }
}

@Composable
private fun OptionSwitch(text: Int, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().clickable { onChange(!checked) }.padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(text), Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun StartCaptureContent(
    iface: IfaceInfo, initialFilter: String, panel: AppPanel,
    onChangeIface: () -> Unit, onPickApp: () -> Unit, onStart: (String) -> Unit, onCancel: () -> Unit,
) {
    var filter by rememberSaveable { mutableStateOf(initialFilter) }
    val bad = !Tools.validCaptureFilter(filter)
    Column(Modifier.padding(horizontal = 24.dp).padding(bottom = 24.dp).verticalScroll(rememberScrollState())) {
        Text(stringResource(R.string.sheet_start_title), style = MaterialTheme.typography.titleLargeEmphasized)
        Spacer(Modifier.height(16.dp))
        Surface(shape = MaterialTheme.shapes.large, color = MaterialTheme.colorScheme.surfaceContainerHigh, onClick = onChangeIface) {
            Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                IfaceAvatar(iface, 40)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(iface.name, style = MaterialTheme.typography.titleMediumEmphasized)
                    Text(stringResource(iface.type.label()), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                FilledTonalButton(onClick = onChangeIface, shapes = ButtonDefaults.shapes()) { Text(stringResource(R.string.action_change)) }
            }
        }
        Spacer(Modifier.height(8.dp))
        Surface(shape = MaterialTheme.shapes.large, color = MaterialTheme.colorScheme.surfaceContainerHigh, onClick = onPickApp) {
            Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.Apps, null, Modifier.size(40.dp).padding(8.dp))
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(panel.target?.label ?: stringResource(R.string.app_all_traffic), style = MaterialTheme.typography.titleMediumEmphasized, maxLines = 1)
                    Text(panel.target?.pkg ?: stringResource(R.string.label_app), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                FilledTonalButton(onClick = onPickApp, shapes = ButtonDefaults.shapes()) { Text(stringResource(R.string.action_change)) }
            }
        }
        if (panel.target != null) {
            OptionSwitch(R.string.opt_only_app, panel.onlyApp, panel.onOnlyApp)
            OptionSwitch(R.string.opt_decrypt, panel.decrypt, panel.onDecrypt)
            if (panel.decrypt) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = panel.mode == HookMode.SPAWN, onClick = { panel.onMode(HookMode.SPAWN) },
                        label = { Text(stringResource(R.string.hook_spawn)) })
                    FilterChip(selected = panel.mode == HookMode.ATTACH, onClick = { panel.onMode(HookMode.ATTACH) },
                        label = { Text(stringResource(R.string.hook_attach)) })
                }
            }
        }
        Spacer(Modifier.height(16.dp))
        OutlinedTextField(
            value = filter, onValueChange = { filter = it },
            label = { Text(stringResource(R.string.capture_filter_label)) },
            placeholder = { Text("tcp port 443", style = Mono.body) },
            leadingIcon = { Icon(Icons.Filled.FilterAlt, null) },
            trailingIcon = { if (filter.isNotEmpty()) IconButton(onClick = { filter = "" }) { Icon(Icons.Filled.Clear, stringResource(R.string.action_clear_filter)) } },
            supportingText = if (bad) ({ Text(stringResource(R.string.msg_bad_capture_filter)) }) else null,
            isError = bad, singleLine = true, textStyle = Mono.body,
            keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, imeAction = ImeAction.Go),
            keyboardActions = KeyboardActions(onGo = { if (!bad) onStart(filter) }),
            modifier = Modifier.fillMaxWidth(),
        )
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            CAPTURE_FILTER_SUGGESTIONS.forEach { sg ->
                SuggestionChip(onClick = { filter = sg }, label = { Text(sg, style = Mono.small) }, shape = MaterialTheme.shapes.small)
            }
        }
        Spacer(Modifier.height(20.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
            TextButton(onClick = onCancel) { Text(stringResource(R.string.action_cancel)) }
            Spacer(Modifier.width(8.dp))
            Button(onClick = { onStart(filter) }, enabled = !bad, shapes = ButtonDefaults.shapes()) {
                Icon(Icons.Filled.PlayArrow, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
                Text(stringResource(R.string.action_start))
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppPickerSheet(panel: AppPanel, onSelect: (AppTarget?) -> Unit, onDismiss: () -> Unit) {
    var query by rememberSaveable { mutableStateOf("") }
    val shown = remember(panel.apps, query) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) panel.apps else panel.apps.filter { it.label.lowercase().contains(q) || it.pkg.lowercase().contains(q) }
    }
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.padding(horizontal = 24.dp)) {
            Text(stringResource(R.string.sheet_apps_title), style = MaterialTheme.typography.titleLargeEmphasized)
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(value = query, onValueChange = { query = it }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                placeholder = { Text(stringResource(R.string.apps_search)) })
            Spacer(Modifier.height(8.dp))
            if (panel.loading) Box(Modifier.fillMaxWidth().padding(16.dp), contentAlignment = Alignment.Center) { LoadingIndicator(Modifier.size(48.dp)) }
            LazyColumn(Modifier.fillMaxWidth().height(420.dp)) {
                item {
                    ListItem(headlineContent = { Text(stringResource(R.string.app_all_traffic)) },
                        modifier = Modifier.clickable { onSelect(null) })
                }
                items(shown.size) { i ->
                    val a = shown[i]
                    ListItem(headlineContent = { Text(a.label, maxLines = 1) },
                        supportingContent = { Text(a.pkg, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        modifier = Modifier.clickable { onSelect(a) })
                }
            }
        }
    }
}
