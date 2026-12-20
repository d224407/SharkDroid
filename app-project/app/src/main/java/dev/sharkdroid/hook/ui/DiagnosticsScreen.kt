@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class, ExperimentalFoundationApi::class)

package dev.sharkdroid.hook.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.outlined.AdminPanelSettings
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material.icons.outlined.Insights
import androidx.compose.material.icons.outlined.Policy
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import dev.sharkdroid.hook.IfaceInfo
import dev.sharkdroid.hook.R
import dev.sharkdroid.hook.Tools

// ====================================================================================== diagnostics

@Composable
fun DiagnosticsScreen(
    root: RootStatus, rootDetail: String, sandbox: String, libDir: String, ifaces: List<IfaceInfo>, dumpcapLog: String,
    fridaOk: Boolean, hookLog: String, snackbar: SnackbarHostState,
    onBack: () -> Unit, onRetryRoot: () -> Unit, onCopy: (String) -> Unit, runPcapList: suspend () -> String,
) {
    var pcap by remember { mutableStateOf<String?>(null) }
    var pcapRunning by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val full = buildString {
        append("SharkHook / Wireshark ${Tools.WIRESHARK_VERSION} arm64\nroot: $root $rootDetail\nsandbox: $sandbox\nlibDir: $libDir\n\n")
        ifaces.forEach { append("${it.name}\t${it.type}\ttype=${it.arpType}\tstate=${it.operState}\tflags=0x${Integer.toHexString(it.flags)}\t${it.addrs.joinToString(",")}\n") }
        append("\nfrida: $fridaOk\n").append(hookLog)
        append("\ndumpcap:\n").append(dumpcapLog)
    }
    LargeScreen(
        stringResource(R.string.action_diagnostics), onBack, snackbar = snackbar,
        actions = { IconButton(onClick = { onCopy(full) }) { Icon(Icons.Filled.ContentCopy, stringResource(R.string.action_copy_all)) } },
    ) { inner ->
        LazyColumn(Modifier.fillMaxSize().padding(top = inner.calculateTopPadding()),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = bottomInset() + 16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)) {
            item {
                DiagCard(Icons.Outlined.AdminPanelSettings, stringResource(R.string.diag_root),
                    stringResource(when (root) { RootStatus.OK -> R.string.diag_root_ok; RootStatus.DENIED -> R.string.diag_root_denied; else -> R.string.diag_root_checking }),
                    ok = root == RootStatus.OK) {
                    if (rootDetail.isNotEmpty()) Text(rootDetail, style = Mono.small, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (root != RootStatus.OK) FilledTonalButton(onClick = onRetryRoot, shapes = ButtonDefaults.shapes()) { Text(stringResource(R.string.action_retry)) }
                }
            }
            item { DiagCard(Icons.Outlined.Security, stringResource(R.string.diag_sandbox), sandbox, ok = sandbox.startsWith("✓")) {} }
            item {
                DiagCard(Icons.Outlined.Terminal, stringResource(R.string.diag_libdir), libDir, ok = null) {
                    FilledTonalButton(onClick = {
                        pcapRunning = true
                        scope.launch { pcap = runPcapList(); pcapRunning = false }
                    }, enabled = !pcapRunning, shapes = ButtonDefaults.shapes()) {
                        if (pcapRunning) LoadingIndicator(Modifier.size(24.dp))
                        else Icon(Icons.Filled.Refresh, null, Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp)); Text("dumpcap -D")
                    }
                    pcap?.let { Text(it, style = Mono.small, modifier = Modifier.padding(top = 8.dp)) }
                }
            }
            item {
                DiagCard(Icons.Outlined.LockOpen, stringResource(R.string.diag_frida),
                    stringResource(if (fridaOk) R.string.diag_frida_ok else R.string.diag_frida_missing), ok = fridaOk) {
                    if (hookLog.isNotEmpty()) Text(hookLog, style = Mono.small, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            item {
                DiagCard(Icons.Outlined.Insights, stringResource(R.string.diag_ifaces), stringResource(R.string.diag_ifaces_count, ifaces.size), ok = null) {
                    ifaces.forEach {
                        Row(Modifier.padding(vertical = 2.dp)) {
                            Text(it.name, style = Mono.small, modifier = Modifier.width(110.dp), maxLines = 1)
                            Text("${stringResource(it.type.label())} · ${it.operState} · ${it.displayAddrs.joinToString(" ")}",
                                style = Mono.small, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
            item {
                DiagCard(Icons.Outlined.Policy, stringResource(R.string.diag_dumpcap_log), "", ok = null) {
                    Text(dumpcapLog.ifEmpty { stringResource(R.string.diag_none) }, style = Mono.small)
                }
            }
        }
    }
}

@Composable
private fun DiagCard(icon: ImageVector, title: String, value: String, ok: Boolean?, content: @Composable () -> Unit) {
    val ex = LocalExtraColors.current
    Card(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.extraLarge,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
        Column(Modifier.padding(20.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(shape = if (ok == true) SharkShapesDeco.active else SharkShapesDeco.calm, modifier = Modifier.size(44.dp), color = when (ok) {
                    true -> ex.validContainer; false -> MaterialTheme.colorScheme.errorContainer; null -> MaterialTheme.colorScheme.secondaryContainer
                }) {
                    Box(contentAlignment = Alignment.Center) { Icon(icon, null, Modifier.size(22.dp)) }
                }
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text(title, style = MaterialTheme.typography.titleSmallEmphasized)
                    if (value.isNotEmpty()) Text(value, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Column(Modifier.padding(top = 8.dp)) { content() }
        }
    }
}
