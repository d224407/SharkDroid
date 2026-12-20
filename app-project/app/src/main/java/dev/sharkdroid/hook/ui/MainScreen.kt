@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class, ExperimentalFoundationApi::class, ExperimentalLayoutApi::class)

package dev.sharkdroid.hook.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.FilterAlt
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.outlined.Analytics
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material.icons.outlined.DeleteSweep
import androidx.compose.material.icons.outlined.FileOpen
import androidx.compose.material.icons.outlined.Inventory2
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.SaveAlt
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.WifiFind
import androidx.compose.material.icons.outlined.AdminPanelSettings
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SmallFloatingActionButton
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.sharkdroid.hook.AppTarget
import dev.sharkdroid.hook.CaptureManager
import dev.sharkdroid.hook.HookManager
import dev.sharkdroid.hook.HookMode
import dev.sharkdroid.hook.IfaceInfo
import dev.sharkdroid.hook.PacketRow
import dev.sharkdroid.hook.R
import dev.sharkdroid.hook.Tools

enum class MainMenu { OPEN, SAVED, STATS, RESOURCES, HYGIENE, EXPORT, KEYS, SHARE, DIAGNOSTICS, SETTINGS, CLEAR }
enum class MainSheet { NONE, IFACES, START, APPS }

/** App targeting state of the start sheet: which app to capture / hook and how. */
class AppPanel(
    val apps: List<AppTarget>, val loading: Boolean, val target: AppTarget?,
    val onlyApp: Boolean, val decrypt: Boolean, val mode: HookMode,
    val onSelect: (AppTarget?) -> Unit, val onOnlyApp: (Boolean) -> Unit,
    val onDecrypt: (Boolean) -> Unit, val onMode: (HookMode) -> Unit,
)

/** Common display filters offered as suggestions (descriptions in R.array.filter_suggestion_desc). */
val FILTER_SUGGESTIONS = listOf(
    "dns", "tls.handshake.type == 1", "http.request", "quic", "tcp.port == 443",
    "tcp.analysis.flags", "icmp || icmpv6", "arp", "!(arp || dns || icmp)", "frame.len > 1000",
)
val CAPTURE_FILTER_SUGGESTIONS = listOf("tcp port 443", "udp port 53", "not port 5555", "icmp or icmp6", "tcp", "udp")

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    state: MainUiState,
    ifaces: List<IfaceInfo>,
    ifacesLoading: Boolean,
    rows: List<PacketRow>,
    rowsVersion: Int,
    filterQuery: String,
    filterValidity: FilterValidity,
    filterError: String?,
    filterHistory: List<String>,
    captureFilter: String,
    appPanel: AppPanel,
    autoScrollDefault: Boolean,
    snackbar: SnackbarHostState,
    onFilterQuery: (String) -> Unit,
    onApplyFilter: (String) -> Unit,
    onClearHistory: () -> Unit,
    onSelectIface: (IfaceInfo) -> Unit,
    onRefreshIfaces: () -> Unit,
    onRetryRoot: () -> Unit,
    onStart: (String) -> Unit,
    onStop: () -> Unit,
    onPacketClick: (PacketRow) -> Unit,
    onMenu: (MainMenu) -> Unit,
    onMessage: (String) -> Unit,
    initialSheet: MainSheet = MainSheet.NONE,
    initialFilterExpanded: Boolean = false,
) {
    var sheet by rememberSaveable { mutableStateOf(initialSheet) }
    var follow by rememberSaveable { mutableStateOf(autoScrollDefault) }
    val idle = state.capture == CaptureManager.State.IDLE
    val listState = rememberLazyListState()
    val dark = LocalExtraColors.current.dark

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(stringResource(R.string.app_name), maxLines = 1, style = MaterialTheme.typography.titleLargeEmphasized)
                        Text(
                            state.fileName ?: stringResource(R.string.subtitle_version, Tools.WIRESHARK_VERSION),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1, overflow = TextOverflow.MiddleEllipsis,
                        )
                    }
                },
                actions = { MainOverflow(state, onMenu) },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
        floatingActionButton = {
            CaptureFab(state) {
                when (state.capture) {
                    CaptureManager.State.IDLE ->
                        if (state.root == RootStatus.OK) sheet = MainSheet.START
                        else onRetryRoot()
                    CaptureManager.State.STARTING, CaptureManager.State.CAPTURING -> onStop()
                    CaptureManager.State.STOPPING -> {}
                }
            }
        },
    ) { inner ->
        val bottomInset = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
        Column(Modifier.fillMaxSize().padding(top = inner.calculateTopPadding())) {
            AnimatedVisibility(state.root == RootStatus.DENIED) { RootBanner(onRetryRoot) }
            InterfaceSelector(state.iface, enabled = idle, loading = ifacesLoading || state.root == RootStatus.CHECKING) {
                sheet = MainSheet.IFACES
            }
            HookStatus(state)
            DisplayFilterBar(
                query = filterQuery, validity = filterValidity, error = filterError, history = filterHistory,
                applied = state.appliedFilter, initialExpanded = initialFilterExpanded,
                onQuery = onFilterQuery, onApply = onApplyFilter, onClearHistory = onClearHistory,
            )
            StatsBar(state, follow, onFollow = { follow = it })
            Box(Modifier.weight(1f).fillMaxWidth()) {
                if (rows.isEmpty() && rowsVersion >= 0) {
                    when {
                        state.capture != CaptureManager.State.IDLE -> EmptyState(
                            Icons.Outlined.WifiFind, stringResource(R.string.empty_waiting_title),
                            stringResource(R.string.empty_waiting_body, state.iface.name))
                        state.fileName != null && state.dissecting -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                            LoadingIndicator(Modifier.size(64.dp))
                        }
                        state.fileName != null -> EmptyState(Icons.Filled.FilterAlt, stringResource(R.string.empty_filtered_title),
                            stringResource(R.string.empty_filtered_body))
                        else -> EmptyState(
                            Icons.Outlined.WifiFind, stringResource(R.string.empty_title), stringResource(R.string.empty_body),
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                FilledTonalButton(onClick = { onMenu(MainMenu.OPEN) }, shapes = ButtonDefaults.shapes()) {
                                    Icon(Icons.Outlined.FileOpen, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
                                    Text(stringResource(R.string.action_open_file))
                                }
                                FilledTonalButton(onClick = { onMenu(MainMenu.SAVED) }, shapes = ButtonDefaults.shapes()) {
                                    Icon(Icons.Outlined.Inventory2, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
                                    Text(stringResource(R.string.action_saved))
                                }
                            }
                        }
                    }
                } else {
                    PacketList(rows, rowsVersion, listState, follow, dark, bottomInset,
                        onUserScrollUp = { follow = false }, onClick = onPacketClick, onApplyFilter = onApplyFilter, onMessage = onMessage)
                }
                val showJump by remember { derivedStateOf { listState.canScrollForward } }
                androidx.compose.animation.AnimatedVisibility(
                    visible = !follow && showJump && rows.isNotEmpty(),
                    enter = scaleIn() + fadeIn(), exit = scaleOut() + fadeOut(),
                    modifier = Modifier.align(Alignment.BottomEnd).padding(end = 20.dp, bottom = bottomInset + 92.dp),
                ) {
                    SmallFloatingActionButton(onClick = { follow = true },
                        containerColor = MaterialTheme.colorScheme.secondaryContainer) {
                        Icon(Icons.Filled.ArrowDownward, stringResource(R.string.action_jump_latest))
                    }
                }
            }
        }
    }

    when (sheet) {
        MainSheet.IFACES -> InterfaceSheet(ifaces, state.iface, ifacesLoading,
            onSelect = { onSelectIface(it); sheet = MainSheet.NONE }, onRefresh = onRefreshIfaces,
            onDismiss = { sheet = MainSheet.NONE })
        MainSheet.START -> StartCaptureSheet(state.iface, captureFilter, appPanel,
            onChangeIface = { sheet = MainSheet.IFACES },
            onPickApp = { sheet = MainSheet.APPS },
            onStart = { onStart(it); sheet = MainSheet.NONE },
            onDismiss = { sheet = MainSheet.NONE })
        MainSheet.APPS -> AppPickerSheet(appPanel,
            onSelect = { appPanel.onSelect(it); sheet = MainSheet.START },
            onDismiss = { sheet = MainSheet.START })
        MainSheet.NONE -> {}
    }
}

@Composable
private fun MainOverflow(state: MainUiState, onMenu: (MainMenu) -> Unit) {
    var open by remember { mutableStateOf(false) }
    val hasFile = state.fileName != null
    val idle = state.capture == CaptureManager.State.IDLE
    IconButton(onClick = { open = true }) { Icon(Icons.Filled.MoreVert, stringResource(R.string.more_options)) }
    DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
        @Composable
        fun item(text: Int, icon: ImageVector, m: MainMenu, enabled: Boolean = true) = DropdownMenuItem(
            text = { Text(stringResource(text)) }, leadingIcon = { Icon(icon, null) }, enabled = enabled,
            onClick = { open = false; onMenu(m) })
        item(R.string.action_open_file, Icons.Outlined.FileOpen, MainMenu.OPEN, idle)
        item(R.string.action_saved, Icons.Outlined.Inventory2, MainMenu.SAVED)
        HorizontalDivider()
        item(R.string.action_stats, Icons.Outlined.Analytics, MainMenu.STATS, hasFile)
        item(R.string.action_resources, Icons.Outlined.Download, MainMenu.RESOURCES, hasFile)
        item(R.string.action_hygiene, Icons.Outlined.Shield, MainMenu.HYGIENE, hasFile)
        item(R.string.action_export, Icons.Outlined.SaveAlt, MainMenu.EXPORT, hasFile)
        item(R.string.action_keys, Icons.Outlined.Key, MainMenu.KEYS, hasFile)
        item(R.string.action_share, Icons.Outlined.Share, MainMenu.SHARE, hasFile)
        item(R.string.action_clear, Icons.Outlined.DeleteSweep, MainMenu.CLEAR, hasFile && idle)
        HorizontalDivider()
        item(R.string.action_diagnostics, Icons.Outlined.MonitorHeart, MainMenu.DIAGNOSTICS)
        item(R.string.action_settings, Icons.Outlined.Settings, MainMenu.SETTINGS)
    }
}

@Composable
private fun HookStatus(state: MainUiState) {
    if (state.hook == HookManager.State.IDLE) return
    val failed = state.hook == HookManager.State.FAILED
    val status = stringResource(when (state.hook) {
        HookManager.State.HOOKED -> R.string.hook_active
        HookManager.State.FAILED -> R.string.hook_failed
        else -> R.string.hook_starting
    })
    Surface(shape = MaterialTheme.shapes.large,
        color = if (failed) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.secondaryContainer,
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp)) {
        Row(Modifier.padding(horizontal = 12.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.LockOpen, null, Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("${state.hookApp ?: ""} · $status · " + stringResource(R.string.hook_keys, state.keys),
                style = MaterialTheme.typography.labelLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable
private fun RootBanner(onRetry: () -> Unit) {
    Card(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
        shape = MaterialTheme.shapes.extraLarge,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
    ) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Surface(shape = SharkShapesDeco.calm, color = MaterialTheme.colorScheme.error, modifier = Modifier.size(44.dp)) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(Icons.Outlined.AdminPanelSettings, null, tint = MaterialTheme.colorScheme.onError)
                }
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.root_needed_title), style = MaterialTheme.typography.titleSmallEmphasized,
                    color = MaterialTheme.colorScheme.onErrorContainer)
                Text(stringResource(R.string.root_needed_body), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer)
            }
            Button(onClick = onRetry, shapes = ButtonDefaults.shapes(),
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError)) { Text(stringResource(R.string.action_retry)) }
        }
    }
}
