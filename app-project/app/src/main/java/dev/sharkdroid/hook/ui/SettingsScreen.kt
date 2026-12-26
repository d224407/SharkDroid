@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class, ExperimentalFoundationApi::class)

package dev.sharkdroid.hook.ui

import android.os.Build
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.outlined.Cable
import androidx.compose.material.icons.outlined.Gavel
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.MonitorHeart
import androidx.compose.material.icons.outlined.Palette
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.DarkMode
import androidx.compose.material.icons.outlined.Straighten
import androidx.compose.material.icons.outlined.VerticalAlignBottom
import androidx.compose.material3.ButtonGroupDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.ToggleButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.sharkdroid.hook.R
import dev.sharkdroid.hook.Tools

@Composable
fun SettingsScreen(
    themeMode: ThemeMode, dynamicColor: Boolean, snaplen: Int, autoScroll: Boolean, hookScan: Boolean, hookSocket: Boolean,
    stealthGumJsLoop: Boolean, stealthGmain: Boolean, stealthGdbus: Boolean,
    versionName: String, onBack: () -> Unit, onTheme: (ThemeMode) -> Unit, onDynamic: (Boolean) -> Unit, onSnaplen: (Int) -> Unit,
    onAutoScroll: (Boolean) -> Unit, onHookScan: (Boolean) -> Unit, onHookSocket: (Boolean) -> Unit,
    onStealthGumJsLoop: (Boolean) -> Unit, onStealthGmain: (Boolean) -> Unit, onStealthGdbus: (Boolean) -> Unit,
    onLicenses: () -> Unit, onDiagnostics: () -> Unit,
) {
    LargeScreen(stringResource(R.string.settings_title), onBack) { inner ->
        Column(Modifier.fillMaxSize().padding(top = inner.calculateTopPadding()).verticalScroll(rememberScrollState())
            .padding(bottom = bottomInset() + 16.dp)) {
            val dynAvailable = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
            SectionHeader(R.string.settings_appearance)
            Group(
                {
                    ListItem(
                        headlineContent = { Text(stringResource(R.string.settings_theme)) },
                        leadingContent = { Icon(Icons.Outlined.DarkMode, null) },
                        supportingContent = {
                            val opts = listOf(ThemeMode.SYSTEM to R.string.theme_system, ThemeMode.LIGHT to R.string.theme_light, ThemeMode.DARK to R.string.theme_dark)
                            Row(Modifier.fillMaxWidth().padding(top = 8.dp),
                                horizontalArrangement = Arrangement.spacedBy(ButtonGroupDefaults.ConnectedSpaceBetween)) {
                                opts.forEachIndexed { i, (m, label) ->
                                    ToggleButton(
                                        checked = themeMode == m, onCheckedChange = { onTheme(m) }, modifier = Modifier.weight(1f),
                                        shapes = when (i) {
                                            0 -> ButtonGroupDefaults.connectedLeadingButtonShapes()
                                            opts.lastIndex -> ButtonGroupDefaults.connectedTrailingButtonShapes()
                                            else -> ButtonGroupDefaults.connectedMiddleButtonShapes()
                                        },
                                    ) { Text(stringResource(label), maxLines = 1) }
                                }
                            }
                        },
                        colors = itemColors(),
                    )
                },
                { SwitchItem(Icons.Outlined.Palette, R.string.settings_dynamic,
                    if (dynAvailable) R.string.settings_dynamic_d else R.string.settings_dynamic_na, dynamicColor && dynAvailable, dynAvailable, onDynamic) },
            )

            SectionHeader(R.string.settings_capture)
            var snapMenu by remember { mutableStateOf(false) }
            Group(
                {
                    Box {
                        ListItem(
                            headlineContent = { Text(stringResource(R.string.settings_snaplen)) },
                            supportingContent = { Text(stringResource(R.string.settings_snaplen_d, formatCount(snaplen.toLong()))) },
                            leadingContent = { Icon(Icons.Outlined.Straighten, null) },
                            trailingContent = { Icon(Icons.Filled.ExpandMore, null) },
                            colors = itemColors(),
                            modifier = Modifier.clickable { snapMenu = true },
                        )
                        DropdownMenu(snapMenu, onDismissRequest = { snapMenu = false }, offset = androidx.compose.ui.unit.DpOffset(56.dp, 0.dp)) {
                            Settings.SNAPLENS.forEach { v ->
                                DropdownMenuItem(text = { Text(stringResource(R.string.bytes_value, formatCount(v.toLong()))) },
                                    onClick = { snapMenu = false; onSnaplen(v) })
                            }
                        }
                    }
                },
                { SwitchItem(Icons.Outlined.VerticalAlignBottom, R.string.settings_autoscroll, R.string.settings_autoscroll_d, autoScroll, true, onAutoScroll) },
            )

            SectionHeader(R.string.settings_hook)
            Group(
                { SwitchItem(Icons.Outlined.Search, R.string.settings_hook_scan, R.string.settings_hook_scan_d, hookScan, true, onHookScan) },
                { SwitchItem(Icons.Outlined.Cable, R.string.settings_hook_socket, R.string.settings_hook_socket_d, hookSocket, true, onHookSocket) },
            )

            SectionHeader(R.string.settings_stealth)
            Group(
                { SwitchItem(Icons.Outlined.Shield, R.string.settings_stealth_gumjsloop, R.string.settings_stealth_gumjsloop_d, stealthGumJsLoop, true, onStealthGumJsLoop) },
                { SwitchItem(Icons.Outlined.Shield, R.string.settings_stealth_gmain, R.string.settings_stealth_gmain_d, stealthGmain, true, onStealthGmain) },
                { SwitchItem(Icons.Outlined.Shield, R.string.settings_stealth_gdbus, R.string.settings_stealth_gdbus_d, stealthGdbus, true, onStealthGdbus) },
            )

            SectionHeader(R.string.settings_about)
            Group(
                {
                    ListItem(
                        headlineContent = { Text(stringResource(R.string.app_name)) },
                        supportingContent = { Text(stringResource(R.string.settings_version, versionName, Tools.WIRESHARK_VERSION)) },
                        leadingContent = { Icon(Icons.Outlined.Info, null) },
                        colors = itemColors(),
                    )
                },
                {
                    ListItem(
                        headlineContent = { Text(stringResource(R.string.licenses_title)) },
                        supportingContent = { Text(stringResource(R.string.licenses_d)) },
                        leadingContent = { Icon(Icons.Outlined.Gavel, null) },
                        colors = itemColors(),
                        modifier = Modifier.clickable(onClick = onLicenses),
                    )
                },
                {
                    ListItem(
                        headlineContent = { Text(stringResource(R.string.action_diagnostics)) },
                        supportingContent = { Text(stringResource(R.string.diag_d)) },
                        leadingContent = { Icon(Icons.Outlined.MonitorHeart, null) },
                        colors = itemColors(),
                        modifier = Modifier.clickable(onClick = onDiagnostics),
                    )
                },
            )
        }
    }
}
