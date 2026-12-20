@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class, ExperimentalFoundationApi::class)

package dev.sharkdroid.hook.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import dev.sharkdroid.hook.R
import dev.sharkdroid.hook.Tools

// ====================================================================================== licenses

data class Component(val name: String, val version: String, val license: String, val asset: String)

val COMPONENTS = listOf(
    Component("SharkHook", "", "GPL-3.0-or-later", "NOTICE.txt"),
    Component("friTap", "", "GPL-3.0", "GPL-3.0.txt"),
    Component("Frida", "", "wxWindows Library Licence 3.1", "frida.txt"),
    Component("Wireshark (tshark, dumpcap)", Tools.WIRESHARK_VERSION, "GPL-2.0-or-later", "GPL-2.0.txt"),
    Component("libpcap", "1.11.0", "BSD-3-Clause", "libpcap.txt"),
    Component("GLib", "2.88.3", "LGPL-2.1-or-later", "LGPL-2.1.txt"),
    Component("libgcrypt", "1.12.4", "LGPL-2.1-or-later", "LGPL-2.1.txt"),
    Component("libgpg-error", "1.61", "LGPL-2.1-or-later", "LGPL-2.1.txt"),
    Component("c-ares", "1.34.8", "MIT", "c-ares.txt"),
    Component("PCRE2", "10.49", "BSD-3-Clause WITH PCRE2-exception", "pcre2.txt"),
    Component("libxml2", "2.15.4", "MIT", "libxml2.txt"),
    Component("libffi", "3.8.0", "MIT", "libffi.txt"),
    Component("zstd-jni", "1.6.0-1", "BSD-2-Clause", "zstd-jni.txt"),
    Component("Brotli decoder", "0.1.2", "MIT", "brotli.txt"),
    Component("AndroidX, Jetpack Compose, Material Icons, Kotlin", "", "Apache-2.0", "Apache-2.0.txt"),
)

@Composable
fun LicensesScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    var open by remember { mutableStateOf<Int?>(null) }
    LargeScreen(stringResource(R.string.licenses_title), onBack) { inner ->
        LazyColumn(Modifier.fillMaxSize().padding(top = inner.calculateTopPadding()),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = bottomInset() + 16.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)) {
            items(COMPONENTS.size) { i ->
                val c = COMPONENTS[i]
                val expanded = open == i
                Surface(shape = groupedShape(i, COMPONENTS.size), color = MaterialTheme.colorScheme.surfaceContainerLow) {
                    Column {
                        ListItem(
                            headlineContent = { Text(c.name) },
                            supportingContent = { Text(listOf(c.version, c.license).filter { it.isNotEmpty() }.joinToString(" · ")) },
                            trailingContent = { Icon(Icons.Filled.ExpandMore, null, Modifier.rotate(if (expanded) 180f else 0f)) },
                            colors = itemColors(),
                            modifier = Modifier.clickable { open = if (expanded) null else i },
                        )
                        AnimatedVisibility(expanded) {
                            var text by remember { mutableStateOf<String?>(null) }
                            LaunchedEffect(c.asset) {
                                text = withContext(Dispatchers.IO) {
                                    runCatching { ctx.assets.open("licenses/" + c.asset).bufferedReader().readText() }.getOrDefault("")
                                }
                            }
                            Surface(color = MaterialTheme.colorScheme.surfaceContainerHighest, shape = MaterialTheme.shapes.medium,
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp)) {
                                SelectionContainer {
                                    Text(text ?: "…", style = Mono.small, modifier = Modifier.padding(12.dp))
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
