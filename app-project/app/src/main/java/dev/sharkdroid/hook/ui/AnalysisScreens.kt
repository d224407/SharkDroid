@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)

package dev.sharkdroid.hook.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.SaveAlt
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SuggestionChip
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.sharkdroid.hook.HttpObject
import dev.sharkdroid.hook.HygieneFinding
import dev.sharkdroid.hook.R
import dev.sharkdroid.hook.Severity

@Composable
private fun Loading() {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { LoadingIndicator(Modifier.size(64.dp)) }
}

@Composable
private fun Empty(text: Int) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Text(stringResource(text), color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** HTTP objects of the open capture (decrypted HTTPS included when keys are present). */
@Composable
fun ResourcesScreen(
    items: List<HttpObject>?, subtitle: String?, onBack: () -> Unit,
    onSave: (HttpObject) -> Unit, onSaveAll: () -> Unit, onCopyUrl: (String) -> Unit,
) {
    Scaffold(topBar = {
        BackTopBar(stringResource(R.string.title_resources), onBack, subtitle, scroll = null) {
            if (!items.isNullOrEmpty()) IconButton(onClick = onSaveAll) { Icon(Icons.Filled.SaveAlt, stringResource(R.string.action_save_all)) }
        }
    }) { inner ->
        Box(Modifier.fillMaxSize().padding(top = inner.calculateTopPadding())) {
            when {
                items == null -> Loading()
                items.isEmpty() -> Empty(R.string.resources_empty)
                else -> LazyColumn(contentPadding = androidx.compose.foundation.layout.PaddingValues(bottom = bottomInset() + 16.dp)) {
                    items(items, key = { it.frame }) { o ->
                        ListItem(
                            overlineContent = {
                                Text(listOf("#${o.frame}", if (o.isResponse) o.code else o.method, o.type.substringBefore(';')).filter { it.isNotEmpty() }.joinToString(" · "),
                                    style = Mono.small)
                            },
                            headlineContent = { Text(o.fileName, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                            supportingContent = { Text(o.url, maxLines = 2, overflow = TextOverflow.Ellipsis, style = Mono.small) },
                            trailingContent = {
                                Row {
                                    IconButton(onClick = { onCopyUrl(o.url) }) { Icon(Icons.Filled.ContentCopy, stringResource(R.string.action_copy)) }
                                    IconButton(onClick = { onSave(o) }) { Icon(Icons.Filled.SaveAlt, stringResource(R.string.action_save)) }
                                }
                            },
                        )
                    }
                }
            }
        }
    }
}

/** Transport-security findings (friTap TLS hygiene checks) for the open capture. */
@Composable
fun HygieneScreen(findings: List<HygieneFinding>?, subtitle: String?, onBack: () -> Unit) {
    Scaffold(topBar = { BackTopBar(stringResource(R.string.title_hygiene), onBack, subtitle, scroll = null) {} }) { inner ->
        Box(Modifier.fillMaxSize().padding(top = inner.calculateTopPadding())) {
            when {
                findings == null -> Loading()
                findings.isEmpty() -> Empty(R.string.hygiene_clean)
                else -> LazyColumn(contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp, 8.dp, 16.dp, bottomInset() + 16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(findings) { f ->
                        val tone = when (f.severity) {
                            Severity.HIGH -> MaterialTheme.colorScheme.errorContainer
                            Severity.MEDIUM -> MaterialTheme.colorScheme.tertiaryContainer
                            Severity.LOW -> MaterialTheme.colorScheme.surfaceContainerHigh
                        }
                        Surface(shape = MaterialTheme.shapes.large, color = tone, modifier = Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(16.dp)) {
                                Text(f.title, style = MaterialTheme.typography.titleMedium)
                                Spacer(Modifier.height(4.dp))
                                Text(f.detail, style = MaterialTheme.typography.bodyMedium)
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    SuggestionChip(onClick = {}, label = { Text(f.severity.name) })
                                    SuggestionChip(onClick = {}, label = { Text(f.cwe) })
                                    f.masvs.take(1).forEach { SuggestionChip(onClick = {}, label = { Text(it.removePrefix("MASVS-")) }) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
