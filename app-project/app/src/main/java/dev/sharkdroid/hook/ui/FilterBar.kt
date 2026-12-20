@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class, ExperimentalFoundationApi::class, ExperimentalLayoutApi::class)

package dev.sharkdroid.hook.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.FilterList
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Lightbulb
import androidx.compose.material3.DockedSearchBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SearchBarDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringArrayResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.sharkdroid.hook.R

// ------------------------------------------------------------------------------------ filter bar

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
internal fun DisplayFilterBar(
    query: String, validity: FilterValidity, error: String?, history: List<String>, applied: String,
    initialExpanded: Boolean,
    onQuery: (String) -> Unit, onApply: (String) -> Unit, onClearHistory: () -> Unit,
) {
    var expanded by rememberSaveable { mutableStateOf(initialExpanded) }
    val ex = LocalExtraColors.current
    val cs = MaterialTheme.colorScheme
    val container = when (validity) {
        FilterValidity.VALID -> ex.validContainer
        FilterValidity.INVALID -> cs.errorContainer
        else -> cs.surfaceContainerHigh
    }
    val onContainer = when (validity) {
        FilterValidity.VALID -> ex.onValidContainer
        FilterValidity.INVALID -> cs.onErrorContainer
        else -> cs.onSurface
    }
    val descs = stringArrayResource(R.array.filter_suggestion_desc)
    fun submit(f: String) { onQuery(f); onApply(f); expanded = false }

    DockedSearchBar(
        inputField = {
            SearchBarDefaults.InputField(
                query = query,
                onQueryChange = onQuery,
                onSearch = { submit(it) },
                expanded = expanded,
                onExpandedChange = { expanded = it },
                placeholder = { Text(stringResource(R.string.filter_hint), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                leadingIcon = {
                    if (expanded) IconButton(onClick = { expanded = false }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.action_back))
                    } else Icon(Icons.Filled.FilterList, null)
                },
                trailingIcon = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        when (validity) {
                            FilterValidity.CHECKING -> LoadingIndicator(Modifier.size(28.dp))
                            FilterValidity.VALID -> Icon(Icons.Filled.CheckCircle, stringResource(R.string.filter_valid), tint = onContainer)
                            FilterValidity.INVALID -> Icon(Icons.Filled.ErrorOutline, stringResource(R.string.filter_invalid), tint = onContainer)
                            FilterValidity.EMPTY -> {}
                        }
                        if (query.isNotEmpty() || applied.isNotEmpty()) IconButton(onClick = { onQuery(""); if (applied.isNotEmpty()) onApply("") }) {
                            Icon(Icons.Filled.Clear, stringResource(R.string.action_clear_filter))
                        }
                    }
                },
                colors = SearchBarDefaults.inputFieldColors(focusedTextColor = onContainer, unfocusedTextColor = onContainer,
                    focusedContainerColor = container, unfocusedContainerColor = container),
            )
        },
        expanded = expanded,
        onExpandedChange = { expanded = it },
        colors = SearchBarDefaults.colors(containerColor = if (expanded) cs.surfaceContainerHigh else container),
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
    ) {
        Column(Modifier.verticalScroll(rememberScrollState()).padding(bottom = 12.dp)) {
            if (validity == FilterValidity.INVALID && error != null) {
                Row(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.Top) {
                    Icon(Icons.Filled.ErrorOutline, null, tint = cs.error, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(error, style = MaterialTheme.typography.bodySmall, color = cs.error)
                }
            }
            if (history.isNotEmpty()) {
                Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.filter_recent), style = MaterialTheme.typography.labelLarge,
                        color = cs.primary, modifier = Modifier.weight(1f))
                    TextButton(onClick = onClearHistory) { Text(stringResource(R.string.action_clear_history)) }
                }
                history.take(6).forEach { h ->
                    ListItem(
                        headlineContent = { Text(h, style = Mono.body, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        leadingContent = { Icon(Icons.Filled.History, null) },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                        modifier = Modifier.combinedClickableCompat { submit(h) },
                    )
                }
            }
            Text(stringResource(R.string.filter_suggestions), style = MaterialTheme.typography.labelLarge, color = cs.primary,
                modifier = Modifier.padding(start = 16.dp, top = 12.dp, bottom = 4.dp))
            FILTER_SUGGESTIONS.forEachIndexed { i, f ->
                ListItem(
                    headlineContent = { Text(f, style = Mono.body) },
                    supportingContent = descs.getOrNull(i)?.let { d -> { Text(d) } },
                    leadingContent = { Icon(Icons.Filled.Lightbulb, null) },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    modifier = Modifier.combinedClickableCompat { onQuery(f) },
                )
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
private fun Modifier.combinedClickableCompat(onClick: () -> Unit) = this.combinedClickable(onClick = onClick)
