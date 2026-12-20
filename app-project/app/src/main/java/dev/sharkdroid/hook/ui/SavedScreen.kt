@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class, ExperimentalFoundationApi::class)

package dev.sharkdroid.hook.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ListAlt
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.outlined.Inventory2
import androidx.compose.material.icons.outlined.SaveAlt
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.SignalCellularAlt
import androidx.compose.material.icons.outlined.Wifi
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Surface
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.Text
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import dev.sharkdroid.hook.R
import dev.sharkdroid.hook.Tools
import java.io.File
import java.text.DateFormat
import java.util.Date

// ====================================================================================== saved

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SavedScreen(
    items: List<SavedCapture>,
    snackbar: SnackbarHostState,
    onBack: () -> Unit,
    onOpen: (File) -> Unit,
    onShare: (File) -> Unit,
    onExport: (File) -> Unit,
    onDelete: (File) -> Unit,
) {
    val pending = remember { mutableStateListOf<File>() }
    val scope = rememberCoroutineScope()
    val ctx = LocalContext.current
    val currentDelete by rememberUpdatedState(onDelete)
    // Anything still waiting for "Undo" when the screen goes away is deleted for real.
    DisposableEffect(Unit) { onDispose { pending.toList().forEach { currentDelete(it) } } }
    fun requestDelete(f: File) {
        if (f in pending) return
        pending.add(f)
        scope.launch {
            val r = snackbar.showSnackbar(ctx.getString(R.string.msg_deleted, f.name), ctx.getString(R.string.action_undo),
                withDismissAction = false, duration = SnackbarDuration.Long)
            if (pending.remove(f) && r != SnackbarResult.ActionPerformed) currentDelete(f)
        }
    }
    val shown = items.filter { it.file !in pending }
    LargeScreen(stringResource(R.string.saved_title), onBack, null, snackbar) { inner ->
        if (shown.isEmpty()) {
            EmptyState(Icons.Outlined.Inventory2, stringResource(R.string.saved_empty_title), stringResource(R.string.saved_empty_body),
                Modifier.padding(inner))
        } else {
            LazyColumn(Modifier.fillMaxSize().padding(top = inner.calculateTopPadding()),
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = bottomInset() + 16.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp)) {
                items(shown.size, key = { shown[it].file.name }) { i ->
                    SavedRow(shown[i], groupedShape(i, shown.size), onOpen, onShare, onExport, ::requestDelete, Modifier.animateItem())
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SavedRow(c: SavedCapture, shape: androidx.compose.ui.graphics.Shape, onOpen: (File) -> Unit, onShare: (File) -> Unit, onExport: (File) -> Unit,
                     onDelete: (File) -> Unit, modifier: Modifier) {
    val state = rememberSwipeToDismissBoxState()
    LaunchedEffect(state.currentValue) {
        if (state.currentValue == SwipeToDismissBoxValue.EndToStart) { onDelete(c.file); state.snapTo(SwipeToDismissBoxValue.Settled) }
    }
    SwipeToDismissBox(
        state = state, modifier = modifier.clip(shape),
        enableDismissFromStartToEnd = false,
        enableDismissFromEndToStart = !c.isLive,
        backgroundContent = {
            Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.errorContainer).padding(horizontal = 24.dp),
                contentAlignment = Alignment.CenterEnd) {
                Icon(Icons.Filled.Delete, stringResource(R.string.action_delete), tint = MaterialTheme.colorScheme.onErrorContainer)
            }
        },
    ) {
        var menu by remember { mutableStateOf(false) }
        val name = c.file.name
        val icon = when {
            name.startsWith("cap_wlan") -> Icons.Outlined.Wifi
            name.startsWith("cap_rmnet") || name.startsWith("cap_ccmni") -> Icons.Outlined.SignalCellularAlt
            name.startsWith("imp_") -> Icons.Outlined.Description
            else -> Icons.AutoMirrored.Filled.ListAlt
        }
        Surface(color = MaterialTheme.colorScheme.surfaceContainerLow, shape = shape) {
        ListItem(
            headlineContent = { Text(name, maxLines = 1, overflow = TextOverflow.MiddleEllipsis) },
            supportingContent = {
                Column {
                    Text(Tools.humanBytes(c.size) + " · " + DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(c.modified)),
                        style = MaterialTheme.typography.bodySmall)
                    if (c.isLive || c.isCurrent) Row(Modifier.padding(top = 4.dp)) {
                        if (c.isLive) TagChip(stringResource(R.string.saved_live), leading = { RecDot(6) })
                        else TagChip(stringResource(R.string.saved_current))
                    }
                }
            },
            leadingContent = {
                Surface(shape = if (c.isLive) SharkShapesDeco.active else SharkShapesDeco.file,
                    color = MaterialTheme.colorScheme.secondaryContainer, modifier = Modifier.size(48.dp)) {
                    Box(contentAlignment = Alignment.Center) { Icon(icon, null, tint = MaterialTheme.colorScheme.onSecondaryContainer) }
                }
            },
            trailingContent = {
                Box {
                    IconButton(onClick = { menu = true }) { Icon(Icons.Filled.MoreVert, stringResource(R.string.more_options)) }
                    DropdownMenu(menu, onDismissRequest = { menu = false }) {
                        DropdownMenuItem(text = { Text(stringResource(R.string.action_open)) }, leadingIcon = { Icon(Icons.AutoMirrored.Outlined.OpenInNew, null) },
                            enabled = !c.isLive, onClick = { menu = false; onOpen(c.file) })
                        DropdownMenuItem(text = { Text(stringResource(R.string.action_share)) }, leadingIcon = { Icon(Icons.Outlined.Share, null) },
                            onClick = { menu = false; onShare(c.file) })
                        DropdownMenuItem(text = { Text(stringResource(R.string.action_export)) }, leadingIcon = { Icon(Icons.Outlined.SaveAlt, null) },
                            onClick = { menu = false; onExport(c.file) })
                        DropdownMenuItem(text = { Text(stringResource(R.string.action_delete)) }, leadingIcon = { Icon(Icons.Filled.Delete, null) },
                            enabled = !c.isLive, onClick = { menu = false; onDelete(c.file) })
                    }
                }
            },
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            modifier = Modifier.clickable(enabled = !c.isLive) { onOpen(c.file) },
        )
        }
    }
}
