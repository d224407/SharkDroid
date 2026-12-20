@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class, ExperimentalFoundationApi::class, ExperimentalLayoutApi::class)

package dev.sharkdroid.hook.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.sharkdroid.hook.IfaceInfo
import dev.sharkdroid.hook.IfaceType
import dev.sharkdroid.hook.R

// ------------------------------------------------------------------------------------ sheets

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InterfaceSheet(
    ifaces: List<IfaceInfo>, selected: IfaceInfo, loading: Boolean,
    onSelect: (IfaceInfo) -> Unit, onRefresh: () -> Unit, onDismiss: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        InterfaceSheetContent(ifaces, selected, loading, onSelect, onRefresh)
    }
}

@Composable
fun InterfaceSheetContent(ifaces: List<IfaceInfo>, selected: IfaceInfo, loading: Boolean,
                          onSelect: (IfaceInfo) -> Unit, onRefresh: () -> Unit) {
    Column(Modifier.padding(bottom = 16.dp)) {
        Row(Modifier.fillMaxWidth().padding(start = 24.dp, end = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.sheet_iface_title), style = MaterialTheme.typography.titleLargeEmphasized)
            }
            if (loading) LoadingIndicator(Modifier.size(40.dp))
            else IconButton(onClick = onRefresh) { Icon(Icons.Filled.Refresh, stringResource(R.string.action_refresh)) }
        }
        Spacer(Modifier.height(8.dp))
        val active = ifaces.filter { it.type == IfaceType.ANY || it.isUp }
        val inactive = ifaces.filter { it.type != IfaceType.ANY && !it.isUp }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            item { SectionHeader(R.string.iface_group_active) }
            items(active.size, key = { "a" + active[it].name }) {
                IfaceRow(active[it], active[it].name == selected.name, groupedShape(it, active.size), onSelect)
            }
            if (inactive.isNotEmpty()) {
                item { SectionHeader(R.string.iface_group_inactive) }
                items(inactive.size, key = { "i" + inactive[it].name }) {
                    IfaceRow(inactive[it], inactive[it].name == selected.name, groupedShape(it, inactive.size), onSelect)
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun IfaceRow(i: IfaceInfo, selected: Boolean, shape: androidx.compose.ui.graphics.Shape, onSelect: (IfaceInfo) -> Unit) {
    Surface(
        onClick = { onSelect(i) }, shape = shape, modifier = Modifier.padding(horizontal = 16.dp),
        color = if (selected) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        ListItem(
            headlineContent = { Text(i.name, style = MaterialTheme.typography.titleMediumEmphasized) },
            supportingContent = {
                Column {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp),
                        modifier = Modifier.padding(vertical = 4.dp)) {
                        TagChip(stringResource(i.type.label()))
                        if (i.type != IfaceType.ANY) StateChip(i)
                    }
                    val a = if (i.type == IfaceType.ANY) stringResource(R.string.iface_any_desc)
                        else i.displayAddrs.take(2).joinToString("  ").ifEmpty { stringResource(R.string.iface_no_addr) }
                    Text(a, style = Mono.small, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2)
                }
            },
            leadingContent = { IfaceAvatar(i, 44) },
            trailingContent = { RadioButton(selected = selected, onClick = { onSelect(i) }) },
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        )
    }
}
