@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class, ExperimentalFoundationApi::class, ExperimentalLayoutApi::class)

package dev.sharkdroid.hook.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.FilterAlt
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.geometry.Offset
import dev.sharkdroid.hook.PacketRow
import dev.sharkdroid.hook.R

// ------------------------------------------------------------------------------------ packet list

@Composable
internal fun PacketList(
    rows: List<PacketRow>, rowsVersion: Int, listState: androidx.compose.foundation.lazy.LazyListState,
    follow: Boolean, dark: Boolean, bottomInset: androidx.compose.ui.unit.Dp,
    onUserScrollUp: () -> Unit, onClick: (PacketRow) -> Unit, onApplyFilter: (String) -> Unit, onMessage: (String) -> Unit,
) {
    val count = rows.size
    LaunchedEffect(rowsVersion, follow) {
        if (follow && count > 0) listState.scrollToItem(count - 1)
    }
    val nested = remember {
        object : NestedScrollConnection {
            override fun onPreScroll(available: Offset, source: NestedScrollSource): Offset {
                if (source == NestedScrollSource.UserInput && available.y > 0f) onUserScrollUp()
                return Offset.Zero
            }
        }
    }
    LazyColumn(
        state = listState,
        modifier = Modifier.fillMaxSize().nestedScroll(nested),
        contentPadding = PaddingValues(bottom = bottomInset + 96.dp),
    ) {
        items(count = count, key = { i -> rows.getOrNull(i)?.num ?: (-i - 1) }, contentType = { 0 }) { i ->
            val r = rows.getOrNull(i) ?: return@items
            PacketRowItem(r, dark, onClick, onApplyFilter, onMessage)
        }
    }
}

private val IPV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
private val IPV6 = Regex("^[0-9A-Fa-f:]+:[0-9A-Fa-f:.]*$")
private val PROTO = Regex("^[A-Za-z][A-Za-z0-9.]*$")

/** Build a display filter for a packet-list address (IPv4/IPv6 only). */
fun addrFilter(a: String): String? = when {
    IPV4.matches(a) -> "ip.addr == $a"
    IPV6.matches(a) -> "ipv6.addr == $a"
    else -> null
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun PacketRowItem(r: PacketRow, dark: Boolean, onClick: (PacketRow) -> Unit, onApplyFilter: (String) -> Unit, onMessage: (String) -> Unit) {
    val color = ProtoColors.colorFor(r, dark)
    val tint = color.copy(alpha = if (dark) 0.10f else 0.06f)
    val divider = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f)
    var menu by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    val copied = stringResource(R.string.msg_copied)
    Box {
        Column(
            Modifier.fillMaxWidth()
                .combinedClickable(onClick = { onClick(r) }, onLongClick = { menu = true })
                .drawBehind {
                    drawRect(tint)
                    drawRect(color, size = Size(4.dp.toPx(), size.height))
                    val h = 0.5.dp.toPx()
                    drawRect(divider, topLeft = Offset(0f, size.height - h), size = Size(size.width, h))
                }
                .padding(start = 16.dp, end = 12.dp, top = 8.dp, bottom = 8.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(r.num.toString(), style = Mono.small, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.width(64.dp), maxLines = 1)
                Text(r.time, style = Mono.small, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                Spacer(Modifier.weight(1f))
                Surface(shape = RoundedCornerShape(6.dp), color = color.copy(alpha = if (dark) 0.22f else 0.14f)) {
                    Text(r.proto.ifEmpty { "?" }, style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = color, maxLines = 1, modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp))
                }
                Spacer(Modifier.width(8.dp))
                Text(r.len.toString(), style = Mono.small, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.width(40.dp), maxLines = 1, textAlign = androidx.compose.ui.text.style.TextAlign.End)
            }
            Text("${r.src}  →  ${r.dst}", style = Mono.small, maxLines = 1, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 2.dp))
            Text(r.info, style = MaterialTheme.typography.bodyMedium, maxLines = 2, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 2.dp))
        }
        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
            val p = r.proto.lowercase()
            if (PROTO.matches(p)) DropdownMenuItem(text = { Text(stringResource(R.string.ctx_filter_value, p)) },
                leadingIcon = { Icon(Icons.Filled.FilterAlt, null) }, onClick = { menu = false; onApplyFilter(p) })
            addrFilter(r.src)?.let { f -> DropdownMenuItem(text = { Text(stringResource(R.string.ctx_filter_value, f)) },
                leadingIcon = { Icon(Icons.Filled.FilterAlt, null) }, onClick = { menu = false; onApplyFilter(f) }) }
            addrFilter(r.dst)?.let { f -> if (r.dst != r.src) DropdownMenuItem(text = { Text(stringResource(R.string.ctx_filter_value, f)) },
                leadingIcon = { Icon(Icons.Filled.FilterAlt, null) }, onClick = { menu = false; onApplyFilter(f) }) }
            DropdownMenuItem(text = { Text(stringResource(R.string.ctx_copy_row)) }, leadingIcon = { Icon(Icons.Filled.ContentCopy, null) },
                onClick = {
                    menu = false
                    clipboard.setText(AnnotatedString("${r.num}\t${r.time}\t${r.src}\t${r.dst}\t${r.proto}\t${r.len}\t${r.info}"))
                    onMessage(copied)
                })
        }
    }
}
