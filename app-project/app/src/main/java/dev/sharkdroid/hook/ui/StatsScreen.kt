@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class, ExperimentalFoundationApi::class)

package dev.sharkdroid.hook.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.outlined.AccountTree
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Http
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.People
import androidx.compose.material.icons.outlined.Place
import androidx.compose.material.icons.outlined.QueryStats
import androidx.compose.material.icons.outlined.ReportProblem
import androidx.compose.material.icons.outlined.Timeline
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.sharkdroid.hook.R
import dev.sharkdroid.hook.Tools

// ====================================================================================== statistics

data class Report(val title: Int, val desc: Int, val icon: ImageVector, val args: List<String>)

val REPORTS = listOf(
    Report(R.string.rep_phs, R.string.rep_phs_d, Icons.Outlined.AccountTree, listOf("-q", "-z", "io,phs")),
    Report(R.string.rep_conv_ip, R.string.rep_conv_d, Icons.Outlined.People, listOf("-q", "-z", "conv,ip")),
    Report(R.string.rep_conv_ipv6, R.string.rep_conv_d, Icons.Outlined.People, listOf("-q", "-z", "conv,ipv6")),
    Report(R.string.rep_conv_tcp, R.string.rep_conv_d, Icons.Outlined.People, listOf("-q", "-z", "conv,tcp")),
    Report(R.string.rep_conv_udp, R.string.rep_conv_d, Icons.Outlined.People, listOf("-q", "-z", "conv,udp")),
    Report(R.string.rep_endpoints, R.string.rep_endpoints_d, Icons.Outlined.Place, listOf("-q", "-z", "endpoints,ip")),
    Report(R.string.rep_expert, R.string.rep_expert_d, Icons.Outlined.ReportProblem, listOf("-q", "-z", "expert")),
    Report(R.string.rep_dns_q, R.string.rep_dns_q_d, Icons.Outlined.Dns, listOf("-Y", "dns.flags.response == 0", "-T", "fields", "-E", "separator=/t",
        "-e", "frame.number", "-e", "frame.time_relative", "-e", "ip.src", "-e", "dns.qry.name")),
    Report(R.string.rep_sni, R.string.rep_sni_d, Icons.Outlined.Lock, listOf("-Y", "tls.handshake.extensions_server_name", "-T", "fields", "-E", "separator=/t",
        "-e", "frame.number", "-e", "ip.dst", "-e", "ipv6.dst", "-e", "tls.handshake.extensions_server_name")),
    Report(R.string.rep_http, R.string.rep_http_d, Icons.Outlined.Http, listOf("-q", "-z", "http_req,tree")),
    Report(R.string.rep_dns_stats, R.string.rep_dns_stats_d, Icons.Outlined.QueryStats, listOf("-q", "-z", "dns,tree")),
    Report(R.string.rep_io, R.string.rep_io_d, Icons.Outlined.Timeline, listOf("-q", "-z", "io,stat,1")),
)

@Composable
fun StatsScreen(
    fileName: String?, packets: Int, bytes: Long, durationMs: Long, protoCounts: List<Pair<String, Int>>, dark: Boolean,
    onBack: () -> Unit, onReport: (Report) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val big = 32.dp
    val small = 8.dp
    LargeScreen(stringResource(R.string.stats_title), onBack, fileName) { inner ->
        LazyColumn(Modifier.fillMaxSize().padding(top = inner.calculateTopPadding()),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = bottomInset() + 16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)) {
            // 2x2 summary tiles: the outer corners are large, the shared inner corners small.
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SummaryCard(stringResource(R.string.stat_packets), formatCount(packets.toLong()), Modifier.weight(1f),
                        RoundedCornerShape(topStart = big, topEnd = small, bottomStart = small, bottomEnd = small), cs.primaryContainer, cs.onPrimaryContainer)
                    SummaryCard(stringResource(R.string.stat_bytes), Tools.humanBytes(bytes), Modifier.weight(1f),
                        RoundedCornerShape(topStart = small, topEnd = big, bottomStart = small, bottomEnd = small), cs.secondaryContainer, cs.onSecondaryContainer)
                }
            }
            item {
                val secs = durationMs / 1000.0
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SummaryCard(stringResource(R.string.stat_duration), formatDuration(durationMs), Modifier.weight(1f),
                        RoundedCornerShape(topStart = small, topEnd = small, bottomStart = big, bottomEnd = small), cs.tertiaryContainer, cs.onTertiaryContainer)
                    SummaryCard(stringResource(R.string.stat_rate),
                        if (secs > 0) stringResource(R.string.stat_rate_value, formatCount((packets / secs).toLong())) else "—", Modifier.weight(1f),
                        RoundedCornerShape(topStart = small, topEnd = small, bottomStart = small, bottomEnd = big), cs.surfaceContainerHighest, cs.onSurface)
                }
            }
            if (protoCounts.isNotEmpty()) item {
                Card(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.extraLarge,
                    colors = CardDefaults.cardColors(containerColor = cs.surfaceContainerLow)) {
                    Column(Modifier.padding(20.dp)) {
                        Text(stringResource(R.string.stats_protocols), style = MaterialTheme.typography.titleMediumEmphasized)
                        Spacer(Modifier.height(12.dp))
                        val max = protoCounts.maxOf { it.second }.coerceAtLeast(1)
                        protoCounts.forEach { (p, n) ->
                            val color = ProtoColors.colorFor(dev.sharkdroid.hook.PacketRow(0, "", "", "", p, 0, "", "eth:ip:" + guessLayer(p), 0, false), dark)
                            Row(Modifier.padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                                Text(p, style = MaterialTheme.typography.labelLarge, modifier = Modifier.width(72.dp), maxLines = 1)
                                Box(Modifier.weight(1f).height(12.dp).clip(RoundedCornerShape(6.dp)).background(MaterialTheme.colorScheme.surfaceVariant)) {
                                    Box(Modifier.fillMaxHeight().fillMaxWidth(n.toFloat() / max).clip(RoundedCornerShape(6.dp)).background(color))
                                }
                                Text(formatCount(n.toLong()), style = Mono.small, modifier = Modifier.width(64.dp).padding(start = 8.dp),
                                    textAlign = androidx.compose.ui.text.style.TextAlign.End)
                            }
                        }
                    }
                }
            }
            item { Text(stringResource(R.string.stats_reports), style = MaterialTheme.typography.titleSmallEmphasized,
                color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(start = 8.dp, top = 16.dp, bottom = 4.dp)) }
            items(REPORTS.size) { i ->
                val r = REPORTS[i]
                Surface(onClick = { onReport(r) }, shape = groupedShape(i, REPORTS.size), color = cs.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth()) {
                    ListItem(
                        headlineContent = { Text(stringResource(r.title)) },
                        supportingContent = { Text(stringResource(r.desc)) },
                        leadingContent = {
                            Surface(shape = SharkShapesDeco.calm, color = cs.secondaryContainer, modifier = Modifier.size(44.dp)) {
                                Box(contentAlignment = Alignment.Center) { Icon(r.icon, null, tint = cs.onSecondaryContainer) }
                            }
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                }
            }
        }
    }
}

private fun guessLayer(p: String): String = when (val l = p.lowercase()) {
    "tlsv1.2", "tlsv1.3", "tls", "ssl" -> "tcp:tls"
    "http", "http2" -> "tcp:$l"
    "quic" -> "udp:quic"
    "dns", "mdns" -> "udp:dns"
    "tcp" -> "tcp"
    "udp" -> "udp"
    else -> l
}

@Composable
private fun SummaryCard(label: String, value: String, modifier: Modifier, shape: androidx.compose.ui.graphics.Shape, container: Color, content: Color) {
    Surface(modifier.height(104.dp), shape = shape, color = container, contentColor = content) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.SpaceBetween) {
            Text(label, style = MaterialTheme.typography.labelLarge)
            Text(value, style = Mono.stat.copy(fontSize = MaterialTheme.typography.headlineSmall.fontSize), maxLines = 1)
        }
    }
}

@Composable
fun ReportScreen(title: String, subtitle: String?, text: String?, onBack: () -> Unit, onCopy: (String) -> Unit) {
    Scaffold(topBar = {
        BackTopBar(title, onBack, subtitle, scroll = null) {
            if (!text.isNullOrEmpty()) IconButton(onClick = { onCopy(text) }) { Icon(Icons.Filled.ContentCopy, stringResource(R.string.action_copy_all)) }
        }
    }) { inner ->
        Box(Modifier.fillMaxSize().padding(top = inner.calculateTopPadding())) {
            if (text == null) {
                Column(Modifier.align(Alignment.Center), horizontalAlignment = Alignment.CenterHorizontally) {
                    LoadingIndicator(Modifier.size(64.dp))
                    Spacer(Modifier.height(12.dp))
                    Text(stringResource(R.string.report_running), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            } else {
                SelectionContainer {
                    Text(text, style = Mono.small, softWrap = false,
                        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).horizontalScroll(rememberScrollState())
                            .padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = bottomInset() + 16.dp))
                }
            }
        }
    }
}
