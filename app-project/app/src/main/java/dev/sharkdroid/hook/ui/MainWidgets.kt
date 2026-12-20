@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class, ExperimentalFoundationApi::class, ExperimentalLayoutApi::class)

package dev.sharkdroid.hook.ui

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.FiberManualRecord
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.VerticalAlignBottom
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledTonalIconToggleButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearWavyProgressIndicator
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MediumExtendedFloatingActionButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.sharkdroid.hook.CaptureManager
import dev.sharkdroid.hook.IfaceInfo
import dev.sharkdroid.hook.IfaceType
import dev.sharkdroid.hook.R
import dev.sharkdroid.hook.Tools

@Composable
internal fun InterfaceSelector(iface: IfaceInfo, enabled: Boolean, loading: Boolean, onClick: () -> Unit) {
    Surface(
        onClick = onClick, enabled = enabled,
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
    ) {
        Row(Modifier.padding(horizontal = 12.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
            IfaceAvatar(iface, 40)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.label_interface), style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(iface.name, style = MaterialTheme.typography.titleMediumEmphasized, maxLines = 1)
                    Spacer(Modifier.width(8.dp))
                    TagChip(stringResource(iface.type.label()))
                    Spacer(Modifier.width(6.dp))
                    if (iface.type != IfaceType.ANY) StateChip(iface)
                }
            }
            if (loading) LoadingIndicator(Modifier.size(32.dp))
            else Icon(Icons.Filled.ExpandMore, null, Modifier.alpha(if (enabled) 1f else 0.38f))
        }
    }
}

@Composable
fun IfaceAvatar(iface: IfaceInfo, sizeDp: Int) {
    val active = iface.type == IfaceType.ANY || (iface.isUp && iface.hasAddr)
    Surface(shape = if (active) SharkShapesDeco.active else SharkShapesDeco.round, modifier = Modifier.size(sizeDp.dp),
        color = if (active) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant) {
        Box(contentAlignment = Alignment.Center) {
            Icon(iface.type.icon(), null, Modifier.size((sizeDp * 0.55f).dp),
                tint = if (active) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
fun TagChip(text: String, container: Color = MaterialTheme.colorScheme.secondaryContainer,
            content: Color = MaterialTheme.colorScheme.onSecondaryContainer, leading: (@Composable () -> Unit)? = null) {
    Surface(shape = RoundedCornerShape(8.dp), color = container) {
        Row(Modifier.padding(horizontal = 8.dp, vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
            if (leading != null) { leading(); Spacer(Modifier.width(4.dp)) }
            Text(text, style = MaterialTheme.typography.labelSmall, color = content, maxLines = 1)
        }
    }
}

@Composable
fun StateChip(iface: IfaceInfo) {
    val up = iface.isUp
    val ex = LocalExtraColors.current
    val (txt, bg, fg) = when {
        up && iface.hasAddr -> Triple(R.string.ifstate_up, ex.validContainer, ex.onValidContainer)
        up -> Triple(R.string.ifstate_noaddr, MaterialTheme.colorScheme.tertiaryContainer, MaterialTheme.colorScheme.onTertiaryContainer)
        else -> Triple(R.string.ifstate_down, MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.colorScheme.onSurfaceVariant)
    }
    TagChip(stringResource(txt), bg, fg, leading = {
        Box(Modifier.size(6.dp).clip(CircleShape).background(fg))
    })
}

// ------------------------------------------------------------------------------------ stats bar

@Composable
internal fun StatsBar(state: MainUiState, follow: Boolean, onFollow: (Boolean) -> Unit) {
    val capturing = state.capture != CaptureManager.State.IDLE
    Column(Modifier.fillMaxWidth().padding(top = 4.dp, bottom = 4.dp)) {
        Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Stat(stringResource(R.string.stat_packets), formatCount(state.packets.toLong()) + if (state.truncated) "+" else "", Modifier.weight(1f))
            Stat(stringResource(R.string.stat_bytes), Tools.humanBytes(if (state.written >= 0) state.written else state.bytes), Modifier.weight(1f))
            Stat(stringResource(R.string.stat_duration), formatDuration(state.durationMs), Modifier.weight(1f),
                leading = if (capturing) ({ RecDot() }) else null)
            FilledTonalIconToggleButton(checked = follow, onCheckedChange = onFollow) {
                Icon(Icons.Filled.VerticalAlignBottom, stringResource(R.string.action_autoscroll))
            }
        }
        if (state.dissecting && !capturing) LinearWavyProgressIndicator(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp))
        else Spacer(Modifier.height(2.dp))
    }
}

@Composable
private fun Stat(label: String, value: String, modifier: Modifier, leading: (@Composable () -> Unit)? = null) {
    Surface(modifier, shape = MaterialTheme.shapes.medium, color = MaterialTheme.colorScheme.surfaceContainerLow) {
        Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (leading != null) { leading(); Spacer(Modifier.width(6.dp)) }
                Text(value, style = Mono.stat, maxLines = 1)
            }
        }
    }
}

@Composable
fun RecDot(sizeDp: Int = 8) {
    val t = rememberInfiniteTransition(label = "rec")
    val a by t.animateFloat(1f, 0.25f, infiniteRepeatable(tween(700), RepeatMode.Reverse), label = "recAlpha")
    Box(Modifier.size(sizeDp.dp).alpha(a).clip(CircleShape).background(LocalExtraColors.current.recording))
}

// ------------------------------------------------------------------------------------ FAB

@Composable
internal fun CaptureFab(state: MainUiState, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    val (container, content) = when (state.capture) {
        CaptureManager.State.IDLE -> cs.primaryContainer to cs.onPrimaryContainer
        else -> cs.errorContainer to cs.onErrorContainer
    }
    MediumExtendedFloatingActionButton(
        onClick = onClick,
        containerColor = container, contentColor = content,
        modifier = Modifier.padding(bottom = 4.dp),
    ) {
        when (state.capture) {
            CaptureManager.State.IDLE -> Icon(Icons.Filled.FiberManualRecord, null, Modifier.size(28.dp), tint = LocalExtraColors.current.recording)
            CaptureManager.State.CAPTURING -> Icon(Icons.Filled.Stop, null, Modifier.size(28.dp))
            else -> LoadingIndicator(Modifier.size(32.dp), color = content)
        }
        Spacer(Modifier.width(12.dp))
        when (state.capture) {
            CaptureManager.State.IDLE -> Text(stringResource(R.string.action_start_capture), style = MaterialTheme.typography.titleMediumEmphasized)
            CaptureManager.State.STARTING -> Text(stringResource(R.string.state_starting), style = MaterialTheme.typography.titleMediumEmphasized)
            CaptureManager.State.CAPTURING -> Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.action_stop), style = MaterialTheme.typography.titleMediumEmphasized)
                Spacer(Modifier.width(10.dp))
                Text(formatDuration(state.durationMs), style = Mono.stat)
            }
            CaptureManager.State.STOPPING -> Text(stringResource(R.string.state_stopping), style = MaterialTheme.typography.titleMediumEmphasized)
        }
    }
}
