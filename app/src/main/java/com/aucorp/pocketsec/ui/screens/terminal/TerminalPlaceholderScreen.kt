package com.aucorp.pocketsec.ui.screens.terminal

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.aucorp.pocketsec.R
import com.aucorp.pocketsec.core.ExecutionMode

/**
 * Clean Phase 3 placeholder for the Phase 4 bounded-buffer interactive terminal.
 */
@Composable
fun TerminalPlaceholderScreen(
    isRootfsReady: Boolean,
    executionMode: ExecutionMode,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Icon(
            painter = painterResource(R.drawable.ic_terminal),
            contentDescription = null,
            modifier = Modifier.size(48.dp),
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.terminal_placeholder_title),
            style = MaterialTheme.typography.titleLarge,
            textAlign = TextAlign.Center,
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = stringResource(R.string.terminal_placeholder_body),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        Spacer(modifier = Modifier.height(24.dp))
        OutlinedCard(modifier = Modifier.fillMaxWidth()) {
            Column {
                ListItem(
                    headlineContent = {
                        Text(text = stringResource(R.string.terminal_runtime_label))
                    },
                    supportingContent = {
                        Text(
                            text = if (isRootfsReady) {
                                stringResource(R.string.terminal_runtime_ready)
                            } else {
                                stringResource(R.string.terminal_runtime_missing)
                            }
                        )
                    },
                )
                HorizontalDivider()
                ListItem(
                    headlineContent = {
                        Text(text = stringResource(R.string.terminal_mode_label))
                    },
                    supportingContent = {
                        Text(
                            text = when (executionMode) {
                                ExecutionMode.PROOT -> stringResource(R.string.terminal_mode_proot)
                                ExecutionMode.ROOT -> stringResource(R.string.terminal_mode_root)
                            }
                        )
                    },
                )
            }
        }
    }
}
