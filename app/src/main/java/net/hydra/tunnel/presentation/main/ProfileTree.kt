package net.hydra.tunnel.presentation.main

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountTree
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.UnfoldMore
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import net.hydra.tunnel.domain.model.Folder
import net.hydra.tunnel.domain.model.PingResult
import net.hydra.tunnel.domain.model.ServerProfile
import net.hydra.tunnel.presentation.common.components.ProfileListItem

/** One visible row of the flattened tree. */
private sealed class TreeRow {
    data class FolderRow(val folder: Folder, val depth: Int, val profileCount: Int) : TreeRow()
    data class ProfileRow(val profile: ServerProfile, val depth: Int) : TreeRow()
    data class ExamplesHeader(val count: Int) : TreeRow()
}

private sealed class FolderDialog {
    data class NewFolder(val parentId: Long) : FolderDialog()
    data class PickSubscriptionSource(val folder: Folder) : FolderDialog()
    data object Subscription : FolderDialog()
    data class Rename(val folder: Folder) : FolderDialog()
    data class Delete(val folder: Folder) : FolderDialog()
    data class MoveProfile(val profile: ServerProfile) : FolderDialog()
}

/**
 * Collapsible folder tree for the Profiles tab.
 *
 * - Unlimited nesting (folders table, parent_id).
 * - Collapse all / Expand all, per-folder chevron.
 * - Focus a folder: only that subtree is shown, with a breadcrumb to leave.
 * - Examples live in their own independent tree at the bottom; they can be
 *   copied/duplicated but not deleted.
 */
@Composable
fun ProfileTree(
    profiles: List<ServerProfile>,
    folders: List<Folder>,
    connectedProfileId: Long?,
    pingResults: Map<Long, PingResult>,
    isPingRunning: Boolean,
    onProfileClick: (ServerProfile) -> Unit,
    onProfileEdit: (ServerProfile) -> Unit,
    onProfileDelete: (ServerProfile) -> Unit,
    onProfileExport: (ServerProfile) -> Unit,
    onProfileQr: (ServerProfile) -> Unit,
    onProfilePin: (ServerProfile) -> Unit,
    onProfilePing: (ServerProfile) -> Unit,
    onProfileDuplicate: (ServerProfile) -> Unit,
    onProfileMove: (ServerProfile, Long) -> Unit,
    onAddFolder: (name: String, parentId: Long) -> Unit,
    onRenameFolder: (Folder, String) -> Unit,
    onDeleteFolder: (Folder) -> Unit,
    onExportTree: (Long?) -> Unit,
    onImportTree: () -> Unit,
    onAddSubscription: (name: String, url: String) -> Unit,
    onUpdateSubscription: (Folder) -> Unit,
    onRotateSubscription: (Folder) -> Unit,
    onRotateSubscriptionFrom: (Folder, String) -> Unit,
    modifier: Modifier = Modifier
) {
    val userProfiles = remember(profiles) { profiles.filter { !it.isExample } }
    val examples = remember(profiles) { profiles.filter { it.isExample } }

    var expanded by remember { mutableStateOf(setOf<Long>()) }
    var focusId by remember { mutableStateOf<Long?>(null) }
    var examplesExpanded by remember { mutableStateOf(false) }
    var dialog by remember { mutableStateOf<FolderDialog?>(null) }
    var treeMenu by remember { mutableStateOf(false) }
    var expandMenu by remember { mutableStateOf(false) }

    // If the focused folder disappeared (deleted), leave focus.
    if (focusId != null && folders.none { it.id == focusId }) {
        focusId = null
    }

    val rows = remember(userProfiles, examples, folders, expanded, focusId, examplesExpanded) {
        buildTreeRows(userProfiles, examples, folders, expanded, focusId, examplesExpanded)
    }

    Column(modifier = modifier.fillMaxSize()) {
        // ── Toolbar: icon-only buttons ──────────────────────────────────
        Column(modifier = Modifier.padding(horizontal = 16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                IconButton(onClick = { dialog = FolderDialog.NewFolder(focusId ?: 0L) }) {
                    Icon(Icons.Default.CreateNewFolder, contentDescription = "New folder")
                }
                Box {
                    IconButton(onClick = { treeMenu = true }) {
                        Icon(Icons.Default.AccountTree, contentDescription = "Tree export / import")
                    }
                    DropdownMenu(expanded = treeMenu, onDismissRequest = { treeMenu = false }) {
                        DropdownMenuItem(
                            text = { Text("Export all tree") },
                            onClick = { treeMenu = false; onExportTree(null) }
                        )
                        if (focusId != null) {
                            DropdownMenuItem(
                                text = { Text("Export this folder") },
                                onClick = { treeMenu = false; onExportTree(focusId) }
                            )
                        }
                        DropdownMenuItem(
                            text = { Text("Import tree") },
                            onClick = { treeMenu = false; onImportTree() }
                        )
                    }
                }
                Box {
                    IconButton(onClick = { expandMenu = true }) {
                        Icon(Icons.Default.UnfoldMore, contentDescription = "Expand / collapse")
                    }
                    DropdownMenu(expanded = expandMenu, onDismissRequest = { expandMenu = false }) {
                        DropdownMenuItem(
                            text = { Text("Expand all") },
                            onClick = {
                                expandMenu = false
                                expanded = folders.map { it.id }.toSet()
                                examplesExpanded = true
                            }
                        )
                        DropdownMenuItem(
                            text = { Text("Collapse all") },
                            onClick = {
                                expandMenu = false
                                expanded = emptySet()
                                examplesExpanded = false
                            }
                        )
                    }
                }
                Spacer(Modifier.weight(1f))
                IconButton(onClick = { dialog = FolderDialog.Subscription }) {
                    Icon(Icons.Default.CloudDownload, contentDescription = "Subscription")
                }
            }
            if (focusId != null) {
                val path = folderPath(focusId!!, folders)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.4f), RoundedCornerShape(8.dp))
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Focused: " + path.joinToString(" / ") { it.name },
                        style = MaterialTheme.typography.labelMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(onClick = { focusId = null }, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Default.Close, contentDescription = "Exit focus", modifier = Modifier.size(16.dp))
                    }
                }
            }
        }

        LazyColumn(
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxSize()
        ) {
            items(
                items = rows,
                key = { row ->
                    when (row) {
                        is TreeRow.FolderRow -> "folder_${row.folder.id}"
                        is TreeRow.ProfileRow -> "profile_${row.profile.id}"
                        is TreeRow.ExamplesHeader -> "examples_header"
                    }
                }
            ) { row ->
                when (row) {
                    is TreeRow.FolderRow -> FolderRowItem(
                        row = row,
                        expanded = row.folder.id in expanded,
                        onToggle = {
                            expanded = if (row.folder.id in expanded) expanded - row.folder.id
                            else expanded + row.folder.id
                        },
                        onNewSubfolder = { dialog = FolderDialog.NewFolder(row.folder.id) },
                        onRename = { dialog = FolderDialog.Rename(row.folder) },
                        onFocus = {
                            focusId = row.folder.id
                            expanded = expanded + row.folder.id
                        },
                        onExport = { onExportTree(row.folder.id) },
                        onDelete = { dialog = FolderDialog.Delete(row.folder) },
                        onUpdateSubscription = onUpdateSubscription,
                        onRotateSubscription = onRotateSubscription,
                        onPickRotateSource = { f -> dialog = FolderDialog.PickSubscriptionSource(f) }
                    )
                    is TreeRow.ProfileRow -> Box(modifier = Modifier.padding(start = (row.depth * 14).dp)) {
                        ProfileRowItem(
                            profile = row.profile,
                            connectedProfileId = connectedProfileId,
                            pingResults = pingResults,
                            isPingRunning = isPingRunning,
                            onProfileClick = onProfileClick,
                            onProfileEdit = onProfileEdit,
                            onProfileDelete = onProfileDelete,
                            onProfileExport = onProfileExport,
                            onProfileQr = onProfileQr,
                            onProfilePin = onProfilePin,
                            onProfilePing = onProfilePing,
                            onProfileDuplicate = onProfileDuplicate,
                            onProfileMove = { dialog = FolderDialog.MoveProfile(row.profile) }
                        )
                    }
                    is TreeRow.ExamplesHeader -> ExamplesHeaderItem(
                        count = row.count,
                        expanded = examplesExpanded,
                        onToggle = { examplesExpanded = !examplesExpanded }
                    )
                }
            }
        }
    }

    // ── Dialogs ────────────────────────────────────────────────────────
    when (val d = dialog) {
        is FolderDialog.NewFolder -> FolderNameDialog(
            title = "New folder",
            initial = "",
            confirmLabel = "Create",
            onDismiss = { dialog = null },
            onConfirm = { name ->
                onAddFolder(name, d.parentId)
                if (d.parentId != 0L) expanded = expanded + d.parentId
                dialog = null
            }
        )
        is FolderDialog.Subscription -> SubscriptionDialogContent(
            onDismiss = { dialog = null },
            onConfirm = { name, url ->
                onAddSubscription(name, url)
                dialog = null
            }
        )
        is FolderDialog.PickSubscriptionSource -> SourcePickerDialog(
            title = "Rotate from subscription",
            initialUrl = d.folder.subscriptionUrl,
            onDismiss = { dialog = null },
            onConfirm = { url ->
                onRotateSubscriptionFrom(d.folder, url)
                dialog = null
            }
        )
        is FolderDialog.Rename -> FolderNameDialog(
            title = "Rename folder",
            initial = d.folder.name,
            confirmLabel = "Rename",
            onDismiss = { dialog = null },
            onConfirm = { name ->
                onRenameFolder(d.folder, name)
                dialog = null
            }
        )
        is FolderDialog.Delete -> AlertDialog(
            onDismissRequest = { dialog = null },
            title = { Text("Delete folder?") },
            text = { Text("Profiles and subfolders inside \"${d.folder.name}\" move up one level; nothing is deleted.") },
            confirmButton = {
                TextButton(onClick = {
                    onDeleteFolder(d.folder)
                    dialog = null
                }) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { dialog = null }) { Text("Cancel") } }
        )
        is FolderDialog.MoveProfile -> MoveToFolderDialog(
            profile = d.profile,
            folders = folders,
            onDismiss = { dialog = null },
            onPick = { target ->
                onProfileMove(d.profile, target)
                dialog = null
            }
        )
        null -> Unit
    }
}

@Composable
private fun ProfileRowItem(
    profile: ServerProfile,
    connectedProfileId: Long?,
    pingResults: Map<Long, PingResult>,
    isPingRunning: Boolean,
    onProfileClick: (ServerProfile) -> Unit,
    onProfileEdit: (ServerProfile) -> Unit,
    onProfileDelete: (ServerProfile) -> Unit,
    onProfileExport: (ServerProfile) -> Unit,
    onProfileQr: (ServerProfile) -> Unit,
    onProfilePin: (ServerProfile) -> Unit,
    onProfilePing: (ServerProfile) -> Unit,
    onProfileDuplicate: (ServerProfile) -> Unit,
    onProfileMove: () -> Unit
) {
    ProfileListItem(
        profile = profile,
        isSelected = profile.isActive,
        isConnected = connectedProfileId == profile.id,
        pingResult = pingResults[profile.id],
        onClick = { onProfileClick(profile) },
        onEditClick = { onProfileEdit(profile) },
        onDeleteClick = { onProfileDelete(profile) },
        onExportClick = { onProfileExport(profile) },
        onShareQrClick = { onProfileQr(profile) },
        onPinClick = { onProfilePin(profile) },
        onPingClick = { onProfilePing(profile) },
        isPingRunning = isPingRunning,
        onDuplicateClick = { onProfileDuplicate(profile) },
        onMoveClick = onProfileMove
    )
}

@Composable
private fun FolderRowItem(
    row: TreeRow.FolderRow,
    expanded: Boolean,
    onToggle: () -> Unit,
    onNewSubfolder: () -> Unit,
    onRename: () -> Unit,
    onFocus: () -> Unit,
    onExport: () -> Unit,
    onDelete: () -> Unit,
    onUpdateSubscription: (Folder) -> Unit,
    onRotateSubscription: (Folder) -> Unit,
    onPickRotateSource: (Folder) -> Unit
) {
    var menu by remember { mutableStateOf(false) }
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = (row.depth * 14).dp)
            .clickable { onToggle() },
        shape = RoundedCornerShape(10.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
        ),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 10.dp, end = 2.dp, top = 4.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                contentDescription = if (expanded) "Collapse" else "Expand",
                modifier = Modifier.size(20.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Icon(
                imageVector = if (expanded) Icons.Default.FolderOpen else Icons.Default.Folder,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
                tint = MaterialTheme.colorScheme.primary
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = row.folder.name,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            if (row.folder.subscriptionUrl.isNotBlank()) {
                Text(
                    text = "SUB",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(end = 4.dp)
                )
            }
            Text(
                text = row.profileCount.toString(),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Box {
                IconButton(onClick = { menu = true }, modifier = Modifier.size(36.dp)) {
                    Icon(Icons.Default.MoreVert, contentDescription = "Folder menu", modifier = Modifier.size(18.dp))
                }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(
                        text = { Text("New subfolder") },
                        onClick = { menu = false; onNewSubfolder() },
                        leadingIcon = { Icon(Icons.Default.CreateNewFolder, contentDescription = null) }
                    )
                    DropdownMenuItem(text = { Text("Rename") }, onClick = { menu = false; onRename() })
                    DropdownMenuItem(text = { Text("Focus folder") }, onClick = { menu = false; onFocus() })
                    if (row.folder.subscriptionUrl.isNotBlank()) {
                        DropdownMenuItem(
                            text = { Text("Update subscription") },
                            onClick = { menu = false; onUpdateSubscription(row.folder) }
                        )
                        DropdownMenuItem(
                            text = { Text("Rotate account (next node)") },
                            onClick = { menu = false; onRotateSubscription(row.folder) }
                        )
                        DropdownMenuItem(
                            text = { Text("Rotate from subscription…") },
                            onClick = { menu = false; onPickRotateSource(row.folder) }
                        )
                    }
                    DropdownMenuItem(text = { Text("Export this folder") }, onClick = { menu = false; onExport() })
                    DropdownMenuItem(
                        text = { Text("Delete") },
                        onClick = { menu = false; onDelete() },
                        leadingIcon = { Icon(Icons.Default.Delete, contentDescription = null) }
                    )
                }
            }
        }
    }
}

@Composable
private fun ExamplesHeaderItem(count: Int, expanded: Boolean, onToggle: () -> Unit) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onToggle() },
        shape = RoundedCornerShape(10.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.45f)
        ),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                contentDescription = null,
                modifier = Modifier.size(20.dp)
            )
            Icon(Icons.Default.Folder, contentDescription = null, modifier = Modifier.size(20.dp))
            Spacer(Modifier.width(8.dp))
            Text(
                text = "Examples (built-in)",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.weight(1f)
            )
            Text(count.toString(), style = MaterialTheme.typography.labelSmall)
        }
    }
}

@Composable
private fun FolderNameDialog(
    title: String,
    initial: String,
    confirmLabel: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    var value by remember { mutableStateOf(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = value,
                    onValueChange = { value = it },
                    singleLine = true,
                    label = { Text("Folder name") },
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = { if (value.isNotBlank()) onConfirm(value.trim()) },
                enabled = value.isNotBlank()
            ) { Text(confirmLabel) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
private fun MoveToFolderDialog(
    profile: ServerProfile,
    folders: List<Folder>,
    onDismiss: () -> Unit,
    onPick: (Long) -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Move \"${profile.name}\"") },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "Target folder",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(6.dp))
                LazyColumn(modifier = Modifier.height(260.dp)) {
                    item {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onPick(0L) }
                                .padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(Icons.Default.Folder, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Root (no folder)")
                        }
                    }
                    items(flattenFolders(folders), key = { it.first.id }) { (folder, depth) ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onPick(folder.id) }
                                .padding(start = (depth * 16).dp, top = 8.dp, bottom = 8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(Icons.Default.Folder, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(folder.name, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } }
    )
}


@Composable
private fun SubscriptionDialogContent(
    onDismiss: () -> Unit,
    onConfirm: (String, String) -> Unit
) {
    var name by remember { mutableStateOf("Free VPN subscription") }
    var url by remember { mutableStateOf(net.hydra.tunnel.data.export.SubscriptionManager.EXAMPLE_URL) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add subscription") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "One active account per protocol (VLESS / VMess / Trojan) is refreshed from the feed. Pick a built-in source or paste your own URL.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    singleLine = true,
                    label = { Text("Folder name") },
                    modifier = Modifier.fillMaxWidth()
                )
                BuiltinSourceList(selected = url, onSelect = { url = it })
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    singleLine = true,
                    label = { Text("Subscription URL") },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(name, url) }, enabled = url.isNotBlank()) { Text("Add & fetch") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
private fun SourcePickerDialog(
    title: String,
    initialUrl: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    var url by remember { mutableStateOf(initialUrl) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Choose which subscription to rotate accounts from. One account per protocol is kept (protocols are mixed).",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                BuiltinSourceList(selected = url, onSelect = { url = it })
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    singleLine = true,
                    label = { Text("Subscription URL") },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = { TextButton(onClick = { onConfirm(url) }, enabled = url.isNotBlank()) { Text("Rotate") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
private fun BuiltinSourceList(selected: String, onSelect: (String) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    val currentName = remember(selected) {
        net.hydra.tunnel.data.export.SubscriptionManager.BUILTINS
            .firstOrNull { it.url == selected }?.name ?: "Custom URL"
    }
    TextButton(onClick = { expanded = true }, modifier = Modifier.fillMaxWidth()) {
        Text(currentName, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
    if (expanded) {
        AlertDialog(
            onDismissRequest = { expanded = false },
            title = { Text("Subscription source") },
            text = {
                LazyColumn(modifier = Modifier.height(320.dp)) {
                    items(
                        items = net.hydra.tunnel.data.export.SubscriptionManager.BUILTINS,
                        key = { it.url }
                    ) { b ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    onSelect(b.url)
                                    expanded = false
                                }
                                .padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = if (b.url == selected) Icons.Default.Check else Icons.Default.Folder,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                                tint = if (b.url == selected) MaterialTheme.colorScheme.primary
                                else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = b.name,
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { expanded = false }) { Text("Close") } }
        )
    }
}

private fun flattenFolders(folders: List<Folder>): List<Pair<Folder, Int>> {
    val byParent = folders.groupBy { it.parentId }
    val out = mutableListOf<Pair<Folder, Int>>()
    fun walk(parent: Long, depth: Int) {
        for (f in byParent[parent].orEmpty().sortedWith(compareBy({ it.sortOrder }, { it.id }))) {
            out.add(f to depth)
            walk(f.id, depth + 1)
        }
    }
    walk(0L, 0)
    return out
}

private fun folderPath(folderId: Long, folders: List<Folder>): List<Folder> {
    val path = mutableListOf<Folder>()
    var cursor: Long = folderId
    var guard = 0
    while (cursor != 0L && guard++ < 1000) {
        val f = folders.firstOrNull { it.id == cursor } ?: break
        path.add(f)
        cursor = f.parentId
    }
    return path.reversed()
}

private fun buildTreeRows(
    userProfiles: List<ServerProfile>,
    examples: List<ServerProfile>,
    folders: List<Folder>,
    expanded: Set<Long>,
    focusId: Long?,
    examplesExpanded: Boolean
): List<TreeRow> {
    val byParent = folders.groupBy { it.parentId }
    val profByFolder = userProfiles.groupBy { it.folderId }
    val rows = mutableListOf<TreeRow>()

    fun countProfiles(folderId: Long): Int {
        var n = profByFolder[folderId].orEmpty().size
        for (child in byParent[folderId].orEmpty()) n += countProfiles(child.id)
        return n
    }

    fun addFolder(f: Folder, depth: Int) {
        rows.add(TreeRow.FolderRow(f, depth, countProfiles(f.id)))
        val isOpen = f.id in expanded || f.id == focusId
        if (isOpen) {
            for (child in byParent[f.id].orEmpty().sortedWith(compareBy({ it.sortOrder }, { it.id }))) {
                addFolder(child, depth + 1)
            }
            for (p in profByFolder[f.id].orEmpty()) rows.add(TreeRow.ProfileRow(p, depth + 1))
        }
    }

    val startId = focusId ?: 0L
    if (focusId != null) {
        val focused = folders.firstOrNull { it.id == focusId }
        if (focused != null) {
            // Focused folder is always open; its children follow expanded state.
            rows.add(TreeRow.FolderRow(focused, 0, countProfiles(focused.id)))
            for (child in byParent[focused.id].orEmpty().sortedWith(compareBy({ it.sortOrder }, { it.id }))) {
                addFolder(child, 1)
            }
            for (p in profByFolder[focused.id].orEmpty()) rows.add(TreeRow.ProfileRow(p, 1))
        }
    } else {
        for (f in byParent[0L].orEmpty().sortedWith(compareBy({ it.sortOrder }, { it.id }))) {
            addFolder(f, 0)
        }
        for (p in profByFolder[0L].orEmpty()) rows.add(TreeRow.ProfileRow(p, 0))
        rows.add(TreeRow.ExamplesHeader(examples.size))
        if (examplesExpanded) {
            for (e in examples) rows.add(TreeRow.ProfileRow(e, 1))
        }
    }
    return rows
}
