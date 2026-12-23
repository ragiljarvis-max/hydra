package net.hydra.tunnel.data.export

import net.hydra.tunnel.domain.model.Folder
import net.hydra.tunnel.domain.model.ServerProfile
import org.json.JSONArray
import org.json.JSONObject

/**
 * Tree-level export/import: folders (unlimited nesting) plus the profiles inside
 * them. Profiles are embedded using the existing single-profile export format,
 * so every format/version [ConfigExporter] writes is read back by
 * [ConfigImporter] without a second codec.
 *
 * Scope: a whole tree (rootFolderId == null) or one folder subtree. On export
 * the chosen root is flattened (its parent becomes 0), on import the caller
 * passes the folder the subtree should land in.
 */
object TreeBundle {

    const val MAGIC = "HYDRA-TREE-V1"

    data class ImportedFolder(val key: Long, val name: String, val parentKey: Long, val subscriptionUrl: String, val sortOrder: Int)
    data class ImportedProfile(val folderKey: Long, val config: String)
    data class Parsed(val folders: List<ImportedFolder>, val profiles: List<ImportedProfile>)

    fun export(
        folders: List<Folder>,
        profiles: List<ServerProfile>,
        rootFolderId: Long?,
        exporter: ConfigExporter
    ): String {
        val byParent = folders.groupBy { it.parentId }
        val outFolders = mutableListOf<Folder>()
        val scopeFolderIds = mutableSetOf<Long>()

        if (rootFolderId == null) {
            // Whole tree: every folder, every non-example profile.
            outFolders.addAll(folders)
            scopeFolderIds.addAll(folders.map { it.id })
        } else {
            // Focused subtree: root folder first, then its descendants.
            val root = folders.firstOrNull { it.id == rootFolderId } ?: return ""
            outFolders.add(root)
            scopeFolderIds.add(root.id)
            val queue = ArrayDeque(listOf(root.id))
            while (queue.isNotEmpty()) {
                val cur = queue.removeFirst()
                for (child in byParent[cur].orEmpty()) {
                    if (scopeFolderIds.add(child.id)) {
                        outFolders.add(child)
                        queue.add(child.id)
                    }
                }
            }
        }

        val json = JSONObject()
        json.put("magic", MAGIC)
        json.put("exportedAt", System.currentTimeMillis())

        val folderArr = JSONArray()
        for (f in outFolders) {
            val o = JSONObject()
            o.put("key", f.id)
            o.put("name", f.name)
            o.put("parent", if (rootFolderId != null && f.id == rootFolderId) 0L else f.parentId)
            o.put("sortOrder", f.sortOrder)
            o.put("subscriptionUrl", f.subscriptionUrl)
            folderArr.put(o)
        }
        json.put("folders", folderArr)

        val profileArr = JSONArray()
        val pool = profiles.filter { !it.isExample && !it.isLocked }
        val selected = if (rootFolderId == null) pool
            else pool.filter { it.folderId in scopeFolderIds }
        val profilesToExport = if (rootFolderId == null) selected else selected
        for (p in profilesToExport) {
            val o = JSONObject()
            o.put("folder", p.folderId)
            o.put("config", exporter.exportSingleProfile(p))
            profileArr.put(o)
        }
        json.put("profiles", profileArr)
        return json.toString()
    }

    /** Returns null when [text] is not a tree bundle (so normal import can handle it). */
    fun parse(text: String): Parsed? {
        val trimmed = text.trim()
        if (!trimmed.startsWith("{")) return null
        val json = runCatching { JSONObject(trimmed) }.getOrNull() ?: return null
        if (json.optString("magic") != MAGIC) return null

        val folders = mutableListOf<ImportedFolder>()
        val fArr = json.optJSONArray("folders") ?: JSONArray()
        for (i in 0 until fArr.length()) {
            val o = fArr.optJSONObject(i) ?: continue
            folders.add(
                ImportedFolder(
                    key = o.optLong("key"),
                    name = o.optString("name", "Folder"),
                    parentKey = o.optLong("parent", 0),
                    subscriptionUrl = o.optString("subscriptionUrl", ""),
                    sortOrder = o.optInt("sortOrder", i)
                )
            )
        }
        val profiles = mutableListOf<ImportedProfile>()
        val pArr = json.optJSONArray("profiles") ?: JSONArray()
        for (i in 0 until pArr.length()) {
            val o = pArr.optJSONObject(i) ?: continue
            val cfg = o.optString("config", "")
            if (cfg.isNotBlank()) profiles.add(ImportedProfile(o.optLong("folder", 0), cfg))
        }
        return Parsed(folders, profiles)
    }
}
