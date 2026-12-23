package net.hydra.tunnel.data.local.database

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.PrimaryKey

/**
 * A folder in the user's profile tree. Supports unlimited nesting through
 * [parentId]; 0 means the root level. [subscriptionUrl], when non-empty, marks
 * the folder as backed by an updatable subscription feed.
 */
@Entity(tableName = "folders")
data class FolderEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,

    @ColumnInfo(name = "name")
    val name: String,

    @ColumnInfo(name = "parent_id", defaultValue = "0")
    val parentId: Long = 0,

    @ColumnInfo(name = "sort_order", defaultValue = "0")
    val sortOrder: Int = 0,

    @ColumnInfo(name = "subscription_url", defaultValue = "")
    val subscriptionUrl: String = "",

    @ColumnInfo(name = "created_at", defaultValue = "0")
    val createdAt: Long = System.currentTimeMillis(),

    @ColumnInfo(name = "updated_at", defaultValue = "0")
    val updatedAt: Long = System.currentTimeMillis()
)
