package net.hydra.tunnel.domain.model

/** A folder node in the profile tree (unlimited nesting, parentId 0 = root). */
data class Folder(
    val id: Long = 0,
    val name: String,
    val parentId: Long = 0,
    val sortOrder: Int = 0,
    val subscriptionUrl: String = "",
    val createdAt: Long = System.currentTimeMillis(),
    val updatedAt: Long = System.currentTimeMillis()
)
