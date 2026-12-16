package com.nodle.mcd.client

import com.nodle.mcd.keys.BlobStore
import com.nodle.mcd.keys.DeviceSeed
import com.nodle.mcd.keys.SeedVault

/** One [StorageProtection] mode's records: its own keys and files. */
public class StorageRecords(
    public val seed: SeedVault,
    public val state: BlobStore,
    public val sessions: BlobStore,
    public val tokens: BlobStore? = null,
)

/**
 * Which generation is current, and which one is waiting to be deleted. [write] must replace both
 * at once (one atomic commit), so no crash can leave one changed without the other.
 */
public interface GenerationMarker {
    public fun read(): Marker

    public fun write(marker: Marker)

    public data class Marker(val current: StorageProtection, val pendingDeletion: StorageProtection? = null)
}

/**
 * The [StorageProtection] switch for a platform's [McdStorage], free of the platform so tests cover
 * every crash point. Each mode is a generation with its own keys and files.
 *
 * [change] first marks the destination as pending deletion, so a crash while copying leaves only a
 * scratch copy that is deleted later. It then copies every record, deleting each destination record
 * whose source is absent, so a retry copies deletions too. Then one atomic marker write records "new
 * is current, old is pending deletion", and the old generation is deleted and the marker cleared. A
 * pending deletion is finished on [open] and before every [change]; one that fails is never ignored:
 * it stays pending, [change] throws, and [pendingDeletion] reports it.
 */
public class StorageGenerations(
    private val marker: GenerationMarker,
    private val records: (StorageProtection) -> StorageRecords,
    /** Deletes a generation's files and keys. Throws when anything could not be deleted. */
    private val destroy: (StorageProtection) -> Unit,
    /** Whether this device can enforce a mode, for example LOCKED needs Android 9. */
    private val isSupported: (StorageProtection) -> Boolean = { true },
) {
    public val current: StorageProtection get() = marker.read().current

    /** A generation whose deletion has not completed, if any. */
    public val pendingDeletion: StorageProtection? get() = marker.read().pendingDeletion

    public fun records(): StorageRecords = records(current)

    /** Finishes a pending deletion. Called when the storage opens. A failure stays pending, for [change] to report. */
    public fun open(): Unit = synchronized(this) {
        runCatching { finishPendingDeletion() }
    }

    /**
     * Re-seals every record under [to]. Refuses a mode this device cannot enforce before anything is
     * copied or recorded. Throws if an earlier generation could not be deleted.
     */
    public fun change(to: StorageProtection): Unit = synchronized(this) {
        require(isSupported(to)) { "$to is not supported on this device" }
        finishPendingDeletion()
        val from = current
        if (to == from) return
        marker.write(GenerationMarker.Marker(current = from, pendingDeletion = to))
        val old = records(from)
        val new = records(to)
        val seed = old.seed.load()?.export()
        val state = old.state.read()
        val sessions = old.sessions.read()
        val tokens = old.tokens?.read()
        if (seed != null) new.seed.save(DeviceSeed(seed)) else new.seed.delete()
        // Tokens before state: a state never names a token batch its generation does not hold.
        new.tokens?.let { if (tokens != null) it.write(tokens) else it.delete() }
        if (state != null) new.state.write(state) else new.state.delete()
        if (sessions != null) new.sessions.write(sessions) else new.sessions.delete()
        marker.write(GenerationMarker.Marker(current = to, pendingDeletion = from))
        finishPendingDeletion()
    }

    private fun finishPendingDeletion() {
        val m = marker.read()
        val pending = m.pendingDeletion ?: return
        destroy(pending)
        marker.write(m.copy(pendingDeletion = null))
    }
}
