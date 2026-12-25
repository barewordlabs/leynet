// Lower-level packet-owning LeyNet host (`LeyNetHost`) and raw `LNC1` channel (`LeyNetChannel`).
package dev.bareword.leynet

import com.sun.jna.Memory
import com.sun.jna.Pointer
import com.sun.jna.ptr.ByteByReference
import com.sun.jna.ptr.LongByReference
import com.sun.jna.ptr.PointerByReference

data class RawChannelEvent(
    val isReset: Boolean,
    val pathRevision: ULong,
    val data: ByteArray
)

/** Raw scoped `LNC1` frame handle opened on a [Host]. */
class RawChannel internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_channel_free)

    fun pathRevision(): ULong = handle.access { api.leynet_channel_path_revision(it).toULong() }

    fun send(frame: ByteArray) {
        handle.access { checked(api.leynet_channel_send(it, frame, frame.size.toLong())) }
    }

    fun recv(timeoutMs: Int = 30_000): RawChannelEvent {
        timeoutMs.duration()
        return handle.access { ch ->
            val isReset = ByteByReference()
            val rev = LongByReference()
            val data = PointerByReference()
            val len = LongByReference()
            checked(api.leynet_channel_recv(ch, timeoutMs, isReset, rev, data, len))
            val bytes = try {
                data.value?.getByteArray(0, Math.toIntExact(len.value)) ?: byteArrayOf()
            } finally {
                data.value?.let { api.leynet_bytes_free(it, len.value) }
            }
            RawChannelEvent(isReset.value.toInt() != 0, rev.value.toULong(), bytes)
        }
    }

    override fun close() = handle.close()
}

/** Thin Kotlin wrapper over the lower-level `leynet_host_*` packet ABI. */
class Host private constructor(private val handle: Handle) : AutoCloseable {
    constructor(
        secret32: ByteArray,
        configJson: String? = null,
        profilesJson: String? = null
    ) : this(
        Handle(
            createHost(secret32, configJson, profilesJson),
            api::leynet_host_free
        )
    )

    fun profilesJson(): String = handle.access { h -> string { api.leynet_host_profiles_json(h, it) } }

    fun snapshotJson(): String = handle.access { h -> string { api.leynet_host_snapshot_json(h, it) } }

    fun start(optionsJson: String? = null) {
        handle.access { checked(api.leynet_host_start(it, optionsJson?.valid())) }
    }

    fun stop() {
        handle.access { checked(api.leynet_host_stop(it)) }
    }

    fun trustContact(contactJson: String): String =
        handle.access { h -> string { api.leynet_host_trust_contact(h, contactJson.valid(), it) } }

    fun forgetPeer(peerId: String): String =
        handle.access { h -> string { api.leynet_host_forget_peer(h, peerId.valid(), it) } }

    fun setNearby(peerId: String, endpoint: String?) {
        handle.access { checked(api.leynet_host_nearby(it, peerId.valid(), endpoint?.valid())) }
    }

    fun inject(packet: ByteArray, layer: Int = 0) {
        require(layer in 0..255)
        handle.access { checked(api.leynet_host_inject(it, layer.toByte(), packet, packet.size.toLong())) }
    }

    fun readPacket(): Pair<Int, ByteArray>? = handle.access { h ->
        val layer = ByteByReference()
        val data = PointerByReference()
        val len = LongByReference()
        val status = api.leynet_host_read_packet(h, layer, data, len)
        if (status == Status.EMPTY.ordinal) return@access null
        checked(status)
        try {
            (layer.value.toInt() and 0xFF) to
                (data.value?.getByteArray(0, Math.toIntExact(len.value)) ?: byteArrayOf())
        } finally {
            data.value?.let { api.leynet_bytes_free(it, len.value) }
        }
    }

    fun grantScope(peerId: String, scope: Int) {
        require(scope in 1..255)
        handle.access { checked(api.leynet_host_grant_scope(it, peerId.valid(), scope.toByte())) }
    }

    fun revokeScope(peerId: String, scope: Int) {
        require(scope in 1..255)
        handle.access { checked(api.leynet_host_revoke_scope(it, peerId.valid(), scope.toByte())) }
    }

    fun openChannel(peerId: String, scope: Int): RawChannel {
        require(scope in 1..255)
        val raw = handle.access { h -> pointer { api.leynet_host_open_channel(h, peerId.valid(), scope.toByte(), it) } }
        return RawChannel(raw)
    }

    override fun close() = handle.close()

    companion object {
        private fun createHost(secret32: ByteArray, configJson: String?, profilesJson: String?): Pointer {
            require(secret32.size == 32) { "secret32 must be exactly 32 bytes" }
            val secret = Memory(32).apply { write(0, secret32, 0, 32) }
            return try {
                pointer { api.leynet_host_create(secret, configJson?.valid(), profilesJson?.valid(), it) }
            } finally {
                secret.clear()
            }
        }
    }
}
