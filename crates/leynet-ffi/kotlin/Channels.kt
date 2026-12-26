// Peers, listeners, channels, groups, and event subscriptions.
package dev.bareword.leynet

import com.sun.jna.Pointer
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.LongByReference
import com.sun.jna.ptr.PointerByReference
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import org.json.JSONObject

class GroupChannel internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_group_free, api::leynet_group_cancel)
    suspend fun deliverAsync(network: Network, key: String) =
        durableIO(Workers.waiting) { groupReceipt(deliver(network, key)) }

    suspend fun sendAsync(bytes: ByteArray) = durableIO(Workers.waiting) { groupReceipt(send(bytes)) }

    fun deliver(network: Network, key: String) = network.access { n ->
        handle.access { g -> string { api.leynet_recovery_deliver(n, key.valid(), g, it) } }
    }

    fun send(bytes: ByteArray) = handle.access { g ->
        string { api.leynet_group_send(g, bytes, bytes.size.toLong(), it) }
    }

    /** A [send] or [deliver] that still waits fails with [Status.CANCELLED] and without
     * a receipt. Some members can have the message by then, so check with each before
     * you send it again. */
    override fun close() = handle.close()
}

class Peer internal constructor(private val network: Network, val id: String) {
    suspend fun channel(
        name: String,
        delivery: Delivery = Delivery.ORDERED,
        priority: Priority = Priority.NORMAL,
        expiryMs: Int = 0,
        timeoutMs: Int = 30000
    ): Channel = network.channelAsync(id, name, delivery, priority, expiryMs, timeoutMs = timeoutMs)

    suspend fun connectivity(kind: ChannelKind = ChannelKind.MESSAGES) = network.connectivity(id, kind)
    suspend fun setLimits(limits: PeerLimits) = network.setLimits(id, limits)
}

class Listener internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_listener_free)

    suspend fun accept(whenReady: Boolean = true, timeoutMs: Int = 30000): Channel {
        var acquired: Channel? = null
        try {
            val channel = pollRead(timeoutMs) { slice ->
                handle.access { l -> Channel(pointer { api.leynet_listener_accept(l, whenReady.byte(), slice, it) }) }
                    .also { acquired = it }
            }
            currentCoroutineContext().ensureActive()
            acquired = null
            return channel
        } finally {
            acquired?.close()
        }
    }

    override fun close() = handle.close()
}

class Channel internal constructor(raw: Pointer) : AutoCloseable {
    val peerId: String get() = handle.access { c -> string { api.leynet_messages_peer(c, it) } }
    private val handle = Handle(raw, api::leynet_messages_free, api::leynet_messages_cancel)

    /** Returns once the peer has the message. A timeout of 0 waits without a limit. */
    fun send(bytes: ByteArray, stream: Int = 1, timeoutMs: Int = 0) = handle.access {
        checked(api.leynet_messages_send(it, stream, bytes, bytes.size.toLong(), timeoutMs.duration()))
    }

    /** Send many messages without waiting a round trip for each. Call [flush]
     * to learn that the peer has them, and before closing the channel. */
    fun queue(bytes: ByteArray, stream: Int = 1) = handle.access {
        checked(api.leynet_messages_queue(it, stream, bytes, bytes.size.toLong()))
    }

    fun flush(timeoutMs: Int = 0) = handle.access { checked(api.leynet_messages_flush(it, timeoutMs.duration())) }
    suspend fun queueAsync(bytes: ByteArray, stream: Int = 1) = durableIO(Workers.waiting) { queue(bytes, stream) }
    suspend fun flushAsync(timeoutMs: Int = 0) = durableIO(Workers.waiting) { flush(timeoutMs) }

    fun receive(timeoutMs: Int = 30000): Pair<Int, ByteArray> = handle.access {
        val stream = IntByReference()
        val data = PointerByReference()
        val size = LongByReference()
        checked(api.leynet_messages_receive(it, timeoutMs.duration(), stream, data, size))
        val p = data.value
        stream.value to if (p == null) byteArrayOf() else try {
            p.getByteArray(0, Math.toIntExact(size.value))
        } finally {
            api.leynet_bytes_free(p, size.value)
        }
    }

    suspend fun sendAsync(bytes: ByteArray, timeoutMs: Int = 30000) =
        durableIO(Workers.waiting) { send(bytes, timeoutMs = timeoutMs) }

    suspend fun receiveAsync(timeoutMs: Int = 30000) = pollRead(timeoutMs, ::receive)

    fun messages(): Flow<Pair<Int, ByteArray>> = flow {
        while (true) {
            val next = try {
                receiveAsync(250)
            } catch (e: LeyNetException) {
                if (e.status == Status.TIMEOUT) continue else throw e
            }
            emit(next)
        }
    }

    fun channelStatistics(): ChannelStatistics = JSONObject(statistics()).run {
        ChannelStatistics(
            ChannelState.valueOf(getString("state").uppercase()),
            getBoolean("ready"),
            unsigned("observation_id"),
            unsigned("sent"),
            unsigned("received"),
            unsigned("dropped"),
            unsigned("retransmitted_frames"),
            unsigned("fast_retransmitted_frames"),
            getInt("queue_capacity"),
            getInt("peer_window_bytes"),
            getInt("pacing_queue"),
            unsigned("delivered_bytes_per_second"),
            unsigned("pacing_bytes_per_second")
        )
    }

    fun statistics() = handle.access { n -> string { api.leynet_messages_stats(n, it) } }

    /** Calls that still wait on this channel fail with [Status.CANCELLED]. Messages from
     * [queue] can get lost, so call [flush] first. */
    override fun close() = handle.close()
}

class EventSubscription internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_events_free)
    internal fun event(timeoutMs: Int) = handle.access { s -> string { api.leynet_events_next(s, timeoutMs.duration(), it) } }
    fun next(timeoutMs: Int = 1000) = networkEvent(event(timeoutMs))
    suspend fun nextAsync(timeoutMs: Int = 1000) = pollRead(timeoutMs, ::next)
    override fun close() = handle.close()
}
