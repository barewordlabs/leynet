// Ordered broadcast topics and custom bounded application carriers.
package dev.bareword.leynet

import com.sun.jna.Pointer
import com.sun.jna.ptr.LongByReference
import kotlinx.coroutines.withContext
import org.json.JSONObject

class OrderedTopic internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_topic_free)

    fun progress(): TopicLag = JSONObject(lag()).run {
        val readers = getJSONObject("lag")
        TopicLag(
            unsigned("epoch"),
            unsigned("position"),
            readers.keys().asSequence().associateWith { readers.unsigned(it) }
        )
    }

    suspend fun evict(reader: String) = durableIO {
        handle.access { checked(api.leynet_topic_evict(it, reader.valid())) }
    }

    fun lag() = handle.access { t -> string { api.leynet_topic_lag(t, it) } }
    suspend fun advanceAsync(peers: List<String>, history: Int = 8) = durableIO { advance(peers, history) }

    fun advance(peers: List<String>, history: Int = 8): ULong = handle.access { t ->
        require(history in 1..32 && peers.none { ',' in it })
        val epoch = LongByReference()
        checked(api.leynet_topic_advance(t, peers.joinToString(",").valid(), history, epoch))
        epoch.value.toULong()
    }

    override fun close() = handle.close()
}

class Publication(val position: ULong, val author: String, val sequence: ULong, val bytes: ByteArray)

class TopicClient internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_subscriber_free)
    suspend fun sendAsync(bytes: ByteArray, writer: String) = durableIO(Workers.waiting) { send(bytes, writer) }
    suspend fun nextAsync() = withContext(Workers.waiting) { next() }

    suspend fun reconcileEpoch(writer: String, epoch: ULong): ULong? = durableIO(Workers.waiting) {
        handle.access {
            val position = LongByReference()
            checked(api.leynet_subscriber_reconcile(it, writer.valid(), epoch.toLong(), position))
            position.value.toULong().takeIf { value -> value != 0uL }
        }
    }

    suspend fun acknowledgeAsync(position: ULong) = durableIO(Workers.waiting) { acknowledge(position) }

    fun send(bytes: ByteArray, writer: String): ULong = handle.access {
        val position = LongByReference()
        checked(api.leynet_subscriber_publish(it, writer.valid(), bytes, bytes.size.toLong(), position))
        position.value.toULong()
    }

    fun next(): Publication? = handle.access { s ->
        val position = LongByReference()
        val sequence = LongByReference()
        packet { author, data, len -> api.leynet_subscriber_next(s, position, author, sequence, data, len) }
            ?.let { Publication(position.value.toULong(), it.first, sequence.value.toULong(), it.second) }
    }

    fun acknowledge(position: ULong) = handle.access { checked(api.leynet_subscriber_acknowledge(it, position.toLong())) }
    override fun close() = handle.close()
}

class ManagedTransport internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_transport_free)

    fun update(link: UByte, mtu: UShort, rttMs: Int, lossPerMille: UShort, metered: Boolean) = handle.access {
        checked(api.leynet_transport_path(it, link.toByte(), mtu.toShort(), rttMs.duration(), lossPerMille.toShort(), metered.byte()))
    }

    fun ingest(link: UByte, packet: ByteArray) = handle.access {
        checked(api.leynet_transport_ingest(it, link.toByte(), packet, packet.size.toLong()))
    }

    fun egress(link: UByte) = handle.access { t ->
        packet { peer, data, len -> api.leynet_transport_egress(t, link.toByte(), peer, data, len) }
    }

    override fun close() = handle.close()
}
