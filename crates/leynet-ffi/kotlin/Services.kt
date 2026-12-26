// Streaming RPC services, durable commands, and resumable file transfers.
package dev.bareword.leynet

import com.sun.jna.Memory
import com.sun.jna.Pointer
import com.sun.jna.ptr.LongByReference
import com.sun.jna.ptr.PointerByReference
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import org.json.JSONObject

class Receipt(val bytes: Long, val resumedFrom: Long, val sha256: ByteArray)

class Transfer : AutoCloseable {
    private val handle = Handle(api.leynet_transfer_create(), api::leynet_transfer_free)
    fun pause() = handle.access { checked(api.leynet_transfer_command(it, 0)) }
    fun resume() = handle.access { checked(api.leynet_transfer_command(it, 1)) }
    fun cancel() = handle.signal { checked(api.leynet_transfer_command(it, 2)) }

    fun transferProgress(): TransferProgress = JSONObject(progress()).run {
        TransferProgress(unsigned("bytes"), unsigned("total"), unsigned("resumed_from"), getBoolean("published"))
    }

    fun progress() = handle.access { t -> string { api.leynet_transfer_progress(t, it) } }

    fun send(network: Network, peer: String, name: String, source: String) = run(network, source) {
        this.peer = peer.valid()
        this.name = name.valid()
    }

    fun receive(network: Network, peer: String, name: String, destination: String, limit: Long) =
        run(network, destination) {
            this.peer = peer.valid()
            this.name = name.valid()
            receive = 1
            this.limit = limit
        }

    /** The network records this transfer under key, so it survives a restart. */
    suspend fun job(
        network: Network,
        peer: String,
        name: String,
        path: String,
        key: String,
        receiveLimit: Long? = null,
        attempts: Int = 3,
        reconcile: Boolean = false
    ): Receipt = cancellableIO(::cancel) {
        run(network, path) {
            this.peer = peer.valid()
            this.name = name.valid()
            this.key = key.valid()
            receive = (receiveLimit != null).byte()
            limit = receiveLimit ?: 0L
            retry(attempts, reconcile)
        }
    }

    suspend fun reopen(
        network: Network,
        key: String,
        path: String,
        attempts: Int = 3,
        reconcile: Boolean = false
    ): Receipt = cancellableIO(::cancel) {
        run(network, path) {
            this.key = key.valid()
            retry(attempts, reconcile)
        }
    }

    private fun Api.TransferOptions.retry(attempts: Int, reconcile: Boolean) {
        require(attempts in 1..10)
        this.attempts = attempts.toByte()
        this.reconcile = reconcile.byte()
    }

    private fun run(network: Network, path: String, configure: Api.TransferOptions.() -> Unit): Receipt {
        val options = Api.TransferOptions()
        options.structSize = options.size().toLong()
        options.path = path.valid()
        options.configure()
        require(options.limit >= 0)
        return network.access { n ->
            handle.access { t ->
                Memory(48).use { out ->
                    checked(api.leynet_transfer_run(t, n, options, out))
                    Receipt(out.getLong(0), out.getLong(8), out.getByteArray(16, 32))
                }
            }
        }
    }

    override fun close() = handle.close()
}

class Service internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_service_free)

    suspend fun submitReceipt(writer: String, data: ByteArray, timeoutMs: Int = 30000) =
        operationReceipt(submit(writer, data, timeoutMs))

    suspend fun commitReceipt(sequence: ULong, data: ByteArray, timeoutMs: Int = 30000) =
        operationReceipt(commit(sequence, data, timeoutMs))

    suspend fun submit(writer: String, data: ByteArray, timeoutMs: Int = 30000): String = durableIO(Workers.waiting) {
        handle.access { s -> string { api.leynet_service_submit(s, writer.valid(), data, data.size.toLong(), timeoutMs.duration(), it) } }
    }

    suspend fun commit(sequence: ULong, data: ByteArray, timeoutMs: Int = 30000): String = durableIO(Workers.waiting) {
        handle.access { s -> string { api.leynet_service_commit(s, sequence.toLong(), data, data.size.toLong(), timeoutMs.duration(), it) } }
    }

    suspend fun callAsync(data: ByteArray, timeoutMs: Int = 30000) = openIO { call(data, timeoutMs) }
    suspend fun acceptAsync(timeoutMs: Int = 30000) = pollRead(timeoutMs, ::accept)

    fun call(data: ByteArray, timeoutMs: Int = 30000) = handle.access { s ->
        Call(pointer { api.leynet_service_call(s, data, data.size.toLong(), timeoutMs.duration(), it) })
    }

    fun accept(timeoutMs: Int = 30000) = handle.access { s ->
        Call(pointer { api.leynet_service_accept(s, timeoutMs.duration(), it) })
    }

    override fun close() = handle.close()
}

class Call internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_call_free, api::leynet_call_cancel)
    fun caller() = handle.access { c -> string { api.leynet_call_peer(c, it) } }
    fun cancel() = handle.signal { checked(api.leynet_call_cancel(it)) }

    fun replies(): Flow<ByteArray> = flow {
        try {
            while (true) emit(cancellableIO(::cancel) { next() } ?: break)
        } finally {
            cancel()
        }
    }

    suspend fun chunkAsync(data: ByteArray) = cancellableIO(::cancel) { chunk(data) }
    suspend fun finishAsync() = cancellableIO(::cancel) { finish() }

    fun next(): ByteArray? = handle.access {
        val data = PointerByReference()
        val size = LongByReference()
        val status = api.leynet_call_next(it, data, size)
        if (status == Status.EMPTY.ordinal) return@access null
        checked(status)
        val p = data.value ?: return@access byteArrayOf()
        try {
            p.getByteArray(0, Math.toIntExact(size.value))
        } finally {
            api.leynet_bytes_free(p, size.value)
        }
    }

    /** Answer submit and commit durably. reduce gets the stored state and the
     * command and returns the next state, without outside effects. It is
     * stored before the caller hears about it. Returns false if this command
     * was applied before. Use one private directory per service and peer. */
    suspend fun apply(
        directory: String,
        reduce: (state: ByteArray, command: ByteArray) -> ByteArray
    ): Boolean = durableIO(Workers.waiting) {
        handle.access { c ->
            val state = PointerByReference()
            val stateSize = LongByReference()
            val command = PointerByReference()
            val commandSize = LongByReference()
            val status = api.leynet_call_begin(c, directory.valid(), state, stateSize, command, commandSize)
            if (status == Status.EMPTY.ordinal) return@access false
            checked(status)
            fun take(data: PointerByReference, size: LongByReference): ByteArray {
                val p = data.value ?: return byteArrayOf()
                return try {
                    p.getByteArray(0, Math.toIntExact(size.value))
                } finally {
                    api.leynet_bytes_free(p, size.value)
                }
            }
            val (before, cmd) = try {
                take(state, stateSize) to take(command, commandSize)
            } catch (err: Throwable) {
                command.value?.let { api.leynet_bytes_free(it, commandSize.value) }
                throw err
            }
            val next = reduce(before, cmd)
            checked(api.leynet_call_commit(c, next, next.size.toLong()))
            true
        }
    }

    fun chunk(data: ByteArray) = handle.access { checked(api.leynet_call_reply(it, data, data.size.toLong(), 0)) }
    fun finish() = handle.access { checked(api.leynet_call_reply(it, null, 0, 1)) }
    override fun close() = handle.close()
}
