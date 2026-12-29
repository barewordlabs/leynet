package org.example.leynetsmoke

import android.app.Activity
import android.app.Instrumentation
import android.os.Bundle
import dev.bareword.leynet.DeploymentProfile
import dev.bareword.leynet.LeyNetException
import dev.bareword.leynet.Lifecycle
import dev.bareword.leynet.Network
import dev.bareword.leynet.RecipientState
import dev.bareword.leynet.RecoveryOutcome
import dev.bareword.leynet.Status
import dev.bareword.leynet.Transfer
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.File
import kotlin.random.Random

class Smoke : Instrumentation() {
    private lateinit var phase: String

    override fun onCreate(arguments: Bundle) {
        super.onCreate(arguments)
        phase = requireNotNull(arguments.getString("phase"))
        start()
    }

    override fun onStart() {
        val result = Bundle()
        try {
            runBlocking { withTimeout(65_000) { exercise() } }
            result.putString("confirmation", phase)
            finish(Activity.RESULT_OK, result)
        } catch (failure: Throwable) {
            // Report the kind and test location without exception details or payloads.
            val site = failure.stackTrace.firstOrNull { it.className.startsWith(javaClass.name) }
            val kind = if (failure is LeyNetException) failure.status.name else failure.javaClass.simpleName
            result.putString("failure", "$kind at ${site?.fileName}:${site?.lineNumber}")
            finish(Activity.RESULT_CANCELED, result)
        }
    }

    private suspend fun exercise() = coroutineScope {
        fun open(name: String, seed: Byte) = Network(
            ByteArray(32) { seed }, "org.example.leynetsmoke",
            directory = File(targetContext.filesDir, name).absolutePath,
            config = """{"local_discovery":false}""", profile = DeploymentProfile.MOBILE,
        )
        check(Network.version() == "leynet/v1")
        val queued = Random(31).nextBytes(65536)
        open("owner", 38).use { owner ->
            open("member", 39).use { member ->
                when (phase) {
                    "stage" -> {
                        val duplicate = runCatching { open("owner", 38).close() }.exceptionOrNull()
                        check(duplicate is LeyNetException && duplicate.status == Status.STATE)
                        val invitation = owner.invite()
                        val accepted = async { owner.acceptAsync() }
                        val peer = member.pairPeer(invitation)
                        val guest = accepted.await()
                        owner.listen("live", allow = listOf(guest)).use { listener ->
                            val inbound = async { listener.accept() }
                            peer.channel("live").use { tx ->
                                inbound.await().use { rx ->
                                    val live = Random(17).nextBytes(65536)
                                    tx.sendAsync(live)
                                    check(rx.receiveAsync().second.contentEquals(live))
                                }
                            }
                        }
                        member.lifecycleAsync(Lifecycle.SUSPEND)
                        member.stageAsync("draft", "queued", listOf(peer.id), queued)
                        val deferred = member.resumeSafe().single()
                        check(deferred.key == "draft" && deferred.outcome == RecoveryOutcome.DEFERRED)
                    }
                    "resume" -> {
                        val ownerView = owner.snapshotAsync()
                        val memberView = member.snapshotAsync()
                        check(ownerView.peers.single().id == memberView.id)
                        check(memberView.peers.single().id == ownerView.id)
                        owner.listen("queued", allow = listOf(memberView.id)).use { listener ->
                            val delivery = async { member.resumeSafe(timeoutMs = 30_000).single() }
                            listener.accept().use { rx ->
                                check(rx.receiveAsync().second.contentEquals(queued))
                            }
                            val completed = delivery.await()
                            check(completed.key == "draft" && completed.outcome == RecoveryOutcome.COMPLETED)
                        }
                        check(member.deliveryReceipt("draft").recipients ==
                            mapOf(ownerView.id to RecipientState.ACKNOWLEDGED))
                        check(member.resumeSafe().isEmpty())
                        val source = File(targetContext.filesDir, "source").apply { writeBytes(queued) }
                        val destination = File(targetContext.filesDir, "received")
                        Transfer().use { receiver ->
                            Transfer().use { sender ->
                                val inbound = async {
                                    receiver.job(owner, memberView.id, "file", destination.absolutePath,
                                        "incoming", receiveLimit = queued.size.toLong())
                                }
                                val sent = sender.job(member, ownerView.id, "file", source.absolutePath, "outgoing")
                                val received = inbound.await()
                                check(received.bytes == queued.size.toLong() && received.sha256.contentEquals(sent.sha256))
                                check(destination.readBytes().contentEquals(queued))
                            }
                        }
                    }
                    else -> error("unknown smoke phase")
                }
                member.shutdown()
            }
            owner.shutdown()
        }
    }
}
