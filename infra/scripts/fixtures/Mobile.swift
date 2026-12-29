// A separate SwiftPM client. Two processes share only the disposable stores.
import Foundation
#if !os(macOS)
import LeyNet
#endif
import Security

@main
struct Mobile {
    #if !targetEnvironment(simulator)
    // Exercise the Apple wrapping API with a transient Secure Enclave key.
    // This protects a software root at rest. It is not a static X25519 slot.
    static func verifyWrapping(_ root: URL) async throws {
        let attrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecAttrKeySizeInBits: 256,
            kSecPrivateKeyAttrs: [kSecAttrIsPermanent: false]
        ]
        let seed = Data(repeating: 71, count: 32)
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, nil),
              let pub = SecKeyCopyPublicKey(key),
              let box = SecKeyCreateEncryptedData(pub, .eciesEncryptionCofactorX963SHA256AESGCM,
                                                  seed as CFData, nil)
        else { throw LeyNetError.authentication }
        let wrapped = try LeyNetNetworkHandle(wrappedIdentity: box as Data, wrappingKey: key,
            namespace: "org.example.wrapping", directory: root.appendingPathComponent("wrapped").path)
        let plain = try LeyNetNetworkHandle(secret32: seed, namespace: "org.example.wrapping", profile: .mobile)
        let view = try wrapped.snapshotJSON()
        let expected = try plain.snapshotJSON()
        precondition(view == expected)
        let protection = try await wrapped.health().keyProtection
        precondition(protection == .wrapped)
        await wrapped.shutdown()
        let reopened = try LeyNetNetworkHandle(wrappedIdentity: box as Data, wrappingKey: key,
            namespace: "org.example.wrapping", directory: root.appendingPathComponent("wrapped").path)
        let restored = try reopened.snapshotJSON()
        precondition(restored == expected)
        await reopened.shutdown()
        await plain.shutdown()
        print("Verified Secure Enclave wrapping and reopen")
    }
    #endif

    static func main() async throws {
        #if targetEnvironment(simulator) || os(macOS)
        let root = URL(fileURLWithPath: CommandLine.arguments[2])
        #else
        let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                               appropriateFor: nil, create: true)
        #endif
        func open(_ name: String, _ seed: UInt8) throws -> LeyNetNetworkHandle {
            try LeyNetNetworkHandle(secret32: Data(repeating: seed, count: 32),
                namespace: "org.example.mobile", directory: root.appendingPathComponent(name).path,
                configJSON: #"{"local_discovery":false}"#, profile: .mobile)
        }
        let owner = try open("owner", 38)
        let mobile = try open("member", 39)
        let bytes = Data((0..<65536).map { UInt8(truncatingIfNeeded: $0 * 31) })
        switch CommandLine.arguments[1] {
        case "stage":
            let invitation = try await owner.invite()
            async let pending = owner.accept()
            let peer = try await mobile.pairPeer(invitation)
            let guest = try await pending
            let listener = try await owner.listen("documents", allow: [guest])
            async let inbound = listener.accept()
            let channel = try await peer.channel("documents")
            let rx = try await inbound
            try await channel.send(bytes)
            let message = try await rx.receive()
            precondition(message.data == bytes)
            try await mobile.lifecycle(.suspend)
            try await mobile.stagePublication("queued", peers: [peer.id], data: bytes, key: "draft")
            let deferred = try await mobile.resumeSafe()
            precondition(deferred.count == 1 && deferred[0].outcome == .deferred)
            #if !targetEnvironment(simulator)
            try await verifyWrapping(root)
            #endif
            print("Staged 65536 bytes during suspension")
        case "resume":
            let ownerView = try await owner.snapshot()
            let memberView = try await mobile.snapshot()
            precondition(ownerView.peers.count == 1 && memberView.peers.count == 1)
            let peer = mobile.peer(ownerView.id)
            let listener = try await owner.listen("queued", allow: [memberView.id])
            try await mobile.setConditions(NetworkConditions(generation: 1, lowBattery: true, background: true))
            try await mobile.lifecycle(.suspend)
            try await mobile.lifecycle(.resume)
            try await mobile.setConditions(NetworkConditions(generation: 2))
            try await peer.setLimits(PeerLimits(channelKinds: 254))
            async let inbound = listener.accept()
            enum Stop: Error { case delivered }
            var count = 0
            do {
                try await mobile.maintain(intervalSeconds: 86400, timeoutMilliseconds: 20000) { pass in
                    precondition(pass.count == 1 && pass[0].key == "draft")
                    count += 1
                    if count == 1 {
                        precondition(pass[0].outcome == .deferred)
                        try await peer.setLimits(PeerLimits())
                    } else {
                        precondition(pass[0].outcome == .completed)
                        throw Stop.delivered
                    }
                }
            } catch Stop.delivered {}
            let rx = try await inbound
            let message = try await rx.receive()
            precondition(message.data == bytes && count == 2)
            let receipt = try await mobile.receipt(key: "draft")
            precondition(receipt.recipients[ownerView.id] == .acknowledged)
            let again = try await mobile.resumeSafe()
            precondition(again.isEmpty)
            try await mobile.archive(key: "draft")
            print("Restored 65536 bytes and verified receipt")
        default: throw LeyNetError.invalidArgument
        }
    }
}
