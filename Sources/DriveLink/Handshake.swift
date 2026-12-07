import CryptoKit
import Foundation

/// The first message on every connection, in the clear.
struct Hello: Codable {
    var v: Int
    /// "session" for a paired Mac connecting, "pair" for a new Mac asking to pair.
    var kind: String
    var id: String
    var name: String
    /// session: the sender's one-time public key.
    var eph: Data?
    /// pair: a hash of the sender's one-time public key and nonce, revealed in the third message.
    var commit: Data?
}

struct HelloReply: Codable {
    var v: Int
    var id: String = ""
    var name: String = ""
    var eph: Data?
    var nonce: Data?
    var error: String?
}

struct Reveal: Codable {
    var eph: Data
    var nonce: Data
}

enum Handshake {
    static let clientConfirm = Data("DriveLink client".utf8)
    static let serverConfirm = Data("DriveLink server".utf8)

    static func error(_ code: String, theirVersion: Int) -> LinkError {
        switch code {
        case "version": .versionMismatch(theirs: theirVersion)
        case "unpaired": .notPaired
        case "notPairing": .notPairing
        case "notAllowed": .notAllowed
        default: .badMessage(code)
        }
    }

    static func refuse(_ code: String, on stream: ByteStream) async {
        if let bytes = try? JSONEncoder().encode(HelloReply(v: LinkCrypto.version, error: code)) {
            try? await Frame.write(bytes, to: stream)
        }
        stream.close()
    }

    static func publicKey(_ data: Data?) throws -> Curve25519.KeyAgreement.PublicKey {
        guard let data, data.count == 32, let key = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: data) else {
            throw LinkError.badMessage("key")
        }
        return key
    }

    /// The connecting side. Proves both ends hold the pair's key before anything else is sent.
    static func connect(stream: ByteStream, me: DeviceIdentity, peer: Peer) async throws -> SecureChannel {
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let helloBytes = try JSONEncoder().encode(Hello(v: LinkCrypto.version, kind: "session", id: me.id, name: me.name,
                                                        eph: ephemeral.publicKey.rawRepresentation))
        // A server that refuses by address answers and hangs up without reading the hello, so a
        // failed write is not the end: its reason may still be waiting to be read.
        try? await Frame.write(helloBytes, to: stream)
        let replyBytes = try await Frame.read(from: stream, limit: Frame.handshakeLimit)
        guard let reply = try? JSONDecoder().decode(HelloReply.self, from: replyBytes) else { throw LinkError.badMessage("reply") }
        if let code = reply.error { throw error(code, theirVersion: reply.v) }
        guard reply.v == LinkCrypto.version else { throw LinkError.versionMismatch(theirs: reply.v) }
        guard reply.id == peer.id else { throw LinkError.authenticationFailed }
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: publicKey(reply.eph))
        let keys = LinkCrypto.sessionKeys(shared: shared, pairKey: peer.key,
                                          transcript: LinkCrypto.hash(helloBytes + replyBytes), isClient: true)
        let channel = SecureChannel(stream: stream, keys: keys)
        do {
            try await channel.send(clientConfirm)
            guard try await channel.receive(limit: Frame.handshakeLimit) == serverConfirm else { throw LinkError.authenticationFailed }
        } catch {
            // A server that cannot open our proof just hangs up.
            stream.close()
            throw LinkError.authenticationFailed
        }
        return channel
    }

    /// The accepting side, after it has read the hello.
    static func accept(stream: ByteStream, helloBytes: Data, hello: Hello, me: DeviceIdentity,
                       store: TrustStore) async throws -> (SecureChannel, Peer) {
        guard hello.v == LinkCrypto.version else {
            await refuse("version", on: stream)
            throw LinkError.versionMismatch(theirs: hello.v)
        }
        guard LinkCrypto.validID(hello.id), let peer = store.peer(id: hello.id) else {
            await refuse("unpaired", on: stream)
            throw LinkError.notPaired
        }
        let theirs = try publicKey(hello.eph)
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let replyBytes = try JSONEncoder().encode(HelloReply(v: LinkCrypto.version, id: me.id, name: me.name,
                                                             eph: ephemeral.publicKey.rawRepresentation))
        try await Frame.write(replyBytes, to: stream)
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: theirs)
        let keys = LinkCrypto.sessionKeys(shared: shared, pairKey: peer.key,
                                          transcript: LinkCrypto.hash(helloBytes + replyBytes), isClient: false)
        let channel = SecureChannel(stream: stream, keys: keys)
        guard try await channel.receive(limit: Frame.handshakeLimit) == clientConfirm else {
            stream.close()
            throw LinkError.authenticationFailed
        }
        try await channel.send(serverConfirm)
        return (channel, peer)
    }
}
