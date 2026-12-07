import CryptoKit
import Foundation

// Pairing two Macs that share nothing yet.
//
//   1. new Mac  → hash(its one-time public key, nonce)           (a commitment)
//   2. this Mac → its one-time public key, nonce
//   3. new Mac  → the public key and nonce behind the commitment
//
// Both derive an 8-digit code from the exchange. Someone in the middle has to run two separate
// exchanges, and because each side is committed before it sees the other's values, cannot steer
// them to the same code: the two Macs then show different codes (a 1 in 100 million chance of
// a match). So the accepting Mac shows its code, the person types it on the new Mac, and the
// new Mac checks it against its own. The accepting Mac cannot tell whether that check passed
// (an attacker would simply say so), which is why a person must also confirm there.

/// What the accepting Mac shows while a new Mac is pairing.
public struct PairingRequest: Equatable {
    public let peerID: String
    public let peerName: String
    /// Eight digits, to be typed on the other Mac.
    public let code: String
}

/// A period during which this Mac accepts pairing.
public final class PairingWindow {
    public let expires: Date
    private let maxAttempts: Int
    private let present: (PairingRequest) -> Void
    private let confirm: (PairingRequest) async -> Bool
    private let finished: (Result<Peer, LinkError>) -> Void
    private let lock = NSLock()
    private var attempts = 0
    private var busy = false
    private var done = false
    private var cancelled = false
    private var closeAttempt: (() -> Void)?

    /// - present: show the code and the other Mac's name.
    /// - confirm: the other Mac says the code matched. Return true only once a person at this
    ///   Mac agrees; that is the step that keeps out someone relaying the exchange.
    /// - finished: called once, with the new pairing or why there is none.
    public init(duration: TimeInterval = 120, maxAttempts: Int = 3,
                present: @escaping (PairingRequest) -> Void,
                confirm: @escaping (PairingRequest) async -> Bool,
                finished: @escaping (Result<Peer, LinkError>) -> Void) {
        expires = Date().addingTimeInterval(duration)
        self.maxAttempts = maxAttempts
        self.present = present
        self.confirm = confirm
        self.finished = finished
    }

    public var isOpen: Bool {
        lock.lock(); defer { lock.unlock() }
        return !done && Date() < expires && attempts < maxAttempts || (busy && !done)
    }

    func begin() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !done, !busy, Date() < expires, attempts < maxAttempts else { return false }
        attempts += 1
        busy = true
        return true
    }

    func end(_ result: Result<Peer, LinkError>) {
        lock.lock()
        busy = false
        var report: Result<Peer, LinkError>?
        if !done {
            switch result {
            case .success: done = true; report = result
            case .failure:
                if attempts >= maxAttempts {
                    done = true; report = .failure(.pairingRejected)
                } else if Date() >= expires {
                    // `expire()` stood back because this attempt was running; nothing else will report it.
                    done = true; report = .failure(.timeout)
                }
            }
        }
        lock.unlock()
        if let report { finished(report) }
    }

    /// Closes the window if it is still open. Used when time runs out.
    func expire() {
        lock.lock()
        let report = !done && !busy
        if report { done = true }
        lock.unlock()
        if report { finished(.failure(.timeout)) }
    }

    /// Ends the window without a report, and with it any attempt that is under way: its
    /// connection is closed and it can no longer show a code, ask for confirmation or pair.
    public func cancel() {
        lock.lock()
        cancelled = true
        done = true
        let close = closeAttempt
        closeAttempt = nil
        lock.unlock()
        close?()
    }

    private var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }

    /// Gives the window the way to end the attempt that is running on it.
    func attach(_ close: @escaping () -> Void) {
        lock.lock()
        let already = cancelled
        if !already { closeAttempt = close }
        lock.unlock()
        if already { close() }
    }

    func show(_ request: PairingRequest) {
        guard !isCancelled else { return }
        present(request)
    }

    func ask(_ request: PairingRequest) async -> Bool {
        guard !isCancelled else { return false }
        let agreed = await confirm(request)
        return agreed && !isCancelled
    }
}

/// The new Mac's side of a pairing, waiting for the code.
public final class PairingAttempt {
    public let peerID: String
    public let peerName: String
    private let stream: ByteStream
    private let channel: SecureChannel
    private let secrets: LinkCrypto.PairingSecrets
    private let store: TrustStore
    private var tries = 0

    init(peerID: String, peerName: String, stream: ByteStream, secrets: LinkCrypto.PairingSecrets, store: TrustStore) {
        self.peerID = peerID
        self.peerName = peerName
        self.stream = stream
        self.secrets = secrets
        self.store = store
        channel = SecureChannel(stream: stream, keys: secrets.keys)
    }

    /// Checks the code the person read off the other Mac. Throws `wrongCode` (try again, up to
    /// three times) or `pairingRejected`. On success the pairing is saved and returned.
    public func submit(code typed: String) async throws -> Peer {
        guard typed.filter(\.isNumber) == secrets.code else {
            tries += 1
            if tries < 3 { throw LinkError.wrongCode }
            try? await channel.send(Data("rejected".utf8))
            stream.close()
            throw LinkError.pairingRejected
        }
        defer { stream.close() }
        do {
            try await channel.send(Data("confirmed".utf8))
            guard try await channel.receive(limit: Frame.handshakeLimit) == Data("accepted".utf8) else { throw LinkError.pairingRejected }
        } catch {
            throw LinkError.pairingRejected
        }
        let peer = Peer(id: peerID, name: peerName, key: secrets.pairKey, pairedAt: Date())
        try store.add(peer)
        return peer
    }

    /// Whether `typed` is the right code, without using up a try. Lets the UI say "code matches,
    /// now confirm on the other Mac" before `submit` waits for that confirmation.
    public func matches(_ typed: String) -> Bool { typed.filter(\.isNumber) == secrets.code }

    public func cancel() { stream.close() }
}

enum Pairing {
    /// The new Mac's side, up to the point where the code is needed.
    static func begin(stream: ByteStream, me: DeviceIdentity, store: TrustStore) async throws -> PairingAttempt {
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let reveal = Reveal(eph: ephemeral.publicKey.rawRepresentation, nonce: LinkCrypto.random(32))
        let helloBytes = try JSONEncoder().encode(Hello(v: LinkCrypto.version, kind: "pair", id: me.id, name: me.name,
                                                        commit: LinkCrypto.hash(reveal.eph + reveal.nonce)))
        // A server that refuses by address answers and hangs up without reading the hello, so a
        // failed write is not the end: its reason may still be waiting to be read.
        try? await Frame.write(helloBytes, to: stream)
        let replyBytes = try await Frame.read(from: stream, limit: Frame.handshakeLimit)
        guard let reply = try? JSONDecoder().decode(HelloReply.self, from: replyBytes) else { throw LinkError.badMessage("reply") }
        if let code = reply.error { throw Handshake.error(code, theirVersion: reply.v) }
        guard reply.v == LinkCrypto.version else { throw LinkError.versionMismatch(theirs: reply.v) }
        guard LinkCrypto.validID(reply.id), reply.id != me.id, reply.nonce?.count == 32 else { throw LinkError.badMessage("reply") }
        let theirs = try Handshake.publicKey(reply.eph)
        let revealBytes = try JSONEncoder().encode(reveal)
        try await Frame.write(revealBytes, to: stream)
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: theirs)
        let secrets = LinkCrypto.pairingSecrets(shared: shared, transcript: LinkCrypto.hash(helloBytes + replyBytes + revealBytes),
                                                isClient: true)
        return PairingAttempt(peerID: reply.id, peerName: LinkCrypto.cleanName(reply.name), stream: stream, secrets: secrets, store: store)
    }

    /// The accepting side, after it has read the hello and the window has let this attempt in.
    static func accept(stream: ByteStream, helloBytes: Data, hello: Hello, me: DeviceIdentity,
                       store: TrustStore, window: PairingWindow) async throws -> Peer {
        guard hello.v == LinkCrypto.version else {
            await Handshake.refuse("version", on: stream)
            throw LinkError.versionMismatch(theirs: hello.v)
        }
        guard LinkCrypto.validID(hello.id), hello.id != me.id, let commit = hello.commit, commit.count == 32 else {
            throw LinkError.badMessage("hello")
        }
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let replyBytes = try JSONEncoder().encode(HelloReply(v: LinkCrypto.version, id: me.id, name: me.name,
                                                             eph: ephemeral.publicKey.rawRepresentation,
                                                             nonce: LinkCrypto.random(32)))
        try await Frame.write(replyBytes, to: stream)
        let revealBytes = try await Frame.read(from: stream, limit: Frame.handshakeLimit)
        guard let reveal = try? JSONDecoder().decode(Reveal.self, from: revealBytes),
              LinkCrypto.hash(reveal.eph + reveal.nonce) == commit else { throw LinkError.authenticationFailed }
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: Handshake.publicKey(reveal.eph))
        let secrets = LinkCrypto.pairingSecrets(shared: shared, transcript: LinkCrypto.hash(helloBytes + replyBytes + revealBytes),
                                                isClient: false)
        let channel = SecureChannel(stream: stream, keys: secrets.keys)
        let request = PairingRequest(peerID: hello.id, peerName: LinkCrypto.cleanName(hello.name), code: secrets.code)
        window.show(request)
        guard try await channel.receive(limit: Frame.handshakeLimit) == Data("confirmed".utf8) else { throw LinkError.pairingRejected }
        guard await window.ask(request) else {
            try? await channel.send(Data("declined".utf8))
            throw LinkError.pairingRejected
        }
        let peer = Peer(id: request.peerID, name: request.peerName, key: secrets.pairKey, pairedAt: Date())
        // Tell the other Mac first: if it has gone, nothing is saved here either.
        try await channel.send(Data("accepted".utf8))
        try store.add(peer)
        return peer
    }
}
