import CryptoKit
import Foundation

struct SessionKeys {
    let send: SymmetricKey
    let receive: SymmetricKey
}

enum LinkCrypto {
    /// Protocol version. Both ends must match.
    static let version = 1

    static func random(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }

    static func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    /// Keys for one connection: a fresh key exchange, bound to the pair's long-term key (as the
    /// HKDF salt) and to the exact handshake bytes. Without the long-term key neither direction's
    /// key can be worked out, and a recorded connection cannot be decrypted later with it alone.
    static func sessionKeys(shared: SharedSecret, pairKey: Data, transcript: Data, isClient: Bool) -> SessionKeys {
        let material = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: pairKey,
                                                      sharedInfo: Data("DriveLink v1 session".utf8) + transcript,
                                                      outputByteCount: 64)
        let bytes = material.withUnsafeBytes { Data($0) }
        let clientToServer = SymmetricKey(data: Data(bytes.prefix(32)))
        let serverToClient = SymmetricKey(data: Data(bytes.suffix(32)))
        return isClient ? SessionKeys(send: clientToServer, receive: serverToClient)
                        : SessionKeys(send: serverToClient, receive: clientToServer)
    }

    struct PairingSecrets {
        let code: String
        let pairKey: Data
        let keys: SessionKeys
    }

    /// What both ends of a pairing derive: the 8-digit code people compare, the long-term key
    /// for the pair, and keys for the last few pairing messages.
    static func pairingSecrets(shared: SharedSecret, transcript: Data, isClient: Bool) -> PairingSecrets {
        func derive(_ label: String, _ count: Int) -> Data {
            shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: transcript,
                                           sharedInfo: Data("DriveLink v1 \(label)".utf8),
                                           outputByteCount: count).withUnsafeBytes { Data($0) }
        }
        let number = derive("code", 8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) } % 100_000_000
        let digits = String(number)
        let code = String(repeating: "0", count: 8 - digits.count) + digits
        let pairKey = derive("pair key", 32)
        let keys = sessionKeys(shared: shared, pairKey: derive("pairing channel", 32), transcript: transcript, isClient: isClient)
        return PairingSecrets(code: code, pairKey: pairKey, keys: keys)
    }

    /// Names arrive from the network and are shown in a terminal and in the UI.
    static func cleanName(_ name: String) -> String {
        let kept = name.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0) }
        let text = String(String.UnicodeScalarView(kept)).trimmingCharacters(in: .whitespaces)
        return text.isEmpty ? "Unnamed Mac" : String(text.prefix(64))
    }

    static func validID(_ id: String) -> Bool {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-"))
        return !id.isEmpty && id.count <= 64 && id.unicodeScalars.allSatisfy(allowed.contains)
    }
}

/// Lets async callers pass one at a time, first come first served.
actor SerialGate {
    private var busy = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func enter() async {
        if busy { await withCheckedContinuation { waiters.append($0) } } else { busy = true }
    }

    func leave() {
        if waiters.isEmpty { busy = false } else { waiters.removeFirst().resume() }
    }
}

/// Encrypted, authenticated frames over a stream. Each direction has its own key and a counter
/// as the nonce, so a replayed, dropped or reordered frame fails to open.
final class SecureChannel {
    let stream: ByteStream
    private let keys: SessionKeys
    private let gate = SerialGate()
    private var sendCounter: UInt64 = 0
    private var receiveCounter: UInt64 = 0

    init(stream: ByteStream, keys: SessionKeys) {
        self.stream = stream
        self.keys = keys
    }

    private static func nonce(_ counter: UInt64) -> ChaChaPoly.Nonce {
        var bytes = Data(count: 4)
        for shift in stride(from: 56, through: 0, by: -8) { bytes.append(UInt8((counter >> UInt64(shift)) & 0xff)) }
        return try! ChaChaPoly.Nonce(data: bytes)
    }

    /// Callers may send from several tasks; frames go out whole and in counter order.
    func send(_ plaintext: Data) async throws {
        await gate.enter()
        do {
            let box = try ChaChaPoly.seal(plaintext, using: keys.send, nonce: Self.nonce(sendCounter))
            sendCounter += 1
            try await Frame.write(box.ciphertext + box.tag, to: stream)
        } catch {
            await gate.leave()
            throw error
        }
        await gate.leave()
    }

    /// Only one task may receive.
    func receive(limit: Int = Frame.maxLength) async throws -> Data {
        let frame = try await Frame.read(from: stream, limit: limit)
        guard frame.count >= 16 else { stream.close(); throw LinkError.authenticationFailed }
        do {
            let box = try ChaChaPoly.SealedBox(nonce: Self.nonce(receiveCounter),
                                               ciphertext: Data(frame.dropLast(16)), tag: Data(frame.suffix(16)))
            let plaintext = try ChaChaPoly.open(box, using: keys.receive)
            receiveCounter += 1
            return plaintext
        } catch {
            stream.close()
            throw LinkError.authenticationFailed
        }
    }
}
