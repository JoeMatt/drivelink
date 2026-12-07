import Foundation

/// For requests that take or return nothing.
public struct LinkEmpty: Codable, Equatable {
    public init() {}
}

public struct LinkEvent {
    public let name: String
    public let body: Data
    public func decode<T: Decodable>(_ type: T.Type) throws -> T { try JSONDecoder().decode(type, from: body) }
}

struct Envelope: Codable {
    /// "req", "res" or "evt".
    var t: String
    var id: UInt64?
    /// The method for a request, the event name for an event.
    var name: String?
    var body: Data?
    var error: String?
}

/// An authenticated connection to a paired Mac. Either end can send requests and events.
public final class LinkConnection {
    /// Answers a request from the other Mac. Throw to send the error's description back.
    public typealias Handler = (_ method: String, _ body: Data, _ connection: LinkConnection) async throws -> Data

    public let peer: Peer
    /// Events the other Mac sends. One consumer.
    public let events: AsyncStream<LinkEvent>
    /// Called once when the connection ends, for any reason.
    public var onClose: (() -> Void)?

    private let channel: SecureChannel
    private let handler: Handler?
    private let eventSink: AsyncStream<LinkEvent>.Continuation
    private let lock = NSLock()
    private var pending: [UInt64: CheckedContinuation<Data, Error>] = [:]
    private var nextID: UInt64 = 1
    private var closed = false

    init(channel: SecureChannel, peer: Peer, handler: Handler?) {
        self.channel = channel
        self.peer = peer
        self.handler = handler
        var sink: AsyncStream<LinkEvent>.Continuation!
        events = AsyncStream(bufferingPolicy: .bufferingNewest(256)) { sink = $0 }
        eventSink = sink
    }

    func start() {
        Task { await self.readLoop() }
    }

    public var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    private func readLoop() async {
        while true {
            guard let data = try? await channel.receive(),
                  let envelope = try? JSONDecoder().decode(Envelope.self, from: data) else { break }
            switch envelope.t {
            case "req":
                guard let id = envelope.id, let method = envelope.name else { continue }
                Task { await self.answer(id: id, method: method, body: envelope.body ?? Data()) }
            case "res":
                guard let id = envelope.id else { continue }
                let waiting = lock.withLock { pending.removeValue(forKey: id) }
                if let message = envelope.error { waiting?.resume(throwing: LinkError.remote(message)) }
                else { waiting?.resume(returning: envelope.body ?? Data()) }
            case "evt":
                if let name = envelope.name { eventSink.yield(LinkEvent(name: name, body: envelope.body ?? Data())) }
            default:
                continue
            }
        }
        finish()
    }

    private func answer(id: UInt64, method: String, body: Data) async {
        var reply = Envelope(t: "res", id: id)
        do {
            guard let handler else { throw LinkError.remote("This Mac does not answer requests.") }
            reply.body = try await handler(method, body, self)
        } catch {
            reply.error = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
        }
        try? await write(reply)
    }

    private func write(_ envelope: Envelope) async throws {
        try await channel.send(try JSONEncoder().encode(envelope))
    }

    private func finish() {
        lock.lock()
        let first = !closed
        closed = true
        let waiting = pending
        pending = [:]
        lock.unlock()
        channel.stream.close()
        waiting.values.forEach { $0.resume(throwing: LinkError.closed) }
        eventSink.finish()
        if first { onClose?() }
    }

    public func close() { channel.stream.close() }

    /// Sends a request and waits for the answer.
    public func request(_ method: String, body: Data = Data(), timeout: TimeInterval = 30) async throws -> Data {
        let id: UInt64 = try lock.withLock {
            if closed { throw LinkError.closed }
            nextID += 1
            return nextID - 1
        }
        return try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
            lock.lock()
            if closed { lock.unlock(); c.resume(throwing: LinkError.closed); return }
            pending[id] = c
            lock.unlock()
            Task {
                do { try await self.write(Envelope(t: "req", id: id, name: method, body: body)) }
                catch { self.fail(id, with: LinkError.closed) }
            }
            Task {
                try? await Task.sleep(nanoseconds: UInt64(max(timeout, 0.1) * 1_000_000_000))
                self.fail(id, with: LinkError.timeout)
            }
        }
    }

    private func fail(_ id: UInt64, with error: Error) {
        lock.lock(); let waiting = pending.removeValue(forKey: id); lock.unlock()
        waiting?.resume(throwing: error)
    }

    /// Sends a request with typed parameters and a typed answer.
    public func request<P: Encodable, R: Decodable>(_ method: String, _ parameters: P, as type: R.Type = R.self,
                                                    timeout: TimeInterval = 30) async throws -> R {
        let data = try await request(method, body: try JSONEncoder().encode(parameters), timeout: timeout)
        return try JSONDecoder().decode(type, from: data.isEmpty ? Data("{}".utf8) : data)
    }

    /// Sends an event. Nothing comes back.
    public func emit(_ event: String, body: Data = Data()) async throws {
        try await write(Envelope(t: "evt", name: event, body: body))
    }

    public func emit<E: Encodable>(_ event: String, _ value: E) async throws {
        try await emit(event, body: try JSONEncoder().encode(value))
    }
}

/// Helpers for writing a `Handler`.
public enum LinkBody {
    public static func decode<T: Decodable>(_ type: T.Type, from body: Data) throws -> T {
        do { return try JSONDecoder().decode(type, from: body.isEmpty ? Data("{}".utf8) : body) }
        catch { throw LinkError.remote("The request could not be read. The two Macs may run different versions.") }
    }

    public static func encode<T: Encodable>(_ value: T) throws -> Data { try JSONEncoder().encode(value) }
}
