import Foundation
import Network

/// An ordered, reliable byte pipe. `NWStream` is the real one; `MemoryStream` is for tests.
public protocol ByteStream: AnyObject {
    func send(_ data: Data) async throws
    func receive(exactly count: Int) async throws -> Data
    func close()
    /// The other end's IP address, when there is one.
    var remoteAddress: String? { get }
}

/// A 4-byte big-endian length, then that many bytes.
enum Frame {
    static let maxLength = 32 << 20
    /// Handshake messages are small; nothing unauthenticated may make us buffer more than this.
    static let handshakeLimit = 4096

    static func write(_ payload: Data, to stream: ByteStream) async throws {
        guard payload.count <= maxLength else { throw LinkError.frameTooLarge }
        let n = UInt32(payload.count)
        var out = Data([UInt8(n >> 24), UInt8((n >> 16) & 0xff), UInt8((n >> 8) & 0xff), UInt8(n & 0xff)])
        out.append(payload)
        try await stream.send(out)
    }

    static func read(from stream: ByteStream, limit: Int = maxLength) async throws -> Data {
        let header = try await stream.receive(exactly: 4)
        let n = header.reduce(0) { ($0 << 8) | Int($1) }
        guard n <= limit else { throw LinkError.frameTooLarge }
        return n == 0 ? Data() : try await stream.receive(exactly: n)
    }
}

/// Resumes a continuation at most once, whichever of several callbacks gets there first.
final class ResumeOnce<T> {
    private var continuation: CheckedContinuation<T, Error>?
    private let lock = NSLock()
    init(_ continuation: CheckedContinuation<T, Error>) { self.continuation = continuation }
    func resume(_ result: Result<T, Error>) {
        lock.lock(); let c = continuation; continuation = nil; lock.unlock()
        c?.resume(with: result)
    }
}

/// A TCP connection from Network.framework.
public final class NWStream: ByteStream {
    let connection: NWConnection

    private init(_ connection: NWConnection) { self.connection = connection }

    /// Starts the connection and returns once it is ready.
    public static func open(_ connection: NWConnection, timeout: TimeInterval = 10) async throws -> NWStream {
        let queue = DispatchQueue(label: "drivelink.connection")
        do {
          try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            let once = ResumeOnce(c)
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready: once.resume(.success(()))
                case .failed, .cancelled: once.resume(.failure(LinkError.closed))
                default: break
                }
            }
            queue.asyncAfter(deadline: .now() + timeout) { once.resume(.failure(LinkError.timeout)) }
            connection.start(queue: queue)
          }
        } catch {
            connection.stateUpdateHandler = nil
            connection.cancel()
            throw error
        }
        connection.stateUpdateHandler = nil
        return NWStream(connection)
    }

    public func send(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if error != nil { c.resume(throwing: LinkError.closed) } else { c.resume() }
            })
        }
    }

    public func receive(exactly count: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
            connection.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, _, _ in
                if let data, data.count == count { c.resume(returning: data) } else { c.resume(throwing: LinkError.closed) }
            }
        }
    }

    public func close() { connection.cancel() }

    public var remoteAddress: String? {
        let endpoint = connection.currentPath?.remoteEndpoint ?? connection.endpoint
        guard case .hostPort(let host, _) = endpoint else { return nil }
        let text: String
        switch host {
        case .ipv4(let a): text = "\(a)"
        case .ipv6(let a): text = "\(a)"
        default: return nil
        }
        // Link-local addresses carry "%en0"; the allow-list compares addresses only.
        return text.split(separator: "%").first.map(String.init)
    }
}

/// Two connected in-memory streams, for tests in this package and in the apps.
public final class MemoryStream: ByteStream {
    private let lock = NSLock()
    private var buffer = Data()
    private var closed = false
    private var waiter: (count: Int, continuation: CheckedContinuation<Data, Error>)?
    private weak var peer: MemoryStream?
    private var keepAlive: MemoryStream?
    /// Applied to everything this end sends. Lets a test damage data in transit.
    public var transform: ((Data) -> Data)?
    public var remoteAddress: String?

    public static func pair() -> (MemoryStream, MemoryStream) {
        let a = MemoryStream(), b = MemoryStream()
        a.peer = b; b.peer = a
        a.keepAlive = b
        return (a, b)
    }

    public func send(_ data: Data) async throws {
        lock.lock(); let isClosed = closed; lock.unlock()
        guard !isClosed, let peer else { throw LinkError.closed }
        peer.deliver(transform?(data) ?? data)
    }

    private func deliver(_ data: Data) {
        lock.lock()
        buffer.append(data)
        var ready: (CheckedContinuation<Data, Error>, Data)?
        if let w = waiter, buffer.count >= w.count {
            ready = (w.continuation, take(w.count))
            waiter = nil
        }
        lock.unlock()
        ready?.0.resume(returning: ready!.1)
    }

    private func take(_ count: Int) -> Data {
        let out = Data(buffer.prefix(count))
        buffer = Data(buffer.dropFirst(count))
        return out
    }

    public func receive(exactly count: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
            lock.lock()
            if buffer.count >= count {
                let out = take(count)
                lock.unlock()
                c.resume(returning: out)
            } else if closed {
                lock.unlock()
                c.resume(throwing: LinkError.closed)
            } else {
                waiter = (count, c)
                lock.unlock()
            }
        }
    }

    public func close() {
        shut()
        peer?.shut()
    }

    private func shut() {
        lock.lock()
        closed = true
        let w = waiter; waiter = nil
        lock.unlock()
        w?.continuation.resume(throwing: LinkError.closed)
    }
}
