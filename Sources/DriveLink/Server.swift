import Foundation
import Network

public enum LinkService {
    public static let type = "_drivelink._tcp"
}

/// Serves one app's features to paired Macs, and advertises it on the local network.
public final class LinkServer {
    public let app: String
    public let store: TrustStore
    /// Which methods go in the audit log. Leave frequent reads out.
    public var audited: (String) -> Bool = { _ in true }
    /// Called whenever a Mac connects or disconnects.
    public var onConnectionsChanged: (() -> Void)?

    private let handler: LinkConnection.Handler
    private let lock = NSLock()
    private var listener: NWListener?
    private var open: [ObjectIdentifier: LinkConnection] = [:]
    private var window: PairingWindow?
    private var observer: NSObjectProtocol?
    private var localObserver: NSObjectProtocol?
    private var advertising = false
    private let queue = DispatchQueue(label: "drivelink.server")

    public init(app: String, store: TrustStore = TrustStore(), handler: @escaping LinkConnection.Handler) {
        self.app = app
        self.store = store
        self.handler = handler
    }

    deinit { stop() }

    public var connections: [LinkConnection] {
        lock.lock(); defer { lock.unlock() }
        return Array(open.values)
    }

    public var port: UInt16? { listener?.port?.rawValue }

    /// Starts listening on a free port. With `advertise` off the service is not announced, which
    /// is for tests and for reaching it by address.
    public func start(advertise: Bool = true) throws {
        guard listener == nil else { return }
        let listener = try NWListener(using: .tcp)
        self.listener = listener
        advertising = advertise
        try updateService()
        listener.newConnectionHandler = { [weak self] connection in
            Task {
                guard let self, let stream = try? await NWStream.open(connection) else { connection.cancel(); return }
                await self.accept(stream: stream)
            }
        }
        listener.start(queue: queue)
        observer = DistributedNotificationCenter.default().addObserver(forName: TrustStore.changedNotification, object: nil,
                                                                       queue: nil) { [weak self] _ in self?.dropRevoked() }
        localObserver = NotificationCenter.default.addObserver(forName: TrustStore.changedNotification, object: nil,
                                                               queue: nil) { [weak self] _ in self?.dropRevoked() }
    }

    public func stop() {
        listener?.cancel()
        listener = nil
        if let observer { DistributedNotificationCenter.default().removeObserver(observer) }
        observer = nil
        if let localObserver { NotificationCenter.default.removeObserver(localObserver) }
        localObserver = nil
        connections.forEach { $0.close() }
        closePairing()
    }

    private func updateService() throws {
        guard advertising, let listener else { return }
        let me = try store.identity()
        lock.lock(); let pairing = window?.isOpen == true; lock.unlock()
        var record = NWTXTRecord()
        record["app"] = app
        record["v"] = String(LinkCrypto.version)
        record["id"] = me.id
        record["name"] = me.name
        record["pair"] = pairing ? "1" : "0"
        listener.service = NWListener.Service(name: "\(app)-\(me.id.prefix(8))", type: LinkService.type, txtRecord: record)
    }

    /// Accepts pairing until the window closes. Opening a new window replaces the old one.
    public func openPairing(_ window: PairingWindow) {
        lock.lock(); let old = self.window; self.window = window; lock.unlock()
        if old !== window { old?.cancel() }
        try? updateService()
        queue.asyncAfter(deadline: .now() + max(window.expires.timeIntervalSinceNow, 0)) { [weak self] in
            window.expire()
            self?.pairingEnded(window)
        }
    }

    /// Stops accepting pairing, and ends an attempt that is under way.
    public func closePairing() {
        lock.lock(); let old = window; window = nil; lock.unlock()
        old?.cancel()
        try? updateService()
    }

    private func pairingEnded(_ ended: PairingWindow) {
        lock.lock()
        if window === ended, !ended.isOpen { window = nil }
        lock.unlock()
        try? updateService()
    }

    /// Sends an event to every connected Mac.
    public func broadcast(_ event: String, body: Data) {
        for connection in connections {
            Task { try? await connection.emit(event, body: body) }
        }
    }

    public func broadcast<E: Encodable>(_ event: String, _ value: E) {
        guard let body = try? JSONEncoder().encode(value) else { return }
        broadcast(event, body: body)
    }

    private func dropRevoked() {
        for connection in connections where store.peer(id: connection.peer.id)?.key != connection.peer.key {
            connection.close()
        }
    }

    /// Runs the protocol on a new connection. Public so tests can hand in an in-memory stream.
    public func accept(stream: ByteStream) async {
        guard AllowList.permits(stream.remoteAddress, rules: store.settings().allow) else {
            await Handshake.refuse("notAllowed", on: stream)
            return
        }
        // Nothing unauthenticated may hold a connection open for long.
        let deadline = Task {
            try await Task.sleep(nanoseconds: 10_000_000_000)
            stream.close()
        }
        defer { deadline.cancel() }
        guard let me = try? store.identity(),
              let helloBytes = try? await Frame.read(from: stream, limit: Frame.handshakeLimit),
              let hello = try? JSONDecoder().decode(Hello.self, from: helloBytes) else {
            stream.close()
            return
        }
        switch hello.kind {
        case "session":
            guard let (channel, peer) = try? await Handshake.accept(stream: stream, helloBytes: helloBytes, hello: hello,
                                                                    me: me, store: store) else {
                stream.close()
                return
            }
            deadline.cancel()
            adopt(LinkConnection(channel: channel, peer: peer, handler: audit(handler)))
        case "pair":
            let window = lock.withLock { self.window }
            guard let window, window.begin() else {
                await Handshake.refuse("notPairing", on: stream)
                return
            }
            // A person is typing a code: the window's own time limit applies instead.
            deadline.cancel()
            window.attach { stream.close() }
            let limit = Task {
                try await Task.sleep(nanoseconds: UInt64(max(window.expires.timeIntervalSinceNow, 1) * 1_000_000_000))
                stream.close()
            }
            do {
                let peer = try await Pairing.accept(stream: stream, helloBytes: helloBytes, hello: hello, me: me,
                                                    store: store, window: window)
                window.end(.success(peer))
            } catch {
                window.end(.failure(error as? LinkError ?? .pairingRejected))
            }
            limit.cancel()
            stream.close()
            pairingEnded(window)
        default:
            stream.close()
        }
    }

    private func adopt(_ connection: LinkConnection) {
        let key = ObjectIdentifier(connection)
        lock.lock(); open[key] = connection; lock.unlock()
        connection.onClose = { [weak self] in
            guard let self else { return }
            self.lock.lock(); self.open[key] = nil; self.lock.unlock()
            self.onConnectionsChanged?()
        }
        connection.start()
        onConnectionsChanged?()
    }

    private func audit(_ handler: @escaping LinkConnection.Handler) -> LinkConnection.Handler {
        { [app, store, weak self] method, body, connection in
            let log = self?.audited(method) ?? true
            do {
                let result = try await handler(method, body, connection)
                if log { store.audit(app: app, peer: connection.peer.name, method: method, result: "ok") }
                return result
            } catch {
                if log {
                    store.audit(app: app, peer: connection.peer.name, method: method,
                                result: "failed: " + ((error as? LocalizedError)?.errorDescription ?? error.localizedDescription))
                }
                throw error
            }
        }
    }
}
