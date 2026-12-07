import Combine
import Foundation

/// Another Mac, found on the network or paired earlier.
public struct RemoteMachine: Identifiable, Equatable {
    public enum State: Equatable {
        /// Paired, and this app is being served there.
        case available
        /// Found, but not paired with this Mac.
        case needsPairing
        /// Paired and on the network, but this app is not serving there.
        case appNotRunning
        /// Paired, but not on the network.
        case offline
        /// One of the two Macs needs an update.
        case versionMismatch
    }

    public let id: String
    public var name: String
    public var state: State
    public var paired: Bool
    /// Whether it is accepting pairing right now.
    public var acceptingPairing: Bool
}

/// The list of other Macs for one app's UI, and connections to them.
@MainActor
public final class RemoteMachines: ObservableObject {
    @Published public private(set) var machines: [RemoteMachine] = []

    public let app: String
    public let store: TrustStore
    private let browser = LinkBrowser()
    private var services: [DiscoveredService] = []
    private var live: [String: LinkConnection] = [:]
    private var observer: NSObjectProtocol?

    public init(app: String, store: TrustStore = TrustStore()) {
        self.app = app
        self.store = store
    }

    public func start() {
        browser.onChange = { [weak self] found in
            Task { @MainActor in
                self?.services = found
                self?.rebuild()
            }
        }
        browser.start(excluding: try? store.identity().id)
        observer = DistributedNotificationCenter.default().addObserver(forName: TrustStore.changedNotification, object: nil,
                                                                       queue: .main) { [weak self] _ in
            Task { @MainActor in self?.rebuild() }
        }
        rebuild()
    }

    public func stop() {
        browser.stop()
        if let observer { DistributedNotificationCenter.default().removeObserver(observer) }
        observer = nil
        live.values.forEach { $0.close() }
        live = [:]
    }

    private func rebuild() {
        let peers = store.peers()
        var list: [RemoteMachine] = []
        for (id, group) in Dictionary(grouping: services, by: \.deviceID) {
            let peer = peers.first { $0.id == id }
            let mine = group.filter { $0.app == app }
            let state: RemoteMachine.State
            if !(mine.isEmpty ? group : mine).contains(where: { $0.version == LinkCrypto.version }) { state = .versionMismatch }
            else if peer == nil { state = .needsPairing }
            else if mine.isEmpty { state = .appNotRunning }
            else { state = .available }
            list.append(RemoteMachine(id: id, name: group[0].deviceName, state: state, paired: peer != nil,
                                      acceptingPairing: group.contains { $0.pairing && $0.version == LinkCrypto.version }))
        }
        for peer in peers where !list.contains(where: { $0.id == peer.id }) {
            list.append(RemoteMachine(id: peer.id, name: peer.name, state: .offline, paired: true, acceptingPairing: false))
        }
        machines = list.sorted { ($0.name.lowercased(), $0.id) < ($1.name.lowercased(), $1.id) }
    }

    /// An open connection to that Mac's copy of this app, reused while it stays up.
    public func connection(to id: String, handler: LinkConnection.Handler? = nil) async throws -> LinkConnection {
        if let existing = live[id], !existing.isClosed { return existing }
        guard let peer = store.peer(id: id) else { throw LinkError.notPaired }
        guard let service = services.first(where: { $0.deviceID == id && $0.app == app && $0.version == LinkCrypto.version }) else { throw LinkError.closed }
        let connection = try await LinkClient.connect(to: service.endpoint, peer: peer, store: store, handler: handler)
        if let raced = live[id], !raced.isClosed {
            connection.close()
            return raced
        }
        live[id] = connection
        return connection
    }

    /// Starts pairing with a Mac that is accepting it.
    public func beginPairing(with id: String) async throws -> PairingAttempt {
        let candidates = services.filter { $0.deviceID == id && $0.version == LinkCrypto.version }
        guard let service = candidates.first(where: \.pairing) else { throw LinkError.closed }
        return try await LinkClient.beginPairing(with: service.endpoint, store: store)
    }

    /// Forgets a Mac. It can no longer connect to this one, and this one no longer connects to it.
    public func revoke(_ id: String) throws {
        live[id]?.close()
        live[id] = nil
        try store.revoke(id: id)
        rebuild()
    }

    /// Call after a pairing finishes so the list shows it at once.
    public func refresh() { rebuild() }
}
