import Foundation
import Network

/// One app being served by one Mac, as seen on the network.
public struct DiscoveredService: Identifiable, Equatable {
    /// The Bonjour service name.
    public let id: String
    public let app: String
    public let deviceID: String
    public let deviceName: String
    public let version: Int
    /// Whether that Mac is accepting pairing through this service right now.
    public let pairing: Bool
    public let endpoint: NWEndpoint
}

/// Finds DriveLink services on the local network.
public final class LinkBrowser {
    public var onChange: (([DiscoveredService]) -> Void)?
    private var browser: NWBrowser?
    private let queue = DispatchQueue(label: "drivelink.browser")

    public init() {}

    /// `excluding` is this Mac's own device id, so it does not list itself.
    public func start(excluding own: String? = nil) {
        guard browser == nil else { return }
        let browser = NWBrowser(for: .bonjourWithTXTRecord(type: LinkService.type, domain: nil), using: .tcp)
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            let services = results.compactMap { result -> DiscoveredService? in
                guard case .service(let name, _, _, _) = result.endpoint, case .bonjour(let record) = result.metadata,
                      let app = record["app"], let id = record["id"], LinkCrypto.validID(id), id != own else { return nil }
                return DiscoveredService(id: name, app: app, deviceID: id,
                                         deviceName: LinkCrypto.cleanName(record["name"] ?? ""),
                                         version: Int(record["v"] ?? "") ?? 0, pairing: record["pair"] == "1",
                                         endpoint: result.endpoint)
            }
            self?.onChange?(services.sorted { $0.id < $1.id })
        }
        browser.start(queue: queue)
        self.browser = browser
    }

    public func stop() {
        browser?.cancel()
        browser = nil
    }
}

public enum LinkClient {
    /// Connects to a paired Mac. `handler` answers anything the other Mac asks of this one.
    public static func connect(to endpoint: NWEndpoint, peer: Peer, store: TrustStore = TrustStore(),
                               handler: LinkConnection.Handler? = nil) async throws -> LinkConnection {
        let stream = try await NWStream.open(NWConnection(to: endpoint, using: .tcp))
        return try await connect(stream: stream, peer: peer, store: store, handler: handler)
    }

    public static func connect(stream: ByteStream, peer: Peer, store: TrustStore,
                               handler: LinkConnection.Handler? = nil) async throws -> LinkConnection {
        do {
            let channel = try await Handshake.connect(stream: stream, me: try store.identity(), peer: peer)
            let connection = LinkConnection(channel: channel, peer: peer, handler: handler)
            connection.start()
            return connection
        } catch {
            stream.close()
            throw error
        }
    }

    /// Starts pairing with a Mac that is accepting it. Finish with `PairingAttempt.submit(code:)`.
    public static func beginPairing(with endpoint: NWEndpoint, store: TrustStore = TrustStore()) async throws -> PairingAttempt {
        let stream = try await NWStream.open(NWConnection(to: endpoint, using: .tcp))
        return try await beginPairing(stream: stream, store: store)
    }

    public static func beginPairing(stream: ByteStream, store: TrustStore) async throws -> PairingAttempt {
        do {
            return try await Pairing.begin(stream: stream, me: try store.identity(), store: store)
        } catch {
            stream.close()
            throw error
        }
    }
}
