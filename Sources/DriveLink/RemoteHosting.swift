import Combine
import Foundation

/// An app's "Allow remote management" switch and its pairing flow, ready for a settings view.
@MainActor
public final class RemoteHosting: ObservableObject {
    public enum PairingState: Equatable {
        case idle
        /// Waiting for another Mac to choose this one.
        case waiting(until: Date)
        /// Show this code; the person types it on the other Mac.
        case showing(PairingRequest)
        /// The other Mac says the code matched. A person here must agree.
        case confirming(PairingRequest)
        case paired(String)
        case failed(String)
    }

    @Published public private(set) var pairing: PairingState = .idle
    /// Names of the Macs connected right now.
    @Published public private(set) var connected: [String] = []
    @Published public private(set) var error: String?
    /// Off until the person turns it on. Remembered between launches.
    @Published public var enabled: Bool {
        didSet {
            defaults.set(enabled, forKey: Self.key)
            apply()
        }
    }

    public let server: LinkServer
    private let defaults: UserDefaults
    private var answer: CheckedContinuation<Bool, Never>?
    private static let key = "DriveLinkAllowRemoteManagement"

    public init(app: String, store: TrustStore = TrustStore(), defaults: UserDefaults = .standard,
                handler: @escaping LinkConnection.Handler) {
        self.defaults = defaults
        enabled = defaults.bool(forKey: Self.key)
        server = LinkServer(app: app, store: store, handler: handler)
        server.onConnectionsChanged = { [weak self] in
            Task { @MainActor in
                guard let self else { return }
                self.connected = self.server.connections.map(\.peer.name).sorted()
            }
        }
    }

    /// Call once at launch.
    public func startIfEnabled() { apply() }

    private func apply() {
        if enabled {
            do {
                try server.start()
                error = nil
            } catch {
                self.error = "Could not start listening: \(error.localizedDescription)"
            }
        } else {
            cancelPairing()
            server.stop()
            connected = []
        }
    }

    public func beginPairing() {
        guard enabled else { return }
        cancelPairing()
        let window = PairingWindow(present: { [weak self] request in
            Task { @MainActor in self?.pairing = .showing(request) }
        }, confirm: { [weak self] request in
            await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                Task { @MainActor in
                    guard let self else { continuation.resume(returning: false); return }
                    self.answer?.resume(returning: false)
                    self.answer = continuation
                    self.pairing = .confirming(request)
                }
            }
        }, finished: { [weak self] result in
            Task { @MainActor in
                guard let self else { return }
                switch result {
                case .success(let peer): self.pairing = .paired(peer.name)
                case .failure(.timeout): self.pairing = .failed("No Mac paired in time.")
                case .failure: self.pairing = .failed("Pairing was not completed.")
                }
            }
        })
        server.openPairing(window)
        pairing = .waiting(until: window.expires)
    }

    /// The person's answer while `pairing` is `.confirming`.
    public func respond(_ accept: Bool) {
        answer?.resume(returning: accept)
        answer = nil
        if !accept { pairing = .failed("Pairing was not completed.") }
    }

    public func cancelPairing() {
        answer?.resume(returning: false)
        answer = nil
        server.closePairing()
        pairing = .idle
    }
}
