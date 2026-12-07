import Foundation

public enum LinkError: Error, LocalizedError, Equatable {
    case closed
    case timeout
    case frameTooLarge
    case badMessage(String)
    case versionMismatch(theirs: Int)
    /// The other Mac does not know this one. Pair first.
    case notPaired
    /// The other Mac is not accepting pairing right now.
    case notPairing
    /// The typed code did not match. The attempt is still open.
    case wrongCode
    case pairingRejected
    case authenticationFailed
    case notAllowed
    /// The other side ran the request and it failed with this message.
    case remote(String)

    public var errorDescription: String? {
        switch self {
        case .closed: "The connection closed."
        case .timeout: "The other Mac did not answer in time."
        case .frameTooLarge: "The other Mac sent more data than is allowed."
        case .badMessage(let what): "The other Mac sent something unexpected (\(what))."
        case .versionMismatch(let theirs):
            theirs > LinkCrypto.version ? "The other Mac runs a newer version. Update the app on this Mac."
                                        : "The other Mac runs an older version. Update the app on the other Mac."
        case .notPaired: "The other Mac is not paired with this one."
        case .notPairing: "The other Mac is not accepting pairing. Start pairing there first."
        case .wrongCode: "That code does not match."
        case .pairingRejected: "Pairing was not completed."
        case .authenticationFailed: "The other Mac could not prove it is the paired Mac."
        case .notAllowed: "This Mac's address is not on the other Mac's allow-list."
        case .remote(let message): message
        }
    }
}
