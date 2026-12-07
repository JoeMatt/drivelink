import Foundation

/// This Mac, as other Macs know it.
public struct DeviceIdentity: Codable, Equatable {
    public var id: String
    public var name: String
}

/// A Mac this one is paired with, and the key the two share.
public struct Peer: Codable, Equatable, Identifiable {
    public var id: String
    public var name: String
    public var key: Data
    public var pairedAt: Date
}

public struct LinkSettings: Codable, Equatable {
    /// Addresses or subnets ("192.168.1.0/24") that may connect. Empty means any.
    public var allow: [String] = []
    public init(allow: [String] = []) { self.allow = allow }
}

/// Pairings and settings, shared by every app and command that uses DriveLink for this user.
/// Plain files only the owner can read, so separately signed apps see the same pairings.
public final class TrustStore {
    public static let changedNotification = Notification.Name("com.joemattiello.DriveLink.peersChanged")

    public let directory: URL
    private let lock = NSLock()

    public static var defaultDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("DriveLink", isDirectory: true)
    }

    public init(directory: URL = TrustStore.defaultDirectory) {
        self.directory = directory
    }

    private func url(_ name: String) -> URL { directory.appendingPathComponent(name) }

    /// Runs a read-change-write as one step. Several apps and commands share these files, so the
    /// lock is a file lock: one held only inside this object would let another process write
    /// back a list it read earlier, undoing a revoke. Readers need no lock, since a file is
    /// replaced whole.
    private func transaction<T>(_ body: () throws -> T) throws -> T {
        lock.lock(); defer { lock.unlock() }
        let manager = FileManager.default
        try manager.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let descriptor = open(url(".lock").path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw CocoaError(.fileWriteNoPermission) }
        defer { close(descriptor) }
        while flock(descriptor, LOCK_EX) != 0 {
            guard errno == EINTR else { throw CocoaError(.fileLocking) }
        }
        defer { flock(descriptor, LOCK_UN) }
        return try body()
    }

    private func read<T: Decodable>(_ name: String, as type: T.Type) -> T? {
        guard let data = try? Data(contentsOf: url(name)) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(type, from: data)
    }

    /// Writes beside the target with owner-only permissions, then renames into place.
    private func write<T: Encodable>(_ value: T, to name: String) throws {
        let manager = FileManager.default
        try manager.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? manager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(value)
        let temporary = url(".\(name).\(UUID().uuidString)")
        guard manager.createFile(atPath: temporary.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        guard rename(temporary.path, url(name).path) == 0 else {
            try? manager.removeItem(at: temporary)
            throw CocoaError(.fileWriteUnknown)
        }
    }

    /// Created the first time it is asked for. The id never changes; the name follows the Mac's.
    public func identity() throws -> DeviceIdentity {
        let name = LinkCrypto.cleanName(Host.current().localizedName ?? ProcessInfo.processInfo.hostName)
        func saved() -> DeviceIdentity? {
            guard var saved = read("device.json", as: DeviceIdentity.self), LinkCrypto.validID(saved.id) else { return nil }
            saved.name = name
            return saved
        }
        if let saved = saved() { return saved }
        return try transaction {
            // Another app may have made it while this one waited for the lock.
            if let saved = saved() { return saved }
            let made = DeviceIdentity(id: UUID().uuidString, name: name)
            try write(made, to: "device.json")
            return made
        }
    }

    public func peers() -> [Peer] {
        read("peers.json", as: [Peer].self) ?? []
    }

    public func peer(id: String) -> Peer? { peers().first { $0.id == id } }

    /// Adds a pairing, replacing any earlier one with the same Mac.
    public func add(_ peer: Peer) throws {
        try transaction {
            var all = read("peers.json", as: [Peer].self) ?? []
            all.removeAll { $0.id == peer.id }
            all.append(peer)
            try write(all, to: "peers.json")
        }
        announce()
    }

    /// Returns false if there was no such pairing.
    @discardableResult
    public func revoke(id: String) throws -> Bool {
        let removed = try transaction { () -> Bool in
            var all = read("peers.json", as: [Peer].self) ?? []
            let before = all.count
            all.removeAll { $0.id == id }
            guard all.count != before else { return false }
            try write(all, to: "peers.json")
            return true
        }
        if removed { announce() }
        return removed
    }

    public func settings() -> LinkSettings {
        read("settings.json", as: LinkSettings.self) ?? LinkSettings()
    }

    public func setSettings(_ settings: LinkSettings) throws {
        try transaction { try write(settings, to: "settings.json") }
    }

    /// Tells running servers to drop connections from revoked Macs: in this process directly, and
    /// in other apps through the distributed centre.
    private func announce() {
        NotificationCenter.default.post(name: Self.changedNotification, object: nil)
        DistributedNotificationCenter.default().postNotificationName(Self.changedNotification, object: directory.path,
                                                                     userInfo: nil, deliverImmediately: true)
    }

    /// One line per remote action: when, which app, which Mac, what, and how it went.
    public func audit(app: String, peer: String, method: String, result: String) {
        lock.lock(); defer { lock.unlock() }
        let log = url("audit.log")
        let manager = FileManager.default
        if let size = (try? manager.attributesOfItem(atPath: log.path))?[.size] as? Int, size > 1 << 20 {
            _ = rename(log.path, url("audit.1.log").path)
        }
        if !manager.fileExists(atPath: log.path) {
            try? manager.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            manager.createFile(atPath: log.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        func field(_ text: String) -> String { text.replacingOccurrences(of: "\t", with: " ").replacingOccurrences(of: "\n", with: " ") }
        let line = [ISO8601DateFormatter().string(from: Date()), field(app), field(peer), field(method), field(result)].joined(separator: "\t") + "\n"
        guard let handle = try? FileHandle(forWritingTo: log) else { return }
        defer { try? handle.close() }
        _ = try? handle.seekToEnd()
        try? handle.write(contentsOf: Data(line.utf8))
    }
}

/// Decides whether an address may connect, given the allow-list.
public enum AllowList {
    public static func permits(_ address: String?, rules: [String]) -> Bool {
        let rules = rules.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        if rules.isEmpty { return true }
        guard let address, let bytes = parse(address) else { return false }
        return rules.contains { rule in
            let parts = rule.split(separator: "/", maxSplits: 1).map(String.init)
            guard let network = parse(parts[0]), network.count == bytes.count else { return false }
            let bits = parts.count == 2 ? Int(parts[1]) ?? -1 : network.count * 8
            guard bits >= 0, bits <= network.count * 8 else { return false }
            for index in 0..<network.count {
                let remaining = bits - index * 8
                if remaining <= 0 { break }
                let mask: UInt8 = remaining >= 8 ? 0xff : UInt8((0xff << (8 - remaining)) & 0xff)
                if bytes[index] & mask != network[index] & mask { return false }
            }
            return true
        }
    }

    /// Whether every rule can be read. For checking what someone typed.
    public static func valid(_ rule: String) -> Bool {
        let parts = rule.trimmingCharacters(in: .whitespaces).split(separator: "/", maxSplits: 1).map(String.init)
        guard let first = parts.first, let network = parse(first) else { return false }
        if parts.count == 2 { guard let bits = Int(parts[1]), bits >= 0, bits <= network.count * 8 else { return false } }
        return true
    }

    /// 4 bytes for IPv4 (including IPv4 written as IPv6), 16 for IPv6.
    private static func parse(_ text: String) -> [UInt8]? {
        var v4 = in_addr()
        if inet_pton(AF_INET, text, &v4) == 1 { return withUnsafeBytes(of: v4) { Array($0) } }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, text, &v6) == 1 {
            let bytes = withUnsafeBytes(of: v6) { Array($0) }
            if bytes.prefix(10).allSatisfy({ $0 == 0 }), bytes[10] == 0xff, bytes[11] == 0xff { return Array(bytes[12...]) }
            return bytes
        }
        return nil
    }
}
