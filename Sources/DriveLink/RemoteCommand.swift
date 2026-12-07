import Foundation

/// The `remote` subcommand shared by the apps' command-line tools.
public enum RemoteCommand {
    public static func usage(tool: String) -> String {
        """
        \(tool) remote pair                 Accept pairing from another Mac for two minutes
        \(tool) remote list                 Show paired Macs
        \(tool) remote revoke <name or id>  Forget a paired Mac
        \(tool) remote allow                Show which addresses may connect
        \(tool) remote allow add <rule>     Allow an address or subnet, such as 192.168.1.0/24
        \(tool) remote allow remove <rule>
        \(tool) remote allow clear          Allow any address again (pairing is still required)
        """
    }

    /// Runs the command and exits. For tools whose `main.swift` is not async.
    public static func main(_ arguments: [String], tool: String) -> Never {
        Task { exit(await run(arguments, tool: tool)) }
        dispatchMain()
    }

    /// `arguments` are what follows `remote`. Returns the exit status.
    public static func run(_ arguments: [String], tool: String, store: TrustStore = TrustStore()) async -> Int32 {
        switch arguments.first {
        case "pair": return await pair(store: store)
        case "list": return list(store: store)
        case "revoke": return revoke(Array(arguments.dropFirst()), store: store)
        case "allow": return allow(Array(arguments.dropFirst()), store: store)
        default:
            print(usage(tool: tool))
            return arguments.isEmpty ? 0 : 64
        }
    }

    static func spaced(_ code: String) -> String { String(code.prefix(4)) + " " + String(code.suffix(4)) }

    private static func pair(store: TrustStore) async -> Int32 {
        // Advertised under its own name so it is never taken for an app's service.
        let server = LinkServer(app: "pairing", store: store) { _, _, _ in
            throw LinkError.remote("This connection is for pairing only.")
        }
        let result: Result<Peer, LinkError> = await withCheckedContinuation { continuation in
            let window = PairingWindow(present: { request in
                print("\n\(request.peerName) wants to pair.\nType this code on \(request.peerName):  \(spaced(request.code))\n")
            }, confirm: { request in
                print("\(request.peerName) reports that the code matched.")
                print("Type yes and press Return only if \(request.peerName) itself shows \"Code matches\": ", terminator: "")
                fflush(stdout)
                return await withCheckedContinuation { answer in
                    DispatchQueue.global().async {
                        let line = readLine()?.trimmingCharacters(in: .whitespaces).lowercased()
                        answer.resume(returning: line == "yes" || line == "y")
                    }
                }
            }, finished: { continuation.resume(returning: $0) })
            do {
                try server.start()
                server.openPairing(window)
                print("Waiting for another Mac to pair. Choose this Mac there within two minutes.")
            } catch {
                continuation.resume(returning: .failure(.closed))
            }
        }
        server.stop()
        switch result {
        case .success(let peer):
            print("Paired with \(peer.name).")
            return 0
        case .failure(.timeout):
            print("No Mac paired in time.")
            return 1
        case .failure(.closed):
            print("Could not start listening. Check that this tool may use the local network.")
            return 1
        case .failure:
            print("Pairing was not completed.")
            return 1
        }
    }

    private static func list(store: TrustStore) -> Int32 {
        let peers = store.peers().sorted { $0.name.lowercased() < $1.name.lowercased() }
        if peers.isEmpty { print("No paired Macs.") }
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        for peer in peers { print("\(peer.name)\t\(peer.id)\tpaired \(formatter.string(from: peer.pairedAt))") }
        return 0
    }

    private static func revoke(_ arguments: [String], store: TrustStore) -> Int32 {
        guard let wanted = arguments.first, arguments.count == 1 else { print("Name one Mac to revoke."); return 64 }
        let matches = store.peers().filter { $0.id == wanted || $0.name.caseInsensitiveCompare(wanted) == .orderedSame }
        guard matches.count == 1, let peer = matches.first else {
            print(matches.isEmpty ? "No paired Mac is called \(wanted)." : "More than one Mac is called \(wanted). Use its id.")
            return 1
        }
        do {
            try store.revoke(id: peer.id)
            print("Revoked \(peer.name).")
            return 0
        } catch {
            print("Could not save: \(error.localizedDescription)")
            return 1
        }
    }

    private static func allow(_ arguments: [String], store: TrustStore) -> Int32 {
        var settings = store.settings()
        switch (arguments.first, arguments.count) {
        case (nil, _):
            print(settings.allow.isEmpty ? "Any address may connect (pairing is still required)." : settings.allow.joined(separator: "\n"))
            return 0
        case ("add", 2):
            guard AllowList.valid(arguments[1]) else { print("\(arguments[1]) is not an address or subnet."); return 64 }
            if !settings.allow.contains(arguments[1]) { settings.allow.append(arguments[1]) }
        case ("remove", 2):
            settings.allow.removeAll { $0 == arguments[1] }
        case ("clear", 1):
            settings.allow = []
        default:
            print("Use: allow, allow add <rule>, allow remove <rule> or allow clear.")
            return 64
        }
        do {
            try store.setSettings(settings)
            return 0
        } catch {
            print("Could not save: \(error.localizedDescription)")
            return 1
        }
    }
}
