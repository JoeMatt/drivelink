import Network
import XCTest
@testable import DriveLink

final class DriveLinkTests: XCTestCase {
    private var directories: [URL] = []

    private func makeStore() -> TrustStore {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("drivelink-\(UUID().uuidString)")
        directories.append(url)
        return TrustStore(directory: url)
    }

    override func tearDown() {
        directories.forEach { try? FileManager.default.removeItem(at: $0) }
        directories = []
    }

    /// Two stores that already trust each other.
    private func pairedStores() throws -> (client: TrustStore, server: TrustStore, serverAsPeer: Peer) {
        let client = makeStore(), server = makeStore()
        let key = LinkCrypto.random(32)
        let serverPeer = Peer(id: try server.identity().id, name: "Server", key: key, pairedAt: Date())
        try client.add(serverPeer)
        try server.add(Peer(id: try client.identity().id, name: "Client", key: key, pairedAt: Date()))
        return (client, server, serverPeer)
    }

    private func echoServer(_ store: TrustStore) -> LinkServer {
        LinkServer(app: "test", store: store) { method, body, connection in
            if method == "fail" { throw LinkError.remote("No.") }
            if method == "notify" { try await connection.emit("ping", body: body) }
            return Data(method.utf8) + body
        }
    }

    private func assertThrows<T>(_ expected: LinkError, _ work: () async throws -> T, line: UInt = #line) async {
        do {
            _ = try await work()
            XCTFail("Expected \(expected)", line: line)
        } catch {
            XCTAssertEqual(error as? LinkError, expected, line: line)
        }
    }

    func testStoreKeepsPairingsPrivate() throws {
        let store = makeStore()
        let me = try store.identity()
        XCTAssertEqual(try store.identity().id, me.id)
        let peer = Peer(id: "ABC-123", name: "Other", key: LinkCrypto.random(32), pairedAt: Date(timeIntervalSince1970: 1_700_000_000))
        try store.add(peer)
        XCTAssertEqual(store.peers(), [peer])
        let mode = try FileManager.default.attributesOfItem(atPath: store.directory.appendingPathComponent("peers.json").path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
        let directoryMode = try FileManager.default.attributesOfItem(atPath: store.directory.path)[.posixPermissions] as? Int
        XCTAssertEqual(directoryMode, 0o700)
        XCTAssertTrue(try store.revoke(id: "ABC-123"))
        XCTAssertFalse(try store.revoke(id: "ABC-123"))
        XCTAssertEqual(store.peers(), [])
    }

    func testAuditLogAppends() throws {
        let store = makeStore()
        store.audit(app: "test", peer: "Other\tMac", method: "eject", result: "ok")
        store.audit(app: "test", peer: "Other", method: "mount", result: "failed: busy")
        let text = try String(contentsOf: store.directory.appendingPathComponent("audit.log"), encoding: .utf8)
        let lines = text.split(separator: "\n")
        XCTAssertEqual(lines.count, 2)
        XCTAssertEqual(lines[0].split(separator: "\t").count, 5)
    }

    func testAllowList() {
        XCTAssertTrue(AllowList.permits("10.0.0.5", rules: []))
        XCTAssertTrue(AllowList.permits(nil, rules: []))
        XCTAssertFalse(AllowList.permits(nil, rules: ["10.0.0.0/8"]))
        XCTAssertTrue(AllowList.permits("192.168.1.77", rules: ["192.168.1.0/24"]))
        XCTAssertFalse(AllowList.permits("192.168.2.77", rules: ["192.168.1.0/24"]))
        XCTAssertTrue(AllowList.permits("192.168.2.77", rules: ["192.168.1.0/24", "192.168.2.77"]))
        XCTAssertTrue(AllowList.permits("::ffff:192.168.1.9", rules: ["192.168.1.0/24"]))
        XCTAssertTrue(AllowList.permits("fe80::1234", rules: ["fe80::/10"]))
        XCTAssertFalse(AllowList.permits("2001:db8::1", rules: ["fe80::/10"]))
        XCTAssertTrue(AllowList.permits("192.168.1.129", rules: ["192.168.1.128/25"]))
        XCTAssertFalse(AllowList.permits("192.168.1.127", rules: ["192.168.1.128/25"]))
        XCTAssertTrue(AllowList.valid("192.168.1.0/24"))
        XCTAssertFalse(AllowList.valid("192.168.1.0/33"))
        XCTAssertFalse(AllowList.valid("studio.lan"))
    }

    func testPairedMacsExchangeRequestsAndEvents() async throws {
        let stores = try pairedStores()
        let server = echoServer(stores.server)
        let (a, b) = MemoryStream.pair()
        Task { await server.accept(stream: b) }
        let connection = try await LinkClient.connect(stream: a, peer: stores.serverAsPeer, store: stores.client)
        let answer = try await connection.request("hello", body: Data(" there".utf8))
        XCTAssertEqual(String(decoding: answer, as: UTF8.self), "hello there")
        await assertThrows(.remote("No.")) { try await connection.request("fail") }
        _ = try await connection.request("notify", body: Data("x".utf8))
        var iterator = connection.events.makeAsyncIterator()
        let event = await iterator.next()
        XCTAssertEqual(event?.name, "ping")
        XCTAssertEqual(server.connections.count, 1)
        connection.close()
        let log = try String(contentsOf: stores.server.directory.appendingPathComponent("audit.log"), encoding: .utf8)
        XCTAssertTrue(log.contains("\thello\tok"))
        XCTAssertTrue(log.contains("\tfail\tfailed: No."))
    }

    func testManyRequestsAtOnceStayInOrder() async throws {
        let stores = try pairedStores()
        let server = echoServer(stores.server)
        let (a, b) = MemoryStream.pair()
        Task { await server.accept(stream: b) }
        let connection = try await LinkClient.connect(stream: a, peer: stores.serverAsPeer, store: stores.client)
        try await withThrowingTaskGroup(of: Void.self) { group in
            for index in 0..<200 {
                group.addTask {
                    let answer = try await connection.request("n", body: Data("\(index)".utf8))
                    XCTAssertEqual(String(decoding: answer, as: UTF8.self), "n\(index)")
                }
            }
            try await group.waitForAll()
        }
    }

    func testUnknownMacIsRefused() async throws {
        let client = makeStore(), server = makeStore()
        let stranger = Peer(id: try server.identity().id, name: "Server", key: LinkCrypto.random(32), pairedAt: Date())
        let (a, b) = MemoryStream.pair()
        let linkServer = echoServer(server)
        Task { await linkServer.accept(stream: b) }
        await assertThrows(.notPaired) { try await LinkClient.connect(stream: a, peer: stranger, store: client) }
        XCTAssertEqual(linkServer.connections.count, 0)
    }

    func testWrongKeyIsRefused() async throws {
        let stores = try pairedStores()
        var wrong = stores.serverAsPeer
        wrong.key = LinkCrypto.random(32)
        let server = echoServer(stores.server)
        let (a, b) = MemoryStream.pair()
        Task { await server.accept(stream: b) }
        await assertThrows(.authenticationFailed) { try await LinkClient.connect(stream: a, peer: wrong, store: stores.client) }
        XCTAssertEqual(server.connections.count, 0)
    }

    func testAllowListRefusesOtherAddresses() async throws {
        let stores = try pairedStores()
        try stores.server.setSettings(LinkSettings(allow: ["192.168.1.0/24"]))
        let server = echoServer(stores.server)
        let (a, b) = MemoryStream.pair()
        b.remoteAddress = "10.9.9.9"
        Task { await server.accept(stream: b) }
        await assertThrows(.notAllowed) { try await LinkClient.connect(stream: a, peer: stores.serverAsPeer, store: stores.client) }
    }

    func testDamagedDataEndsTheConnection() async throws {
        let stores = try pairedStores()
        let server = echoServer(stores.server)
        let (a, b) = MemoryStream.pair()
        Task { await server.accept(stream: b) }
        let connection = try await LinkClient.connect(stream: a, peer: stores.serverAsPeer, store: stores.client)
        _ = try await connection.request("ok")
        a.transform = { data in
            var damaged = data
            damaged[damaged.count - 1] ^= 1
            return damaged
        }
        await assertThrows(.closed) { try await connection.request("tampered", timeout: 5) }
        XCTAssertTrue(connection.isClosed)
    }

    func testRevokingDropsTheConnection() async throws {
        let stores = try pairedStores()
        let server = echoServer(stores.server)
        try server.start(advertise: false)
        defer { server.stop() }
        for _ in 0..<50 where (server.port ?? 0) == 0 { try await Task.sleep(nanoseconds: 100_000_000) }
        let port = try XCTUnwrap(NWEndpoint.Port(rawValue: server.port ?? 0))
        let endpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: port)
        let connection = try await LinkClient.connect(to: endpoint, peer: stores.serverAsPeer, store: stores.client)
        let answer = try await connection.request("net")
        XCTAssertEqual(String(decoding: answer, as: UTF8.self), "net")
        try stores.server.revoke(id: try stores.client.identity().id)
        for _ in 0..<50 where !connection.isClosed { try await Task.sleep(nanoseconds: 100_000_000) }
        XCTAssertTrue(connection.isClosed)
        await assertThrows(.notPaired) { try await LinkClient.connect(to: endpoint, peer: stores.serverAsPeer, store: stores.client) }
    }

    /// Runs a whole pairing in memory. `typed` turns the code the server shows into what the
    /// person types; `accept` is the person's answer at the server.
    private func pair(client: TrustStore, server: TrustStore, accept: Bool = true,
                      typed: @escaping (String) -> String = { $0 }) async throws -> (Result<Peer, LinkError>, Result<Peer, LinkError>) {
        let linkServer = echoServer(server)
        let shown = AsyncStream<String>.makeStream()
        let finished = AsyncStream<Result<Peer, LinkError>>.makeStream()
        linkServer.openPairing(PairingWindow(duration: 30, maxAttempts: 1, present: { shown.continuation.yield($0.code) },
                                             confirm: { _ in accept }, finished: { finished.continuation.yield($0) }))
        let (a, b) = MemoryStream.pair()
        Task { await linkServer.accept(stream: b) }
        let attempt = try await LinkClient.beginPairing(stream: a, store: client)
        var codes = shown.stream.makeAsyncIterator()
        let shownCode = await codes.next()
        let code = try XCTUnwrap(shownCode)
        var clientResult: Result<Peer, LinkError>
        do { clientResult = .success(try await attempt.submit(code: typed(code))) }
        catch { clientResult = .failure(error as? LinkError ?? .closed) }
        if case .failure(.wrongCode) = clientResult {
            for _ in 0..<2 {
                do { clientResult = .success(try await attempt.submit(code: typed(code))) }
                catch { clientResult = .failure(error as? LinkError ?? .closed) }
            }
        }
        var results = finished.stream.makeAsyncIterator()
        let reported = await results.next()
        let serverResult = try XCTUnwrap(reported)
        return (clientResult, serverResult)
    }

    func testPairingThenConnecting() async throws {
        let client = makeStore(), server = makeStore()
        let (clientResult, serverResult) = try await pair(client: client, server: server) { RemoteCommand.spaced($0) }
        let serverPeer = try clientResult.get()
        let clientPeer = try serverResult.get()
        XCTAssertEqual(serverPeer.id, try server.identity().id)
        XCTAssertEqual(clientPeer.id, try client.identity().id)
        XCTAssertEqual(serverPeer.key, clientPeer.key)
        XCTAssertEqual(serverPeer.key.count, 32)
        XCTAssertEqual(client.peers().count, 1)
        XCTAssertEqual(server.peers().count, 1)

        let linkServer = echoServer(server)
        let (a, b) = MemoryStream.pair()
        Task { await linkServer.accept(stream: b) }
        let connection = try await LinkClient.connect(stream: a, peer: serverPeer, store: client)
        let answer = try await connection.request("paired")
        XCTAssertEqual(String(decoding: answer, as: UTF8.self), "paired")
    }

    func testWrongCodeThreeTimesPairsNothing() async throws {
        let client = makeStore(), server = makeStore()
        let (clientResult, serverResult) = try await pair(client: client, server: server) { _ in "00000000x" }
        XCTAssertEqual(clientResult, .failure(.pairingRejected))
        XCTAssertEqual(serverResult, .failure(.pairingRejected))
        XCTAssertEqual(client.peers(), [])
        XCTAssertEqual(server.peers(), [])
    }

    func testDecliningAtTheServerPairsNothing() async throws {
        let client = makeStore(), server = makeStore()
        let (clientResult, serverResult) = try await pair(client: client, server: server, accept: false)
        XCTAssertEqual(clientResult, .failure(.pairingRejected))
        XCTAssertEqual(serverResult, .failure(.pairingRejected))
        XCTAssertEqual(client.peers(), [])
        XCTAssertEqual(server.peers(), [])
    }

    func testPairingIsRefusedWhenNotOpen() async throws {
        let client = makeStore(), server = makeStore()
        let linkServer = echoServer(server)
        let (a, b) = MemoryStream.pair()
        Task { await linkServer.accept(stream: b) }
        await assertThrows(.notPairing) { try await LinkClient.beginPairing(stream: a, store: client) }
    }

    /// Someone relaying both halves of a pairing ends up with a different code on each side.
    func testRelayedPairingShowsDifferentCodes() async throws {
        let client = makeStore(), server = makeStore(), middle = makeStore()
        // Middle poses as a server to the client…
        let fakeServer = echoServer(middle)
        let shownToMiddle = AsyncStream<String>.makeStream()
        fakeServer.openPairing(PairingWindow(duration: 30, present: { shownToMiddle.continuation.yield($0.code) },
                                             confirm: { _ in true }, finished: { _ in }))
        let (a, b) = MemoryStream.pair()
        Task { await fakeServer.accept(stream: b) }
        let clientAttempt = try await LinkClient.beginPairing(stream: a, store: client)
        // …and as a client to the real server.
        let realServer = echoServer(server)
        let shownByServer = AsyncStream<String>.makeStream()
        realServer.openPairing(PairingWindow(duration: 30, present: { shownByServer.continuation.yield($0.code) },
                                             confirm: { _ in false }, finished: { _ in }))
        let (c, d) = MemoryStream.pair()
        Task { await realServer.accept(stream: d) }
        let middleAttempt = try await LinkClient.beginPairing(stream: c, store: middle)
        var serverCodes = shownByServer.stream.makeAsyncIterator()
        let shownCode = await serverCodes.next()
        let codeOnServer = try XCTUnwrap(shownCode)
        // The person types what the real server shows into the client. It does not match.
        await assertThrows(.wrongCode) { try await clientAttempt.submit(code: codeOnServer) }
        XCTAssertEqual(client.peers(), [])
        clientAttempt.cancel()
        middleAttempt.cancel()
    }

    func testStoresSharingAFolderDoNotLoseEachOthersChanges() throws {
        // Separate stores stand in for separate apps: only the file lock is shared.
        let first = makeStore()
        let stores = (0..<4).map { _ in TrustStore(directory: first.directory) }
        DispatchQueue.concurrentPerform(iterations: 40) { index in
            try? stores[index % 4].add(Peer(id: "peer-\(index)", name: "Mac", key: LinkCrypto.random(32), pairedAt: Date()))
        }
        XCTAssertEqual(first.peers().count, 40)
        DispatchQueue.concurrentPerform(iterations: 40) { index in
            if index % 2 == 0 { _ = try? stores[index % 4].revoke(id: "peer-\(index)") }
        }
        XCTAssertEqual(Set(first.peers().map(\.id)), Set((0..<40).filter { $0 % 2 == 1 }.map { "peer-\($0)" }))
        XCTAssertEqual(Set(stores.map { try? $0.identity().id }).count, 1)
    }

    func testAnAttemptThatOutlastsTheWindowReportsTheTimeout() async throws {
        let reported = expectation(description: "finished")
        var result: Result<Peer, LinkError>?
        let window = PairingWindow(duration: 0.05, present: { _ in }, confirm: { _ in true }, finished: {
            result = $0
            reported.fulfill()
        })
        XCTAssertTrue(window.begin())
        try await Task.sleep(nanoseconds: 100_000_000)
        window.expire()             // stands back: the attempt is still running
        XCTAssertNil(result)
        window.end(.failure(.closed))
        await fulfillment(of: [reported], timeout: 2)
        guard case .failure(.timeout)? = result else { return XCTFail("Expected a timeout, got \(String(describing: result))") }
    }

    func testCancellingAWindowEndsItsAttempt() async {
        var shown = 0, asked = 0, finished = 0, closed = 0
        let window = PairingWindow(present: { _ in shown += 1 }, confirm: { _ in asked += 1; return true }, finished: { _ in finished += 1 })
        XCTAssertTrue(window.begin())
        window.attach { closed += 1 }
        window.cancel()
        let request = PairingRequest(peerID: "id", peerName: "Mac", code: "12345678")
        window.show(request)
        let agreed = await window.ask(request)
        window.end(.failure(.closed))
        XCTAssertFalse(agreed)
        XCTAssertFalse(window.isOpen)
        XCTAssertFalse(window.begin())
        XCTAssertEqual([shown, asked, finished, closed], [0, 0, 0, 1])
    }

    func testCodeFormatting() {
        XCTAssertEqual(RemoteCommand.spaced("01234567"), "0123 4567")
        XCTAssertEqual(LinkCrypto.cleanName("  Studio\u{1b}[31m\n "), "Studio[31m")
        XCTAssertEqual(LinkCrypto.cleanName(""), "Unnamed Mac")
        XCTAssertFalse(LinkCrypto.validID("a/b"))
    }
}
