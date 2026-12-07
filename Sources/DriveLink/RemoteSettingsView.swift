import SwiftUI

/// The settings every app shows for remote management: the switch, pairing in both directions,
/// and the list of other Macs.
public struct RemoteSettingsView: View {
    @ObservedObject private var hosting: RemoteHosting
    @ObservedObject private var machines: RemoteMachines
    private let appName: String
    @State private var pairingWith: RemoteMachine?

    public init(appName: String, hosting: RemoteHosting, machines: RemoteMachines) {
        self.appName = appName
        self.hosting = hosting
        self.machines = machines
    }

    public var body: some View {
        Form {
            Section("This Mac") {
                Toggle("Allow paired Macs to manage \(appName) on this Mac", isOn: $hosting.enabled)
                if let error = hosting.error { Text(error).foregroundStyle(.red) }
                if hosting.enabled {
                    if !hosting.connected.isEmpty {
                        Text("Connected: \(hosting.connected.joined(separator: ", "))").foregroundStyle(.secondary)
                    }
                    hostPairing
                }
            }
            Section("Other Macs") {
                if machines.machines.isEmpty {
                    Text("No other Macs found. \(appName) must be open there with remote management allowed.")
                        .foregroundStyle(.secondary)
                }
                ForEach(machines.machines) { machine in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(machine.name)
                            Text(Self.describe(machine)).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if machine.acceptingPairing, machine.state != .versionMismatch {
                            Button(machine.paired ? "Pair Again…" : "Pair…") { pairingWith = machine }
                        }
                        if machine.paired {
                            Button("Forget") { try? machines.revoke(machine.id) }
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .sheet(item: $pairingWith) { machine in
            PairingSheet(machine: machine, machines: machines) { pairingWith = nil }
        }
    }

    @ViewBuilder
    private var hostPairing: some View {
        switch hosting.pairing {
        case .idle:
            Button("Pair a Mac…") { hosting.beginPairing() }
        case .waiting:
            Text("Waiting. On the other Mac, open \(appName)'s remote settings and click Pair next to this Mac.")
            Button("Cancel") { hosting.cancelPairing() }
        case .showing(let request):
            Text("Type this code on \(request.peerName):")
            Text(RemoteCommand.spaced(request.code)).font(.system(.largeTitle, design: .monospaced)).textSelection(.enabled)
            Button("Cancel") { hosting.cancelPairing() }
        case .confirming(let request):
            Text("\(request.peerName) reports that the code matched.")
            Text("Finish only if \(request.peerName) itself shows \"Code matches\". If it shows anything else, cancel.")
                .font(.caption).foregroundStyle(.secondary)
            HStack {
                Button("Finish Pairing") { hosting.respond(true) }
                Button("Cancel") { hosting.respond(false) }
            }
        case .paired(let name):
            Text("Paired with \(name).")
            Button("Pair Another Mac…") { hosting.beginPairing() }
        case .failed(let message):
            Text(message).foregroundStyle(.secondary)
            Button("Try Again") { hosting.beginPairing() }
        }
    }

    static func describe(_ machine: RemoteMachine) -> String {
        switch machine.state {
        case .available: "Paired and available"
        case .needsPairing: machine.acceptingPairing ? "Ready to pair" : "Not paired. Start pairing on that Mac first."
        case .appNotRunning: "Paired. The app is not open there, or remote management is off."
        case .offline: "Paired. Not on the network."
        case .versionMismatch: "Runs a different version. Update both Macs."
        }
    }
}

private struct PairingSheet: View {
    let machine: RemoteMachine
    let machines: RemoteMachines
    let close: () -> Void
    @State private var attempt: PairingAttempt?
    @State private var code = ""
    @State private var message = "Connecting…"
    @State private var stage = Stage.connecting
    @State private var reconnect = 0
    @FocusState private var pinFocused: Bool

    enum Stage { case connecting, typing, checking, waiting, done, failed }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Pair with \(machine.name)").font(.title3.bold())
            Text(message).fixedSize(horizontal: false, vertical: true)
            if stage == .typing {
                TextField("8-digit code", text: $code)
                    .font(.system(.title2, design: .monospaced))
                    .focused($pinFocused)
                    .onAppear { pinFocused = true }
                    .onChange(of: code) { _, value in
                        let digits = String(value.filter { $0.isASCII && $0.isNumber }.prefix(8))
                        if code != digits { code = digits }
                    }
                    .onSubmit(submit)
            }
            HStack {
                Spacer()
                Button(stage == .done ? "Done" : "Cancel") {
                    if stage != .done { attempt?.cancel() }
                    close()
                }
                if stage == .typing {
                    Button("Pair", action: submit)
                        .keyboardShortcut(.defaultAction)
                        .disabled(code.count != 8)
                }
                if stage == .failed {
                    Button("Try Again") { reconnect += 1 }.keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(22)
        .frame(width: 400)
        .task(id: reconnect) {
            stage = .connecting
            message = "Connecting…"
            code = ""
            do {
                let next = try await machines.beginPairing(with: machine.id)
                guard !Task.isCancelled else { next.cancel(); return }
                attempt = next
                message = "\(machine.name) now shows a code. Type it here."
                stage = .typing
            } catch {
                message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                stage = .failed
            }
        }
        .onDisappear { attempt?.cancel() }
    }

    private func submit() {
        guard let attempt, stage == .typing, code.count == 8 else { return }
        stage = .checking
        if attempt.matches(code) {
            stage = .waiting
            message = "Code matches. Now confirm on \(machine.name) to finish."
        }
        let typed = code
        Task { @MainActor in
            do {
                let peer = try await attempt.submit(code: typed)
                machines.refresh()
                message = "Paired with \(peer.name)."
                stage = .done
            } catch LinkError.wrongCode {
                message = "That code does not match what \(machine.name) shows. Check it and try again."
                code = ""
                stage = .typing
            } catch {
                message = "Pairing ended. Start pairing on the other Mac, then try again."
                stage = .failed
            }
        }
    }
}
