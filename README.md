# DriveLink

[![Build](https://github.com/JoeMatt/drivelink/actions/workflows/build.yml/badge.svg)](https://github.com/JoeMatt/drivelink/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/JoeMatt/drivelink)](https://github.com/JoeMatt/drivelink/releases/latest)
[![License](https://img.shields.io/github/license/JoeMatt/drivelink)](LICENSE)
[![Discussions](https://img.shields.io/badge/GitHub-Discussions-57606a?logo=github)](https://github.com/JoeMatt/drivelink/discussions)

A small Swift package that lets Mac apps manage each other across the local network. It is
shared by [DroboDriverKit](https://github.com/JoeMatt/drobo-driverkit),
[USBSmart](https://github.com/JoeMatt/usbsmart) and [DriveManager](https://github.com/JoeMatt/drivemanager).

It does four things:

- **Discovery.** A serving app advertises `_drivelink._tcp` with Bonjour. Other Macs list it.
- **Pairing.** Two Macs pair once. The Mac being managed shows an 8-digit code, you type it on
  the other Mac, then confirm on the first. They keep a shared 32-byte key.
- **An encrypted channel.** Every connection does a fresh key exchange bound to the pair's key
  (X25519, HKDF-SHA256, ChaCha20-Poly1305). A Mac that is not paired gets nothing.
- **Requests and events.** JSON requests with answers, and events for live updates.

Pairings live in `~/Library/Application Support/DriveLink/`, readable only by you, so one
pairing covers every app that uses the package.

## Use

Add it by version. Releases are tagged `vX.Y.Z`; while the version is 0.x, a change that breaks
the API raises the minor number, so depend on one minor line:

```swift
.package(url: "https://github.com/JoeMatt/drivelink", .upToNextMinor(from: "0.1.0")),
```

Serving:

```swift
let server = LinkServer(app: "usbsmart") { method, body, connection in
    switch method {
    case "scan": return try LinkBody.encode(currentScan())
    default: throw LinkError.remote("Unknown request.")
    }
}
try server.start()
```

Managing:

```swift
let machines = RemoteMachines(app: "usbsmart")   // an ObservableObject for the UI
machines.start()
let connection = try await machines.connection(to: machine.id)
let scan: Scan = try await connection.request("scan", LinkEmpty())
```

Apps get the switch, the pairing flow and the list of other Macs from `RemoteHosting` and
`RemoteSettingsView`.

Command-line tools forward `remote …` to `RemoteCommand.main`, which gives them
`remote pair`, `remote list`, `remote revoke` and `remote allow`.

## Security notes

- Serving is the app's choice; this package never listens until `LinkServer.start()`.
- The pairing code is compared by a person, and both Macs commit to their part of the exchange
  before seeing the other's, so someone relaying a pairing produces two different codes.
- The accepting Mac needs a person to confirm, because only the other Mac can check the code.
- `remote allow add 192.168.1.0/24` narrows which addresses may connect. It is an extra, not
  a replacement for pairing.
- Remote actions are logged to `audit.log` in the same folder.

The protocol is this project's own, built from CryptoKit primitives. It has tests but has not
had an outside review.

## Build

    swift test
