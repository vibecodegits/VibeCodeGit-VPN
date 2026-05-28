# Packet tunnel template

These files are intentionally outside the current SwiftUI app target.

Use them after adding a real Packet Tunnel Provider target in Xcode. Keeping them outside the app target avoids accidental compile/link work before the Network Extension entitlement and Rust XCFramework are ready.

Expected shared files:

- `RelayProfile.swift`
- `AppGroupStore.swift` if you add app-group persistence
- `RelayCore.xcframework` built from `RustCore`

The template currently shows the packet-flow shape:

1. read packets from `packetFlow`
2. seal each packet through Rust FFI
3. send sealed payload to Apps Script/Worker/VPS relay
4. open returned payload through Rust FFI
5. write packets back into `packetFlow`

The production version should batch packets and use long polling instead of one HTTP request per packet.
