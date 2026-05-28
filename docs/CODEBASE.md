# Codebase Map

| Area | Files | Role |
| --- | --- | --- |
| App entry and UI | `VibeCodeGits_VPN_2_0App.swift`, `ContentView.swift` | SwiftUI shell, transport tabs, setup panels, status, and diagnostics. |
| App state | `RelayProfile.swift`, `RelayAppModel.swift` | User-facing profile model, transport selection, stage tests, metrics, health checks, and normalization. |
| VPN lifecycle | `TunnelController.swift` | NetworkExtension manager loading, validation, install/start/stop/reset, provider messages, and timeouts. |
| Provider boundary | `PacketTunnel/ProviderProfile.swift` | Converts app profile fields into PacketTunnel-readable configuration. |
| PacketTunnel router | `PacketTunnel/PacketTunnelProvider.swift` | Applies routes/DNS, starts selected mode, handles provider messages, reports metrics, and stops tunnels. |
| Apps Script / Goose path | `PacketTunnel/GooseRelay.swift` | Local SOCKS server, tun2socks bridge, fake DNS mapping, Goose frame crypto, carrier workers, self-tests, and metrics. |
| DNS path | `PacketTunnel/DNSRelay.swift`, `PacketTunnel/DNSRelayNative.swift`, `MasterDNSBackupClient.swift` | DNS transport stubs and native bridge experiments. |
| Psiphon path | `PacketTunnel/PsiphonRelay.swift`, `PacketTunnel/Experimental/` | Shipping stub plus disabled native experiment. |
| Relay templates | `RelayScripts/`, `CloudflareWorker/src/worker.js` | Apps Script and Cloudflare Worker forwarding templates. |
| Provisioning helper | `Provisioning/3xui-add-mixed-inbound.mjs` | Creates a 3x-ui mixed inbound when supplied env credentials. |
| Rust prototype | `RustCore/`, `PacketTunnelTemplate/` | Relay-core FFI prototype and packet-flow template. |
| Third-party static libs | `ThirdParty/` | Local generated experiment libraries for DNS/Psiphon work. Verify upstream licenses before redistributing derivative builds. |

## Important Files

- `APP_IMPLEMENTATION_NOTES.md` - practical project notes and build commands.
- `.env.example` - placeholder environment values for Worker deployment.
- `SECURITY.md` - redaction policy for contributors.
- `docs/CREDITS.md` - upstream project credits.
