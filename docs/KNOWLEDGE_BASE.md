# VibeCodeGit VPN 2.0 Knowledge Base

## Purpose

VibeCodeGit VPN 2.0 is a teaching and experimentation codebase for iOS censorship-circumvention clients. It turns transport experiments into a real native VPN surface: a SwiftUI app, `NETunnelProviderManager`, a PacketTunnel extension, transport profiles, stage tests, relay templates, and backend helper scripts.

## Main Lesson

The useful product boundary is not "one working config." It is:

```text
User apps -> iOS PacketTunnel -> local core or SOCKS bridge -> collateral carrier -> controlled egress
```

That lets the app rotate transports while keeping one user experience, one lifecycle model, and one set of safety rules.

## Transport Families

| Family | Current role |
| --- | --- |
| Vibe / Xray Core | Live native PacketTunnel path using SwiftyXrayKit, Xray, and tun2socks. |
| Google Script Relay | Live relay lane using local Goose SOCKS, encrypted batches, Apps Script or Worker forwarding, and a controlled exit. |
| DNS Tunnel | UI/config and prototype surface for MoaV XDNS, MasterDNS, DNSTT, and Slipstream. |
| Pure MITM / Domain Fronting | Separated product mode; native PacketTunnel engine not linked in this public build. |
| Psiphon / Shir-o-Khorshid Fronting | Config and discovery surface; native PacketTunnel core is disabled until it is small and stable enough for iOS. |

## What To Study

- How `TunnelController` installs and starts a real Network Extension VPN profile.
- How `ProviderProfile` forms the boundary between app settings and PacketTunnel runtime.
- How `PacketTunnelProvider` applies full-device routes, DNS settings, bypass routes, and selected transport startup.
- How `GooseRelay.swift` bridges packets to a local SOCKS listener, encrypts frames, forwards batches, and reports metrics.
- How Apps Script and Cloudflare Worker templates forward opaque payloads without holding tunnel keys.

## What Is Not Included

- Private Apps Script deployment IDs.
- Worker auth tokens.
- Tunnel keys.
- VLESS/Reality UUIDs.
- Live relay domains.
- Generated config files.
- Apple provisioning material.
- TestFlight archives.
- Raw scanner output.

## Product Lessons

- A selected tab must not silently equal the active route.
- DNS is a first-order design problem; a connected tunnel can still be unusable when DNS blocks.
- Apps Script should be a carrier for encrypted batches, not the trusted VPN endpoint.
- Logs must be capped and redacted.
- Setup should expose only the values users can safely supply.
