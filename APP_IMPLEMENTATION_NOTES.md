# VibeCodeGit VPN 2.0 Implementation Notes

This repository is the public, sanitized codebase for the iOS VPN app and its relay support templates. Runtime deployments, private keys, Apps Script deployment IDs, Worker auth values, tunnel keys, UUIDs, account IDs, and generated configs are intentionally not included.

## Current Architecture

1. `VibeCodeGits VPN 2.0/` - SwiftUI app, profile editor, stage tests, health checks, and `NETunnelProviderManager` start/stop control.
2. `PacketTunnel/` - iOS Packet Tunnel extension.
3. `SwiftyXrayKit` / `SwiftyXrayCore` - Xray core plus tun2socks bridge running inside the Packet Tunnel extension.
4. `RelayScripts/` and `CloudflareWorker/` - Google Apps Script and Cloudflare Worker forwarding templates.
5. `Provisioning/` - helper scripts for 3x-ui/VPS setup. Run them with environment variables, never hard-coded secrets.
6. `RustCore/` and `PacketTunnelTemplate/` - retained relay-core prototype pieces for future native transport work.

## Working Modes

The app starts a real `NETunnelProviderManager` configuration and launches the embedded `PacketTunnel` extension.

`Vibe / Xray Core` mode accepts either:

- an Xray share link, such as VLESS, VMess, Trojan, Reality, Shadowsocks, or SOCKS
- a raw Xray JSON client config

`Google Script Relay` mode is designed around this flow:

```text
iOS PacketFlow -> tun2socks -> local Goose SOCKS -> Apps Script or Worker HTTPS endpoint -> VPS Goose relay -> controlled egress
```

The phone encrypts Goose batches locally. Apps Script and the optional Worker forward opaque payloads and should not hold tunnel keys or see plaintext target hosts.

## DNS Transport Plan

The UI exposes these DNS transport families:

- `MoaV XDNS` - uses the Xray path with a supplied JSON config.
- `MasterDNS` - intended rescue transport with resolver balancing and lossy-link tuning.
- `DNSTT` - compatibility baseline using DNS queries/responses as the carrier.
- `Slipstream` - performance experiment using QUIC-style streams over DNS.

MasterDNS, DNSTT, and Slipstream need PacketTunnel-safe native engines before they should be treated as shipping transports.

## CDN/SNI Discovery Plan

CDN/SNI discovery belongs in a low-volume candidate feed, not in a loud connect button. Candidate records should track provider, IP, SNI, latency, last success, last failure, and cooldown state. Do not publish raw scan results.

## 3x-ui Helper

`Provisioning/3xui-add-mixed-inbound.mjs` can create a `mixed` inbound and emit an Xray client config. Provide all values through environment variables:

```bash
XUI_BASE_URL="https://your-panel.example.com" \
XUI_USERNAME="admin" \
XUI_PASSWORD="..." \
XUI_PUBLIC_HOST="your-vps.example.com" \
XUI_INBOUND_PORT="24321" \
XUI_SOCKS_USER="vcg-test" \
XUI_SOCKS_PASS="..." \
./Provisioning/3xui-add-mixed-inbound.mjs
```

For public VPS use, VLESS/Reality or Trojan is usually a better default than a public SOCKS/mixed inbound.

## Verification

Simulator build:

```bash
xcodebuild -project "VibeCodeGits VPN 2.0.xcodeproj" \
  -scheme "VibeCodeGits VPN 2.0" \
  -configuration Debug \
  -destination "generic/platform=iOS Simulator" \
  build
```

Device-architecture compile without signing:

```bash
xcodebuild -project "VibeCodeGits VPN 2.0.xcodeproj" \
  -scheme "VibeCodeGits VPN 2.0" \
  -configuration Debug \
  -destination "generic/platform=iOS" \
  CODE_SIGNING_ALLOWED=NO \
  build
```

Real iPhone use requires Apple provisioning with the `packet-tunnel-provider` Network Extension entitlement.
