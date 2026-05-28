# Architecture

```mermaid
flowchart TD
  Apps["iOS user apps"] --> PacketFlow["NEPacketTunnelFlow"]
  UI["SwiftUI app"] --> Model["RelayAppModel"]
  Model --> Profile["RelayProfile"]
  Model --> Controller["TunnelController"]
  Controller --> Manager["NETunnelProviderManager"]
  Manager --> Provider["PacketTunnelProvider"]
  Provider --> Settings["Network settings and routes"]
  PacketFlow --> Provider

  Provider --> XrayMode["Vibe / Xray Core"]
  XrayMode --> Swifty["SwiftyXrayKit + SwiftyXrayCore"]
  Swifty --> Xray["Xray config or share link"]

  Provider --> ScriptMode["Google Script Relay"]
  ScriptMode --> DirectGoose["DirectGoosePacketTunnel"]
  DirectGoose --> Tun2socks["tun2socks"]
  Tun2socks --> GooseSOCKS["Local Goose SOCKS"]
  GooseSOCKS --> Carrier["Goose encrypted carrier"]
  Carrier --> AppsScript["Apps Script forwarder"]
  AppsScript --> Worker["Cloudflare Worker or direct worker"]
  Worker --> Exit["Controlled egress"]

  Provider --> DNSMode["DNS tunnel mode"]
  DNSMode --> XDNS["MoaV XDNS via Xray"]
  DNSMode --> DNSBacklog["MasterDNS / DNSTT / Slipstream native backlog"]

  Provider --> Fronting["Psiphon/fronting and MITM modes"]
  Fronting --> Discovery["Candidate discovery and future native engines"]
```

## Runtime Boundaries

- The app owns UI, profile editing, validation, stage tests, and NetworkExtension manager lifecycle.
- The PacketTunnel owns network settings, packet flow, per-mode runtime startup, metrics, and cleanup.
- Relay forwarders carry encrypted payloads. They should not know plaintext targets or tunnel keys.
- Backends and panels are operator-owned infrastructure and are configured outside the public repo.

## Failure Boundaries

- App validation catches missing placeholder values before install/start.
- PacketTunnel logs provider startup and per-mode failures.
- Goose self-tests distinguish direct relay failure from local SOCKS failure.
- DNS and IPv6/UDP behavior are explicit because unsupported packets can make the tunnel look connected while traffic fails.
