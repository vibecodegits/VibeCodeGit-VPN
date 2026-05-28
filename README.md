# VibeCodeGit VPN 2.0

Credits first: [XTLS/Xray-core](https://github.com/XTLS/Xray-core), [dima-u/SwiftyXrayKit](https://github.com/dima-u/SwiftyXrayKit), [dima-u/SwiftyXrayCore](https://github.com/dima-u/SwiftyXrayCore), [Kianmhz/GooseRelayVPN](https://github.com/Kianmhz/GooseRelayVPN), [masterking32/MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN), [patterniha/dnstt](https://github.com/patterniha/dnstt), [patterniha/slipstream](https://github.com/patterniha/slipstream), [shirokhorshid/psiphon-tunnel-core](https://github.com/shirokhorshid/psiphon-tunnel-core), [shirokhorshid/shirokhorshid-android](https://github.com/shirokhorshid/shirokhorshid-android), [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui), [shayanb/MoaV](https://github.com/shayanb/MoaV), [hiddify/Hiddify-Manager](https://github.com/hiddify/Hiddify-Manager), [SagerNet/sing-box](https://github.com/SagerNet/sing-box), [cloudflare/cloudflared](https://github.com/cloudflare/cloudflared), Cloudflare Workers, Google Apps Script, and Apple NetworkExtension/SwiftUI. This project exists because those upstream builders made the hard parts visible and reusable. Applause to them first.

VibeCodeGit VPN 2.0 is an iOS PacketTunnel VPN app and relay lab. It shows how a native SwiftUI app can route device traffic through Xray/tun2socks, Goose-style encrypted relay batches, Google Apps Script or Cloudflare Worker forwarders, and planned DNS/fronting rescue transports.

This public repo is sanitized. It does not include private deployment IDs, UUIDs, auth tokens, tunnel keys, live relay domains, generated configs, Apple account material, or TestFlight archives.

## What It Does

- Starts a real iOS `NETunnelProviderManager` profile and PacketTunnel extension.
- Supports Xray Core mode with share links or raw Xray JSON.
- Supports a Google Script Relay mode that sends encrypted Goose batches through an Apps Script or Worker/VPS chain.
- Includes UI and model surfaces for DNS tunnels, MITM/domain-fronting, and Psiphon/Shir-o-Khorshid fronting experiments.
- Includes relay templates for Apps Script and Cloudflare Worker.
- Includes a Rust relay-core prototype and PacketTunnel template for future native transports.

## Learn The Design

- [Knowledge Base](docs/KNOWLEDGE_BASE.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Codebase Map](docs/CODEBASE.md)
- [Credits](docs/CREDITS.md)
- [Security And Redaction](SECURITY.md)

## Build

Open `VibeCodeGits VPN 2.0.xcodeproj` in Xcode, set your own Apple team, bundle identifiers, and Network Extension entitlement, then provide your own Xray config or relay values.

Command-line compile without signing:

```bash
xcodebuild -project "VibeCodeGits VPN 2.0.xcodeproj" \
  -scheme "VibeCodeGits VPN 2.0" \
  -configuration Debug \
  -destination "generic/platform=iOS" \
  CODE_SIGNING_ALLOWED=NO \
  build
```

Verified on the sanitized public tree with Xcode command-line build for generic iOS device and `cargo test --manifest-path RustCore/Cargo.toml`.

## Configure

Use environment variables or the app UI to provide your own:

- Apps Script deployment ID or `/exec` URL
- Worker auth value
- 64-character tunnel key
- Xray share link or JSON config
- DNS tunnel domain and keys
- Psiphon config and embedded server entries

Do not commit real values. The checked-in defaults are placeholders on purpose.

## License

The VibeCodeGit app code in this repository is published under the MIT License. Third-party projects and bundled/derived components keep their own upstream licenses.
