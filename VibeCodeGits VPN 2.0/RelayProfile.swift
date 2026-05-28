import Foundation

enum RelayMode: String, CaseIterable, Identifiable, Codable {
    case xrayCore
    case googleScriptRelay
    case dnsTunnel
    case mitmFronting
    case psiphonFronting

    var id: String { rawValue }

    var title: String {
        switch self {
        case .xrayCore:
            "Vibe"
        case .googleScriptRelay:
            "Apps Script"
        case .dnsTunnel:
            "DNS"
        case .mitmFronting:
            "Pure MITM"
        case .psiphonFronting:
            "Psiphon Fronting"
        }
    }

    var summary: String {
        switch self {
        case .xrayCore:
            "Packet tunnel through the local core and your 3x-ui backend."
        case .googleScriptRelay:
            "iPhone -> Goose -> Apps Script -> VPS Worker -> Goose Server -> Internet."
        case .dnsTunnel:
            "Packet tunnel through a DNS transport profile."
        case .mitmFronting:
            "Packet tunnel through the MITM/domain-fronting transport."
        case .psiphonFronting:
            "Packet tunnel through Psiphon/Shirokhorshid fronted meek."
        }
    }
}

enum TransportTab: String, CaseIterable, Identifiable {
    case vibeCore
    case sniIPScan
    case appsScript
    case mitm
    case dns
    case shirokhorshid

    var id: String { rawValue }

    static let transportCases: [TransportTab] = [
        .vibeCore,
        .appsScript,
        .dns,
        .mitm,
        .shirokhorshid
    ]

    var title: String {
        switch self {
        case .vibeCore:
            "Vibe Transport"
        case .sniIPScan:
            "Discovery"
        case .appsScript:
            "Apps Script"
        case .mitm:
            "Pure MITM"
        case .dns:
            "DNS"
        case .shirokhorshid:
            "Shirokhorshid Fronting"
        }
    }

    var shortTitle: String {
        switch self {
        case .vibeCore:
            "Vibe"
        case .sniIPScan:
            "Scan"
        case .appsScript:
            "Script"
        case .mitm:
            "MITM"
        case .dns:
            "DNS"
        case .shirokhorshid:
            "Front"
        }
    }

    var icon: String {
        switch self {
        case .vibeCore:
            "cpu"
        case .sniIPScan:
            "scope"
        case .appsScript:
            "curlybraces"
        case .mitm:
            "lock.slash"
        case .dns:
            "dot.radiowaves.left.and.right"
        case .shirokhorshid:
            "globe"
        }
    }

    var isConnectable: Bool {
        switch self {
        case .vibeCore, .appsScript, .dns, .mitm, .shirokhorshid:
            true
        case .sniIPScan:
            false
        }
    }

    var statusTitle: String {
        switch self {
        case .vibeCore:
            "Live"
        case .sniIPScan:
            "Tooling"
        case .appsScript:
            "Live"
        case .mitm:
            "Native"
        case .shirokhorshid:
            "Fronting"
        case .dns:
            "DNS"
        }
    }

    var statusColor: ColorProxy {
        switch self {
        case .appsScript:
            .green
        case .vibeCore, .sniIPScan:
            .blue
        case .mitm, .shirokhorshid:
            .blue
        case .dns:
            .blue
        }
    }

    var supportsCDNDiscovery: Bool {
        switch self {
        case .vibeCore, .shirokhorshid:
            true
        case .appsScript, .dns, .mitm, .sniIPScan:
            false
        }
    }
}

enum CoreConfigSource: String, CaseIterable, Identifiable, Codable {
    case shareLink
    case jsonConfig
    case moavJSON

    var id: String { rawValue }

    static let vibeCoreCases: [CoreConfigSource] = [.shareLink, .jsonConfig]

    var title: String {
        switch self {
        case .shareLink:
            "Config Link"
        case .jsonConfig:
            "JSON Config"
        case .moavJSON:
            "MoaV JSON"
        }
    }

    var usesJSON: Bool {
        switch self {
        case .shareLink:
            false
        case .jsonConfig, .moavJSON:
            true
        }
    }
}

enum ScanProvider: String, CaseIterable, Identifiable, Codable {
    case cloudflare
    case akamai
    case google
    case fastly
    case netlify
    case azure
    case cloudFront
    case bunny
    case vercel
    case github

    var id: String { rawValue }

    var title: String {
        switch self {
        case .cloudflare:
            "Cloudflare"
        case .akamai:
            "Akamai"
        case .google:
            "Google"
        case .fastly:
            "Fastly"
        case .netlify:
            "Netlify"
        case .azure:
            "Azure"
        case .cloudFront:
            "CloudFront"
        case .bunny:
            "Bunny"
        case .vercel:
            "Vercel"
        case .github:
            "GitHub"
        }
    }

    var defaultIPRange: String {
        switch self {
        case .cloudflare:
            [
                "104.16.0.0/12",
                "172.64.0.0/13",
                "188.114.96.0/20",
                "162.159.0.0/16",
                "141.101.64.0/18",
                "108.162.192.0/18",
                "198.41.128.0/17",
                "190.93.240.0/20"
            ].joined(separator: "\n")
        case .akamai:
            [
                "23.32.0.0/11",
                "23.64.0.0/14",
                "23.192.0.0/11",
                "72.246.0.0/15",
                "88.221.0.0/16",
                "92.122.0.0/15",
                "104.64.0.0/10"
            ].joined(separator: "\n")
        case .google:
            [
                "142.250.0.0/15",
                "172.217.0.0/16",
                "172.253.0.0/16",
                "216.58.192.0/19",
                "64.233.160.0/19",
                "74.125.0.0/16",
                "108.177.0.0/17"
            ].joined(separator: "\n")
        case .fastly:
            [
                "151.101.0.0/16",
                "146.75.0.0/16",
                "199.232.0.0/16",
                "23.235.32.0/20",
                "43.249.72.0/22",
                "103.244.50.0/24"
            ].joined(separator: "\n")
        case .netlify:
            [
                "75.2.60.5/32",
                "99.83.190.102/32",
                "18.213.222.111/32",
                "35.169.59.174/32",
                "44.217.161.11/32"
            ].joined(separator: "\n")
        case .azure:
            [
                "13.107.246.0/24",
                "13.107.213.0/24",
                "20.190.128.0/18",
                "40.126.0.0/18",
                "52.112.0.0/14"
            ].joined(separator: "\n")
        case .cloudFront:
            [
                "13.32.0.0/15",
                "13.224.0.0/14",
                "18.64.0.0/14",
                "18.160.0.0/15",
                "52.84.0.0/15",
                "54.230.0.0/16",
                "99.84.0.0/16"
            ].joined(separator: "\n")
        case .bunny:
            [
                "89.187.160.0/19",
                "185.93.1.0/24",
                "143.244.50.0/24",
                "5.181.134.0/24"
            ].joined(separator: "\n")
        case .vercel:
            [
                "76.76.21.0/24",
                "76.76.21.21/32",
                "76.76.21.93/32",
                "64.29.17.0/24"
            ].joined(separator: "\n")
        case .github:
            [
                "140.82.112.0/20",
                "140.82.121.0/24",
                "185.199.108.0/22",
                "192.30.252.0/22",
                "20.201.28.0/24"
            ].joined(separator: "\n")
        }
    }

    var defaultSNIHostname: String {
        switch self {
        case .cloudflare:
            [
                "hcaptcha.com",
                "www.cloudflare.com",
                "cdnjs.cloudflare.com",
                "www.speedtest.net",
                "discord.com",
                "workers.dev",
                "pages.dev",
                "cloudflareinsights.com"
            ].joined(separator: "\n")
        case .akamai:
            [
                "www.akamai.com",
                "www.apple.com",
                "www.microsoft.com",
                "www.adobe.com",
                "www.nike.com",
                "www.paypal.com"
            ].joined(separator: "\n")
        case .google:
            [
                "www.google.com",
                "mail.google.com",
                "fonts.gstatic.com",
                "www.gstatic.com",
                "clients3.google.com",
                "www.youtube.com"
            ].joined(separator: "\n")
        case .fastly:
            [
                "www.fastly.com",
                "github.global.ssl.fastly.net",
                "www.redditstatic.com",
                "cdn.shopify.com",
                "assets.fastly.com"
            ].joined(separator: "\n")
        case .netlify:
            [
                "app.netlify.com",
                "www.netlify.com",
                "docs.netlify.com",
                "answers.netlify.com"
            ].joined(separator: "\n")
        case .azure:
            [
                "www.microsoft.com",
                "azure.microsoft.com",
                "login.microsoftonline.com",
                "office.com",
                "teams.microsoft.com"
            ].joined(separator: "\n")
        case .cloudFront:
            [
                "d1.awsstatic.com",
                "d3ag4hukkh62yn.cloudfront.net",
                "docs.aws.amazon.com",
                "a0.awsstatic.com",
                "images-na.ssl-images-amazon.com"
            ].joined(separator: "\n")
        case .bunny:
            [
                "bunny.net",
                "fonts.bunny.net",
                "demo.b-cdn.net",
                "test.b-cdn.net"
            ].joined(separator: "\n")
        case .vercel:
            [
                "vercel.com",
                "assets.vercel.com",
                "nextjs.org",
                "v0.dev"
            ].joined(separator: "\n")
        case .github:
            [
                "github.com",
                "github.githubassets.com",
                "avatars.githubusercontent.com",
                "raw.githubusercontent.com",
                "objects.githubusercontent.com"
            ].joined(separator: "\n")
        }
    }
}

enum DNSTransportProtocol: String, CaseIterable, Identifiable, Codable {
    case moavXDNS
    case masterDNS
    case dnstt
    case slipstream

    var id: String { rawValue }

    var title: String {
        switch self {
        case .moavXDNS:
            "MoaV XDNS"
        case .masterDNS:
            "MasterDNS"
        case .dnstt:
            "DNSTT"
        case .slipstream:
            "Slipstream"
        }
    }

    var summary: String {
        switch self {
        case .moavXDNS:
            "DNS tunnel over Xray FinalMask. Uses the embedded VLESS credential; no separate public key is required."
        case .masterDNS:
            "Low-overhead DNS tunnel with resolver balancing."
        case .dnstt:
            "DNS tunnel using Noise, KCP, and smux."
        case .slipstream:
            "DNS tunnel using QUIC-style streams."
        }
    }

    var usesSeparateKey: Bool {
        switch self {
        case .moavXDNS:
            false
        case .masterDNS, .dnstt, .slipstream:
            true
        }
    }

    var keyFieldTitle: String {
        switch self {
        case .moavXDNS:
            "Credential Source"
        case .masterDNS:
            "Encryption Key"
        case .dnstt:
            "Public Key"
        case .slipstream:
            "Certificate SHA-256"
        }
    }
}

enum DNSResolverStrategy: Int, CaseIterable, Identifiable, Codable {
    case random = 1
    case roundRobin = 2
    case leastLoss = 3
    case lowestLatency = 4
    case hybridScore = 5
    case lossThenLatency = 6

    var id: Int { rawValue }

    var title: String {
        switch self {
        case .random:
            "Random"
        case .roundRobin:
            "Round Robin"
        case .leastLoss:
            "Least Loss"
        case .lowestLatency:
            "Lowest Latency"
        case .hybridScore:
            "Hybrid Score"
        case .lossThenLatency:
            "Loss Then Latency"
        }
    }
}

enum ColorProxy {
    case blue
    case green
    case orange
}

struct CoreConfigSummary: Equatable {
    let sourceLabel: String
    let transportLabel: String
    let outboundLabel: String
    let hostHeaderLabel: String
    let sniLabel: String
    let providerLabel: String
    let isSpoofable: Bool
    let detectedProvider: ScanProvider?

    var spoofingLabel: String {
        isSpoofable ? "Available" : "Not available"
    }
}

enum TestRelayDefaults {
    static let displayName = "VibeCodeGit Test Relay"
    static let appScriptDeploymentID = "MISSING_GOOGLE_APPS_SCRIPT_DEPLOYMENT"
    static let transportURL = ""
    static let vpsWorkerHealthURL = "https://your-vps.example.com/healthz"
    static let relayAuth = "CHANGE_ME_RELAY_AUTH"
    static let tunnelKeyHex = "CHANGE_ME_64_HEX_TUNNEL_KEY"
    static let vibeCoreShareLink = ""
    static let dnsttDomain = "t.example.com"
    static let dnsttPublicKey = "CHANGE_ME_DNSTT_PUBLIC_KEY"
    static let slipstreamDomain = "s.example.com"
    static let slipstreamCertificateSHA256 = "CHANGE_ME_SLIPSTREAM_CERT_SHA256"
    static let masterDNSDomain = "m.example.com"
    static let masterDNSEncryptionKey = "CHANGE_ME_MASTERDNS_KEY"
    static let xdnsDomain = "x.example.com"
    static let resolverSeedText = "8.8.8.8\n1.1.1.1\n9.9.9.9\n76.76.2.0"
    static let psiphonConfigJSON = ""
    static let psiphonEmbeddedServerEntries = ""
    static let xdnsConfigJSON = ""

    static func appScriptExecURL(deploymentID: String) -> String {
        "https://script.google.com/macros/s/\(deploymentID)/exec"
    }

    static var hasDeployedAppsScript: Bool {
        transportURL.contains("/macros/s/") &&
            transportURL.hasSuffix("/exec") &&
            !transportURL.contains("MISSING_GOOGLE_APPS_SCRIPT_DEPLOYMENT")
    }
}

struct RelayProfile: Codable, Equatable {
    var displayName: String
    var mode: RelayMode
    var scriptDeployments: [String]
    var transportURL: String
    var googleEdgeIP: String
    var sniPool: [String]
    var relayAuth: String
    var tunnelKeyHex: String
    var xrayShareLink: String
    var xrayConfigJSON: String
    var dnsXDNSConfigJSON: String
    var socksUsername: String
    var socksPassword: String
    var sniSpoofingEnabled: Bool
    var coreConfigSource: CoreConfigSource
    var coreEndpointOverride: String
    var scanProvider: ScanProvider
    var scanIPRange: String
    var scanSNIHostname: String
    var dnsProtocol: DNSTransportProtocol
    var dnsTunnelDomain: String
    var dnsEncryptionKey: String
    var dnsResolversText: String
    var dnsResolverStrategy: DNSResolverStrategy
    var dnsExternalSOCKSPort: Int
    var psiphonConfigJSON: String
    var psiphonEmbeddedServerEntries: String
    var psiphonClientPlatform: String
    var psiphonNetworkID: String
    var psiphonEstablishTunnelTimeoutSeconds: Int
    var mtu: Int

    static var sample: RelayProfile {
        #if DEBUG
        let environment = ProcessInfo.processInfo.environment
        #else
        let environment: [String: String] = [:]
        #endif
        let dnsProtocol = DNSTransportProtocol(rawValue: environment["VCG_DNS_PROTOCOL"] ?? "") ?? .masterDNS

        return RelayProfile(
            displayName: environment["VCG_PROFILE_NAME"] ?? TestRelayDefaults.displayName,
            mode: RelayMode(rawValue: environment["VCG_MODE"] ?? "") ?? .googleScriptRelay,
            scriptDeployments: environment["VCG_SCRIPT_DEPLOYMENTS"]?.split(separator: ",").map(String.init) ?? [],
            transportURL: environment["VCG_TRANSPORT_URL"] ?? TestRelayDefaults.transportURL,
            googleEdgeIP: environment["VCG_GOOGLE_EDGE_IP"] ?? "216.239.38.120",
            sniPool: environment["VCG_SNI_POOL"]?.split(separator: ",").map(String.init) ?? ["www.google.com", "mail.google.com"],
            relayAuth: environment["VCG_RELAY_AUTH"] ?? TestRelayDefaults.relayAuth,
            tunnelKeyHex: environment["VCG_TUNNEL_KEY_HEX"] ?? TestRelayDefaults.tunnelKeyHex,
            xrayShareLink: environment["VCG_XRAY_SHARE_LINK"] ?? TestRelayDefaults.vibeCoreShareLink,
            xrayConfigJSON: environment["VCG_XRAY_CONFIG_JSON"] ?? "",
            dnsXDNSConfigJSON: environment["VCG_DNS_XDNS_CONFIG_JSON"] ?? TestRelayDefaults.xdnsConfigJSON,
            socksUsername: "local",
            socksPassword: "change-me",
            sniSpoofingEnabled: (environment["VCG_SNI_SPOOFING"] ?? "false").lowercased() == "true",
            coreConfigSource: CoreConfigSource(rawValue: environment["VCG_CORE_CONFIG_SOURCE"] ?? "") ?? .shareLink,
            coreEndpointOverride: environment["VCG_CORE_ENDPOINT_OVERRIDE"] ?? "",
            scanProvider: ScanProvider(rawValue: environment["VCG_SCAN_PROVIDER"] ?? "") ?? .cloudflare,
            scanIPRange: environment["VCG_SCAN_IP_RANGE"] ?? ScanProvider.cloudflare.defaultIPRange,
            scanSNIHostname: environment["VCG_SCAN_SNI"] ?? ScanProvider.cloudflare.defaultSNIHostname,
            dnsProtocol: dnsProtocol,
            dnsTunnelDomain: environment["VCG_DNS_TUNNEL_DOMAIN"] ?? Self.defaultDNSTunnelDomain(for: dnsProtocol),
            dnsEncryptionKey: environment["VCG_DNS_ENCRYPTION_KEY"] ?? Self.defaultDNSCredential(for: dnsProtocol),
            dnsResolversText: environment["VCG_DNS_RESOLVERS"]?.replacingOccurrences(of: ",", with: "\n") ?? TestRelayDefaults.resolverSeedText,
            dnsResolverStrategy: DNSResolverStrategy(rawValue: Int(environment["VCG_DNS_RESOLVER_STRATEGY"] ?? "") ?? Self.defaultDNSResolverStrategy(for: dnsProtocol).rawValue) ?? Self.defaultDNSResolverStrategy(for: dnsProtocol),
            dnsExternalSOCKSPort: Int(environment["VCG_DNS_EXTERNAL_SOCKS_PORT"] ?? "") ?? 0,
            psiphonConfigJSON: environment["VCG_PSIPHON_CONFIG_JSON"] ?? TestRelayDefaults.psiphonConfigJSON,
            psiphonEmbeddedServerEntries: environment["VCG_PSIPHON_SERVER_ENTRIES"] ?? TestRelayDefaults.psiphonEmbeddedServerEntries,
            psiphonClientPlatform: environment["VCG_PSIPHON_CLIENT_PLATFORM"] ?? "iOS_\(ProcessInfo.processInfo.operatingSystemVersionString)_com.vibecodegit.vpn",
            psiphonNetworkID: environment["VCG_PSIPHON_NETWORK_ID"] ?? "MOBILE",
            psiphonEstablishTunnelTimeoutSeconds: Int(environment["VCG_PSIPHON_TIMEOUT_SECONDS"] ?? "") ?? 20,
            mtu: Int(environment["VCG_MTU"] ?? "") ?? 1280
        )
    }

    private static func defaultDNSTunnelDomain(for dnsProtocol: DNSTransportProtocol) -> String {
        switch dnsProtocol {
        case .moavXDNS:
            TestRelayDefaults.xdnsDomain
        case .masterDNS:
            TestRelayDefaults.masterDNSDomain
        case .dnstt:
            TestRelayDefaults.dnsttDomain
        case .slipstream:
            TestRelayDefaults.slipstreamDomain
        }
    }

    private static func defaultDNSCredential(for dnsProtocol: DNSTransportProtocol) -> String {
        switch dnsProtocol {
        case .moavXDNS:
            ""
        case .masterDNS:
            TestRelayDefaults.masterDNSEncryptionKey
        case .dnstt:
            TestRelayDefaults.dnsttPublicKey
        case .slipstream:
            TestRelayDefaults.slipstreamCertificateSHA256
        }
    }

    private static func defaultDNSResolverStrategy(for dnsProtocol: DNSTransportProtocol) -> DNSResolverStrategy {
        switch dnsProtocol {
        case .moavXDNS, .dnstt:
            .roundRobin
        case .masterDNS, .slipstream:
            .leastLoss
        }
    }

    var deploymentSummary: String {
        let deployments = scriptDeployments
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let fallback = transportURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = deployments.first ?? (fallback.isEmpty ? nil : fallback) else { return "None" }
        let label = Self.shortDeploymentLabel(first)
        return deployments.count == 1 ? label : "\(label) +\(deployments.count - 1)"
    }

    var hasSOCKSAuth: Bool {
        !socksUsername.isEmpty && !socksPassword.isEmpty
    }

    var appScriptDeploymentID: String {
        get {
            if let first = scriptDeployments.first(where: { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }) {
                return Self.deploymentID(from: first) ?? first.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            return Self.deploymentID(from: transportURL) ?? ""
        }
        set {
            let deploymentID = Self.deploymentID(from: newValue) ?? newValue.trimmingCharacters(in: .whitespacesAndNewlines)
            scriptDeployments = deploymentID.isEmpty ? [] : [deploymentID]
            transportURL = deploymentID.isEmpty ? "" : TestRelayDefaults.appScriptExecURL(deploymentID: deploymentID)
        }
    }

    var hasAppsScriptExecURL: Bool {
        guard let url = URL(string: transportURL.trimmingCharacters(in: .whitespacesAndNewlines)) else { return false }
        return url.host?.contains("script.google.com") == true &&
            url.path.contains("/macros/s/") &&
            url.path.hasSuffix("/exec")
    }

    var hasPsiphonConfig: Bool {
        let config = psiphonConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        let entries = psiphonEmbeddedServerEntries.trimmingCharacters(in: .whitespacesAndNewlines)
        return config.hasPrefix("{") && config.hasSuffix("}") && !entries.isEmpty
    }

    mutating func applyFixedRelayDefaults() {
        let deploymentID = appScriptDeploymentID.isEmpty ? "" : appScriptDeploymentID
        displayName = TestRelayDefaults.displayName
        mode = .googleScriptRelay
        appScriptDeploymentID = deploymentID
        googleEdgeIP = "216.239.38.120"
        sniPool = []
        relayAuth = TestRelayDefaults.relayAuth
        tunnelKeyHex = TestRelayDefaults.tunnelKeyHex
        xrayShareLink = ""
        xrayConfigJSON = ""
        dnsXDNSConfigJSON = TestRelayDefaults.xdnsConfigJSON
        socksUsername = "local"
        socksPassword = "change-me"
        sniSpoofingEnabled = false
        coreEndpointOverride = ""
        mtu = 1280
    }

    mutating func applyDNSProtocolDefaults() {
        dnsTunnelDomain = Self.defaultDNSTunnelDomain(for: dnsProtocol)
        dnsEncryptionKey = Self.defaultDNSCredential(for: dnsProtocol)
        dnsResolverStrategy = Self.defaultDNSResolverStrategy(for: dnsProtocol)
        dnsExternalSOCKSPort = 0
    }

    mutating func applyVibeCoreDefaultsIfNeeded() {
        displayName = TestRelayDefaults.displayName
        mode = .xrayCore
        if coreConfigSource == .moavJSON {
            coreConfigSource = .shareLink
        }
        if activeCoreShareLink.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           activeCoreConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            coreConfigSource = .shareLink
            xrayShareLink = TestRelayDefaults.vibeCoreShareLink
        }
        applyDetectedScanProviderIfSafe()
        mtu = min(max(mtu, 576), 1420)
    }

    mutating func applyDNSRuntimeDefaults() {
        applyDNSProtocolDefaults()
        displayName = TestRelayDefaults.displayName
        mode = .dnsTunnel
        if dnsProtocol == .moavXDNS {
            dnsXDNSConfigJSON = dnsXDNSConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? TestRelayDefaults.xdnsConfigJSON : dnsXDNSConfigJSON
            mtu = 576
        }
    }

    mutating func applyMITMDefaults() {
        displayName = TestRelayDefaults.displayName
        mode = .mitmFronting
        mtu = min(max(mtu, 576), 1280)
    }

    mutating func applyShirokhorshidDefaults() {
        displayName = TestRelayDefaults.displayName
        mode = .psiphonFronting
        mtu = min(max(mtu, 576), 1280)
        if psiphonConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            psiphonConfigJSON = TestRelayDefaults.psiphonConfigJSON
        }
        if psiphonEmbeddedServerEntries.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            psiphonEmbeddedServerEntries = TestRelayDefaults.psiphonEmbeddedServerEntries
        }
    }

    mutating func applyScanProviderDefaults() {
        scanIPRange = scanProvider.defaultIPRange
        scanSNIHostname = scanProvider.defaultSNIHostname
    }

    mutating func applyDetectedScanProviderIfSafe() {
        guard let detected = coreConfigSummary.detectedProvider else { return }
        guard scanInputsLookAutoManaged else { return }
        scanProvider = detected
        applyScanProviderDefaults()
    }

    var activeCoreShareLink: String {
        coreConfigSource == .shareLink ? xrayShareLink : ""
    }

    var providerCoreShareLink: String {
        let link = activeCoreShareLink
        guard !link.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return link
        }

        var next = link
        if sniSpoofingEnabled, let sni = primarySpoofSNI {
            next = Self.shareLink(next, settingQueryItems: ["sni": sni])
        }

        if let endpoint = primaryCoreEndpointOverride {
            next = Self.shareLink(next, settingOutboundHost: endpoint)
        }

        return next
    }

    var activeCoreConfigJSON: String {
        coreConfigSource.usesJSON ? xrayConfigJSON : ""
    }

    var coreConfigSummary: CoreConfigSummary {
        switch coreConfigSource {
        case .shareLink:
            return Self.coreSummary(
                fromShareLink: activeCoreShareLink,
                sourceLabel: coreConfigSource.title,
                endpointOverride: primaryCoreEndpointOverride
            )
        case .jsonConfig, .moavJSON:
            let json = activeCoreConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines)
            let spoofable = json.localizedCaseInsensitiveContains("serverName") ||
                json.localizedCaseInsensitiveContains("\"sni\"") ||
                json.localizedCaseInsensitiveContains("tlsSettings")
            let provider = Self.detectScanProvider(from: [json])
            return CoreConfigSummary(
                sourceLabel: coreConfigSource.title,
                transportLabel: json.isEmpty ? "Missing config" : "JSON profile",
                outboundLabel: json.isEmpty ? "Missing" : "From JSON",
                hostHeaderLabel: "From JSON",
                sniLabel: spoofable ? "From JSON" : "Not set",
                providerLabel: provider?.title ?? "Custom",
                isSpoofable: spoofable,
                detectedProvider: provider
            )
        }
    }

    var activeCoreIsSpoofable: Bool {
        coreConfigSummary.isSpoofable
    }

    var discoveryProviderLabel: String {
        coreConfigSummary.detectedProvider.map { "Recommended: \($0.title)" } ?? "Manual CDN"
    }

    private var primarySpoofSNI: String? {
        scanSNIHostname
            .split(whereSeparator: { $0 == "," || $0.isNewline || $0 == " " || $0 == "\t" })
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .first { $0.contains(".") }
    }

    private var primaryCoreEndpointOverride: String? {
        let value = coreEndpointOverride.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return nil }
        return value
    }

    private var scanInputsLookAutoManaged: Bool {
        let range = scanIPRange.trimmingCharacters(in: .whitespacesAndNewlines)
        let sni = scanSNIHostname.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !range.isEmpty || !sni.isEmpty else { return true }
        return ScanProvider.allCases.contains { provider in
            range == provider.defaultIPRange.trimmingCharacters(in: .whitespacesAndNewlines) &&
                sni == provider.defaultSNIHostname.trimmingCharacters(in: .whitespacesAndNewlines)
        }
    }

    var providerConfiguration: [String: NSObject] {
        [
            "displayName": displayName as NSString,
            "mode": mode.rawValue as NSString,
            "transportURL": transportURL as NSString,
            "googleEdgeIP": googleEdgeIP as NSString,
            "scriptDeployments": scriptDeployments as NSArray,
            "sniPool": sniPool as NSArray,
            "relayAuth": relayAuth as NSString,
            "tunnelKeyHex": tunnelKeyHex as NSString,
            "xrayShareLink": providerCoreShareLink as NSString,
            "xrayConfigJSON": activeCoreConfigJSON as NSString,
            "dnsXDNSConfigJSON": dnsXDNSConfigJSON as NSString,
            "socksUsername": socksUsername as NSString,
            "socksPassword": socksPassword as NSString,
            "sniSpoofingEnabled": NSNumber(value: sniSpoofingEnabled),
            "coreConfigSource": coreConfigSource.rawValue as NSString,
            "scanProvider": scanProvider.rawValue as NSString,
            "scanIPRange": scanIPRange as NSString,
            "scanSNIHostname": scanSNIHostname as NSString,
            "dnsProtocol": dnsProtocol.rawValue as NSString,
            "dnsTunnelDomain": dnsTunnelDomain as NSString,
            "dnsEncryptionKey": dnsEncryptionKey as NSString,
            "dnsResolversText": dnsResolversText as NSString,
            "dnsResolverStrategy": NSNumber(value: dnsResolverStrategy.rawValue),
            "dnsExternalSOCKSPort": NSNumber(value: dnsExternalSOCKSPort),
            "psiphonConfigJSON": psiphonConfigJSON as NSString,
            "psiphonEmbeddedServerEntries": psiphonEmbeddedServerEntries as NSString,
            "psiphonClientPlatform": psiphonClientPlatform as NSString,
            "psiphonNetworkID": psiphonNetworkID as NSString,
            "psiphonEstablishTunnelTimeoutSeconds": NSNumber(value: psiphonEstablishTunnelTimeoutSeconds),
            "mtu": NSNumber(value: mtu)
        ]
    }

    private static func coreSummary(fromShareLink value: String, sourceLabel: String, endpointOverride: String?) -> CoreConfigSummary {
        let link = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !link.isEmpty else {
            return CoreConfigSummary(
                sourceLabel: sourceLabel,
                transportLabel: "Missing config",
                outboundLabel: "Missing",
                hostHeaderLabel: "Not set",
                sniLabel: "Not set",
                providerLabel: "Unknown",
                isSpoofable: false,
                detectedProvider: nil
            )
        }

        let components = URLComponents(string: link)
        let scheme = (components?.scheme ?? link.split(separator: ":", maxSplits: 1).first.map(String.init) ?? "config").uppercased()
        let queryItems = components?.queryItems ?? []
        func query(_ name: String) -> String? {
            queryItems.first { $0.name.lowercased() == name.lowercased() }?.value?.removingPercentEncoding
        }

        let network = query("type") ?? query("network") ?? "tcp"
        let security = query("security") ?? query("tls") ?? "none"
        let sni = query("sni") ?? query("servername") ?? ""
        let hostHeader = query("host") ?? query("authority") ?? ""
        let outboundHost = components?.host ?? outboundHostFallback(from: link) ?? ""
        let outboundPort = components?.port.map(String.init)
        let effectiveHost = endpointOverride ?? outboundHost
        let outbound: String
        if let endpointOverride, !endpointOverride.isEmpty, !outboundHost.isEmpty {
            outbound = "\(endpointOverride) via \(outboundHost)"
        } else if !effectiveHost.isEmpty, let outboundPort {
            outbound = "\(effectiveHost):\(outboundPort)"
        } else if !effectiveHost.isEmpty {
            outbound = effectiveHost
        } else {
            outbound = "From config"
        }

        let detectedProvider = detectScanProvider(from: [outboundHost, hostHeader, sni, link])
        let lowerScheme = scheme.lowercased()
        let lowerNetwork = network.lowercased()
        let lowerSecurity = security.lowercased()
        let sniCapable = ["vless", "vmess", "trojan"].contains(lowerScheme)
        let frontableNetwork = ["ws", "httpupgrade", "h2", "grpc"].contains(lowerNetwork)
        let hasTLS = lowerSecurity == "tls" || lowerSecurity == "reality" || !sni.isEmpty
        let isSpoofable = sniCapable && (hasTLS || frontableNetwork)
        let transportParts = [scheme, network, security]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && $0.lowercased() != "none" }

        return CoreConfigSummary(
            sourceLabel: sourceLabel,
            transportLabel: transportParts.joined(separator: " / "),
            outboundLabel: outbound,
            hostHeaderLabel: hostHeader.isEmpty ? "Not set" : hostHeader,
            sniLabel: sni.isEmpty ? "Not set" : sni,
            providerLabel: detectedProvider?.title ?? "Custom",
            isSpoofable: isSpoofable,
            detectedProvider: detectedProvider
        )
    }

    private static func outboundHostFallback(from value: String) -> String? {
        guard let schemeRange = value.range(of: "://") else { return nil }
        let afterScheme = value[schemeRange.upperBound...]
        let beforeQuery = afterScheme.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
        let authority = beforeQuery.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
        let hostPort = authority.split(separator: "@", maxSplits: 1, omittingEmptySubsequences: false).last ?? ""
        guard !hostPort.isEmpty else { return nil }
        if hostPort.first == "[", let end = hostPort.firstIndex(of: "]") {
            return String(hostPort[hostPort.index(after: hostPort.startIndex)..<end])
        }
        return String(hostPort.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
    }

    private static func detectScanProvider(from values: [String]) -> ScanProvider? {
        let text = values.joined(separator: " ").lowercased()
        if text.contains("cloudfront") || text.contains("awsstatic") || text.contains("amazonaws") {
            return .cloudFront
        }
        if text.contains("akamai") || text.contains("edgesuite") || text.contains("edgekey") {
            return .akamai
        }
        if text.contains("fastly") || text.contains("ssl.fastly") {
            return .fastly
        }
        if text.contains("netlify") {
            return .netlify
        }
        if text.contains("vercel") || text.contains("nextjs.org") {
            return .vercel
        }
        if text.contains("github") || text.contains("githubassets") || text.contains("githubusercontent") {
            return .github
        }
        if text.contains("bunny") || text.contains("b-cdn.net") {
            return .bunny
        }
        if text.contains("microsoft") || text.contains("azure") || text.contains("office.com") {
            return .azure
        }
        if text.contains("google") || text.contains("gstatic") || text.contains("youtube") {
            return .google
        }
        if text.contains("cloudflare") ||
            text.contains("workers.dev") ||
            text.contains("pages.dev") ||
            text.contains("hcaptcha.com") ||
            text.contains("example-cdn-host.invalid") {
            return .cloudflare
        }
        return nil
    }

    private static func shortDeploymentLabel(_ value: String) -> String {
        let identifier = deploymentID(from: value) ?? value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard identifier.count > 12 else { return identifier }
        return "\(identifier.prefix(8))...\(identifier.suffix(4))"
    }

    private static func shareLink(_ value: String, settingQueryItems replacements: [String: String]) -> String {
        let fragmentSplit = value.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let beforeFragment = String(fragmentSplit.first ?? "")
        let fragment = fragmentSplit.count > 1 ? "#" + String(fragmentSplit[1]) : ""
        let querySplit = beforeFragment.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let base = String(querySplit.first ?? "")
        let query = querySplit.count > 1 ? String(querySplit[1]) : ""

        var seen = Set<String>()
        var items: [String] = []
        for item in query.split(separator: "&", omittingEmptySubsequences: false).map(String.init) where !item.isEmpty {
            let pair = item.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            let name = String(pair.first ?? "")
            if let replacement = replacements[name] {
                items.append("\(name)=\(queryEscaped(replacement))")
                seen.insert(name)
            } else {
                items.append(item)
            }
        }

        for key in replacements.keys.sorted() where !seen.contains(key) {
            items.append("\(key)=\(queryEscaped(replacements[key] ?? ""))")
        }

        return "\(base)?\(items.joined(separator: "&"))\(fragment)"
    }

    private static func shareLink(_ value: String, settingOutboundHost host: String) -> String {
        let fragmentSplit = value.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let beforeFragment = String(fragmentSplit.first ?? "")
        let fragment = fragmentSplit.count > 1 ? "#" + String(fragmentSplit[1]) : ""
        let querySplit = beforeFragment.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let base = String(querySplit.first ?? "")
        let query = querySplit.count > 1 ? "?" + String(querySplit[1]) : ""

        guard let schemeRange = base.range(of: "://") else {
            return value
        }

        let authorityStart = schemeRange.upperBound
        let suffix = base[authorityStart...]
        guard let atIndex = suffix.lastIndex(of: "@") else {
            return value
        }

        let hostPortStart = suffix.index(after: atIndex)
        let hostPort = suffix[hostPortStart...]
        let portSuffix: String
        if hostPort.first == "[" {
            if let closingBracket = hostPort.firstIndex(of: "]") {
                let afterBracket = hostPort.index(after: closingBracket)
                portSuffix = String(hostPort[afterBracket...])
            } else {
                portSuffix = ""
            }
        } else if let colon = hostPort.lastIndex(of: ":") {
            portSuffix = String(hostPort[colon...])
        } else {
            portSuffix = ""
        }

        let prefix = String(base[..<hostPortStart])
        return "\(prefix)\(host)\(portSuffix)\(query)\(fragment)"
    }

    private static func queryEscaped(_ value: String) -> String {
        value.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? value
    }

    private static func deploymentID(from value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let url = URL(string: trimmed) {
            let components = url.pathComponents
            if let scriptIndex = components.firstIndex(of: "s"),
               components.indices.contains(components.index(after: scriptIndex)) {
                return components[components.index(after: scriptIndex)]
            }
            return url.lastPathComponent == "exec" ? nil : url.lastPathComponent
        }

        return trimmed
    }
}

enum TunnelStatus: Equatable, Sendable {
    case disconnected
    case connecting
    case connected
    case failed(String)

    var title: String {
        switch self {
        case .disconnected:
            "Disconnected"
        case .connecting:
            "Connecting"
        case .connected:
            "Connected"
        case .failed:
            "Needs attention"
        }
    }

    var isConnected: Bool {
        if case .connected = self { return true }
        return false
    }
}

struct RelayMetrics: Equatable, Codable {
    var requestsToday: Int = 0
    var quotaBudget: Int = 80_000
    var uploadBytes: Int = 0
    var downloadBytes: Int = 0
    var latencyMS: Int = 0
    var packetReadCount: Int = 0
    var packetReadBytes: Int = 0
    var packetWriteCount: Int = 0
    var packetWriteBytes: Int = 0
    var udpDropCount: Int = 0
    var ipv6DropCount: Int = 0

    var quotaFraction: Double {
        guard quotaBudget > 0 else { return 0 }
        return min(Double(requestsToday) / Double(quotaBudget), 1)
    }

    var usageLabel: String {
        "\(requestsToday.formatted()) / \(quotaBudget.formatted())"
    }

    var trafficLabel: String {
        Self.byteLabel(uploadBytes + downloadBytes)
    }

    var packetLabel: String {
        (packetReadCount + packetWriteCount).formatted()
    }

    var dropLabel: String {
        (udpDropCount + ipv6DropCount).formatted()
    }

    private static func byteLabel(_ bytes: Int) -> String {
        let units = ["B", "KB", "MB", "GB"]
        var value = Double(max(bytes, 0))
        var unitIndex = 0
        while value >= 1024, unitIndex < units.count - 1 {
            value /= 1024
            unitIndex += 1
        }
        if unitIndex == 0 {
            return "\(Int(value)) \(units[unitIndex])"
        }
        return String(format: "%.1f %@", value, units[unitIndex])
    }
}
