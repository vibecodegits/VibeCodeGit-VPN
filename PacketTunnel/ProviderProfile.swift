import Foundation

enum ProviderMode: String {
    case xrayCore
    case googleScriptRelay
    case dnsTunnel
    case mitmFronting
    case psiphonFronting
}

enum ProviderDNSProtocol: String {
    case moavXDNS
    case masterDNS
    case dnstt
    case slipstream
}

struct ProviderProfile {
    let displayName: String
    let mode: ProviderMode
    let transportURL: String
    let googleEdgeIP: String
    let scriptDeployments: [String]
    let sniPool: [String]
    let relayAuth: String
    let tunnelKeyHex: String
    let xrayShareLink: String
    let xrayConfigJSON: String
    let dnsProtocol: ProviderDNSProtocol
    let dnsTunnelDomain: String
    let dnsEncryptionKey: String
    let dnsResolversText: String
    let dnsResolverStrategy: Int
    let dnsExternalSOCKSPort: Int
    let dnsXDNSConfigJSON: String
    let socksUsername: String
    let socksPassword: String
    let psiphonConfigJSON: String
    let psiphonEmbeddedServerEntries: String
    let psiphonClientPlatform: String
    let psiphonNetworkID: String
    let psiphonEstablishTunnelTimeoutSeconds: Int
    let mtu: Int

    init(configuration: [String: Any]?) {
        let configuration = configuration ?? [:]
        displayName = configuration.stringValue("displayName", default: "VibeCodeGit VPN")
        mode = ProviderMode(rawValue: configuration.stringValue("mode", default: ProviderMode.xrayCore.rawValue)) ?? .xrayCore
        transportURL = configuration.stringValue("transportURL")
        googleEdgeIP = configuration.stringValue("googleEdgeIP", default: "216.239.38.120")
        scriptDeployments = configuration.stringArrayValue("scriptDeployments")
        sniPool = configuration.stringArrayValue("sniPool")
        relayAuth = configuration.stringValue("relayAuth")
        tunnelKeyHex = configuration.stringValue("tunnelKeyHex")
        xrayShareLink = configuration.stringValue("xrayShareLink")
        xrayConfigJSON = configuration.stringValue("xrayConfigJSON")
        dnsProtocol = ProviderDNSProtocol(rawValue: configuration.stringValue("dnsProtocol", default: ProviderDNSProtocol.masterDNS.rawValue)) ?? .masterDNS
        dnsTunnelDomain = configuration.stringValue("dnsTunnelDomain")
        dnsEncryptionKey = configuration.stringValue("dnsEncryptionKey")
        dnsResolversText = configuration.stringValue("dnsResolversText")
        dnsResolverStrategy = configuration.intValue("dnsResolverStrategy", default: 3)
        dnsExternalSOCKSPort = configuration.intValue("dnsExternalSOCKSPort", default: 0)
        dnsXDNSConfigJSON = configuration.stringValue("dnsXDNSConfigJSON")
        socksUsername = configuration.stringValue("socksUsername")
        socksPassword = configuration.stringValue("socksPassword")
        psiphonConfigJSON = configuration.stringValue("psiphonConfigJSON")
        psiphonEmbeddedServerEntries = configuration.stringValue("psiphonEmbeddedServerEntries")
        psiphonClientPlatform = configuration.stringValue("psiphonClientPlatform", default: "iOS_com.vibecodegit.vpn")
        psiphonNetworkID = configuration.stringValue("psiphonNetworkID", default: "MOBILE")
        psiphonEstablishTunnelTimeoutSeconds = configuration.intValue("psiphonEstablishTunnelTimeoutSeconds", default: 20)
        mtu = configuration.intValue("mtu", default: 1280)
    }

    var xrayInput: XrayInput? {
        let json = xrayConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        if !json.isEmpty {
            return .json(json)
        }

        let link = xrayShareLink.trimmingCharacters(in: .whitespacesAndNewlines)
        if !link.isEmpty {
            return .url(link)
        }

        return nil
    }

    var dnsXrayInput: XrayInput? {
        let json = dnsXDNSConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !json.isEmpty else { return nil }
        return .json(json)
    }
}

enum XrayInput {
    case json(String)
    case url(String)
}

private extension Dictionary where Key == String, Value == Any {
    func stringValue(_ key: String, default defaultValue: String = "") -> String {
        if let value = self[key] as? String {
            return value
        }
        if let value = self[key] as? NSString {
            return value as String
        }
        return defaultValue
    }

    func intValue(_ key: String, default defaultValue: Int) -> Int {
        if let value = self[key] as? Int {
            return value
        }
        if let value = self[key] as? NSNumber {
            return value.intValue
        }
        return defaultValue
    }

    func stringArrayValue(_ key: String) -> [String] {
        if let values = self[key] as? [String] {
            return values
        }
        if let values = self[key] as? [NSString] {
            return values.map { $0 as String }
        }
        if let values = self[key] as? NSArray {
            return values.compactMap { value in
                if let string = value as? String {
                    return string
                }
                if let string = value as? NSString {
                    return string as String
                }
                return nil
            }
        }
        return []
    }
}
