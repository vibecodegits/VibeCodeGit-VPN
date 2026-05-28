import Foundation
import Darwin
import NetworkExtension
import SwiftyXrayKit

enum PacketTunnelError: Error, LocalizedError {
    case invalidProviderConfiguration
    case unsupportedMode(String)
    case missingXrayConfiguration
    case missingDataDirectory
    case missingDNSConfiguration

    var errorDescription: String? {
        switch self {
        case .invalidProviderConfiguration:
            "The packet tunnel configuration is invalid."
        case .unsupportedMode(let mode):
            "The \(mode) mode is not wired to the packet tunnel yet."
        case .missingXrayConfiguration:
            "The packet tunnel needs a core share link or JSON config."
        case .missingDataDirectory:
            "The packet tunnel could not open its data directory."
        case .missingDNSConfiguration:
            "The packet tunnel needs a DNS transport configuration."
        }
    }
}

enum ProviderEventLog {
    private static let lock = NSLock()

    static func write(_ message: String) {
        let line = "\(ISO8601DateFormatter().string(from: Date())) \(message)\n"
        NSLog("[VCG PacketTunnel] %@", message)

        lock.lock()
        defer { lock.unlock() }

        guard let directory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            return
        }

        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let url = directory.appendingPathComponent("provider-events.log")
        guard let data = line.data(using: .utf8) else { return }

        if FileManager.default.fileExists(atPath: url.path),
           let handle = try? FileHandle(forWritingTo: url) {
            handle.seekToEndOfFile()
            handle.write(data)
            handle.closeFile()
        } else {
            try? data.write(to: url, options: .atomic)
        }
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private static let appBackupResolverIPv4Addresses = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222", "76.76.2.0"]

    private var xrayTunnel: XRayTunnel?
    private var googleRelayTunnel: GoogleScriptRelayTunnel?
    private var dnsRelayTunnel: DNSRelayTunnel?
    private var psiphonTunnel: PsiphonFrontingTunnel?
    private var activeProfile: ProviderProfile?

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        ProviderEventLog.write("startTunnel called")
        guard let tunnelConfiguration = protocolConfiguration as? NETunnelProviderProtocol else {
            ProviderEventLog.write("invalid provider configuration")
            completionHandler(PacketTunnelError.invalidProviderConfiguration)
            return
        }

        let profile = ProviderProfile(configuration: tunnelConfiguration.providerConfiguration)
        activeProfile = profile
        ProviderEventLog.write("starting mode=\(profile.mode.rawValue)")

        applyNetworkSettings(profile: profile) { [weak self] error in
            if let error {
                ProviderEventLog.write("network settings failed: \(String(describing: error))")
                completionHandler(error)
                return
            }

            Task {
                do {
                    switch profile.mode {
                    case .xrayCore:
                        try await self?.startXray(profile: profile)
                    case .googleScriptRelay:
                        try await self?.startGoogleScriptRelay(profile: profile)
                    case .dnsTunnel:
                        try await self?.startDNSTunnel(profile: profile)
                    case .mitmFronting:
                        throw PacketTunnelError.unsupportedMode("Pure MITM")
                    case .psiphonFronting:
                        try await self?.startPsiphonFronting(profile: profile)
                    }
                    ProviderEventLog.write("startTunnel completed")
                    completionHandler(nil)
                } catch {
                    ProviderEventLog.write("startTunnel failed: \(String(describing: error))")
                    completionHandler(error)
                }
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        ProviderEventLog.write("stopTunnel reason=\(reason.rawValue)")
        Task {
            await xrayTunnel?.stop()
            xrayTunnel = nil
            await googleRelayTunnel?.stop()
            googleRelayTunnel = nil
            await dnsRelayTunnel?.stop()
            dnsRelayTunnel = nil
            await psiphonTunnel?.stop()
            psiphonTunnel = nil
            activeProfile = nil
            completionHandler()
        }
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        let command = String(data: messageData, encoding: .utf8)
        if command == "selftest" {
            ProviderEventLog.write("handleAppMessage selftest")
            guard let activeProfile else {
                ProviderEventLog.write("selftest blocked: no active profile")
                let report = ProviderSelfTestReport(stages: [
                    ProviderSelfTestStage(
                        id: "provider_goose",
                        title: "PacketTunnel Goose -> Internet",
                        status: "blocked",
                        detail: "PacketTunnel has no active profile.",
                        latencyMS: nil
                    ),
                    ProviderSelfTestStage(
                        id: "provider_socks",
                        title: "Provider SOCKS -> Goose -> Internet",
                        status: "blocked",
                        detail: "PacketTunnel has no active profile.",
                        latencyMS: nil
                    )
                ])
                completionHandler?(try? JSONEncoder().encode(report))
                return
            }

            Task {
                let report = await GooseSelfTester.run(profile: activeProfile)
                ProviderEventLog.write("selftest completed")
                completionHandler?(try? JSONEncoder().encode(report))
            }
            return
        }

        guard command == "metrics" else {
            completionHandler?(nil)
            return
        }

        ProviderEventLog.write("handleAppMessage metrics")
        Task { [weak self] in
            let metrics = await self?.metricsSnapshot() ?? ProviderTunnelMetrics()
            completionHandler?(try? JSONEncoder().encode(metrics))
        }
    }

    private func metricsSnapshot() async -> ProviderTunnelMetrics {
        if let googleRelayTunnel {
            return googleRelayTunnel.metrics()
        }

        if let psiphonTunnel {
            return psiphonTunnel.metrics()
        }

        if let dnsRelayTunnel {
            return dnsRelayTunnel.metrics()
        }

        if let xrayTunnel {
            let bytes = await xrayTunnel.bytesTransferred
            return ProviderTunnelMetrics(
                uploadBytes: Int(bytes.sent),
                downloadBytes: Int(bytes.received)
            )
        }

        return ProviderTunnelMetrics()
    }

    private func applyNetworkSettings(
        profile: ProviderProfile,
        completion: @escaping (Error?) -> Void
    ) {
        if profile.mode == .xrayCore {
            applyXrayNetworkSettings(profile: profile, completion: completion)
            return
        }

        ProviderEventLog.write("applyNetworkSettings begin mode=\(profile.mode.rawValue)")
        ProviderEventLog.write("route bypass evaluation begin")
        let routeHosts: Set<String> = routeBypassHosts(profile: profile)
        ProviderEventLog.write("route bypass evaluation done")
        ProviderEventLog.write("route bypass hosts=\(routeHosts.sorted().joined(separator: ","))")
        let relayIPv4Addresses = Array(Set(routeHosts.flatMap(resolveIPv4))).sorted()
        ProviderEventLog.write("resolved relay IPv4 addresses=\(relayIPv4Addresses.joined(separator: ","))")
        let relayIPv6Addresses = Array(Set(routeHosts.flatMap(resolveIPv6))).sorted()
        ProviderEventLog.write("resolved relay IPv6 addresses=\(relayIPv6Addresses.joined(separator: ","))")
        NSLog("[VCG PacketTunnel] excluding relay IPv4 addresses: %@", relayIPv4Addresses.joined(separator: ","))
        NSLog("[VCG PacketTunnel] excluding relay IPv6 addresses: %@", relayIPv6Addresses.joined(separator: ","))

        let settings = NEPacketTunnelNetworkSettings(
            tunnelRemoteAddress: profile.mode == .dnsTunnel ? "127.0.0.1" : "198.18.0.1"
        )
        settings.mtu = NSNumber(value: profile.mtu)

        let ipv4Address = profile.mode == .dnsTunnel ? unusedPrivateTunnelIPv4Address() : "198.18.0.2"
        let ipv4 = NEIPv4Settings(addresses: [ipv4Address], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        let relayRoutes = relayIPv4Addresses.map {
            NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255")
        }
        let dnsResolverRoutes = profile.mode == .dnsTunnel ? dnsResolverBypassIPv4Addresses(profile: profile).map {
            NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255")
        } : []
        ipv4.excludedRoutes = localIPv4Routes() + relayRoutes + dnsResolverRoutes
        settings.ipv4Settings = ipv4

        let dnsServerList = dnsServers(for: profile)
        if !dnsServerList.isEmpty {
            let dns = NEDNSSettings(servers: dnsServerList)
            dns.matchDomains = [""]
            settings.dnsSettings = dns
        }

        ProviderEventLog.write("setTunnelNetworkSettings begin dns=\(dnsServerList.joined(separator: ",")) mtu=\(profile.mtu)")
        var didCompleteSettings = false
        DispatchQueue.global().asyncAfter(deadline: .now() + 8) {
            if !didCompleteSettings {
                ProviderEventLog.write("setTunnelNetworkSettings still waiting after 8s")
            }
        }
        DispatchQueue.main.async { [weak self] in
            self?.setTunnelNetworkSettings(settings) { error in
                didCompleteSettings = true
                if let error {
                    ProviderEventLog.write("setTunnelNetworkSettings failed: \(String(describing: error))")
                } else {
                    ProviderEventLog.write("setTunnelNetworkSettings completed")
                }
                completion(error)
            }
        }
    }

    private func applyXrayNetworkSettings(
        profile: ProviderProfile,
        completion: @escaping (Error?) -> Void
    ) {
        ProviderEventLog.write("applyXrayNetworkSettings begin")
        let routeHosts = routeBypassHosts(profile: profile)
        ProviderEventLog.write("xray route bypass hosts=\(routeHosts.sorted().joined(separator: ","))")
        let relayIPv4Addresses = Array(Set(routeHosts.flatMap(resolveIPv4))).sorted()
        let relayIPv6Addresses: [String] = []
        ProviderEventLog.write("xray resolved bypass IPv4=\(relayIPv4Addresses.joined(separator: ","))")
        ProviderEventLog.write("xray resolved bypass IPv6=\(relayIPv6Addresses.joined(separator: ","))")

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: profile.mtu)

        let ipv4 = NEIPv4Settings(addresses: [unusedPrivateTunnelIPv4Address()], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        let relayIPv4Routes = relayIPv4Addresses.map {
            NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255")
        }
        ipv4.excludedRoutes = localIPv4Routes() + relayIPv4Routes
        settings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: ["1.1.1.1", "8.8.8.8", "9.9.9.9"])
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns

        ProviderEventLog.write("setTunnelNetworkSettings begin xray-simple mtu=\(profile.mtu)")
        var didCompleteSettings = false
        DispatchQueue.global().asyncAfter(deadline: .now() + 8) {
            if !didCompleteSettings {
                ProviderEventLog.write("setTunnelNetworkSettings xray-simple still waiting after 8s")
            }
        }
        DispatchQueue.main.async { [weak self] in
            self?.setTunnelNetworkSettings(settings) { error in
                didCompleteSettings = true
                if let error {
                    ProviderEventLog.write("setTunnelNetworkSettings xray-simple failed: \(String(describing: error))")
                } else {
                    ProviderEventLog.write("setTunnelNetworkSettings xray-simple completed")
                }
                completion(error)
            }
        }
    }

    private func localIPv4Routes() -> [NEIPv4Route] {
        [
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0")
        ]
    }

    private func unusedPrivateTunnelIPv4Address() -> String {
        let localIPv4Prefixes = Set(localInterfaceIPv4Addresses().compactMap { address -> String? in
            let parts = address.split(separator: ".")
            guard parts.count >= 2 else { return nil }
            return "\(parts[0]).\(parts[1])."
        })

        for secondOctet in 55...89 {
            let prefix = "10.\(secondOctet)."
            if !localIPv4Prefixes.contains(prefix) {
                return "\(prefix)5.2"
            }
        }

        return "10.88.5.2"
    }

    private func localInterfaceIPv4Addresses() -> [String] {
        var addresses: [String] = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else {
            return addresses
        }
        defer { freeifaddrs(ifaddr) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            guard current.pointee.ifa_addr.pointee.sa_family == UInt8(AF_INET) else {
                continue
            }

            var addr = current.pointee.ifa_addr.pointee
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(&addr, socklen_t(addr.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                addresses.append(String(cString: host))
            }
        }

        return addresses
    }

    private func localIPv6Routes() -> [NEIPv6Route] {
        [
            NEIPv6Route(destinationAddress: "::1", networkPrefixLength: NSNumber(value: 128)),
            NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: NSNumber(value: 10))
        ]
    }

    private func appBackupBypassIPv4Addresses() -> [String] {
        Self.appBackupResolverIPv4Addresses
    }

    private func appBackupBypassIPv6Addresses() -> [String] {
        []
    }

    private func dnsResolverBypassIPv4Addresses(profile: ProviderProfile) -> [String] {
        profile.dnsResolversText.split(whereSeparator: { $0.isNewline || $0 == "," || $0 == " " || $0 == "\t" }).compactMap { resolver in
            let host = resolverHost(from: resolver)
            return isIPv4Literal(host) ? host : nil
        }
    }

    private func resolverHost(from resolver: Substring) -> String {
        var value = String(resolver).trimmingCharacters(in: .whitespacesAndNewlines)
        if let slash = value.firstIndex(of: "/") {
            value = String(value[..<slash])
        }
        if value.hasPrefix("["),
           let end = value.firstIndex(of: "]") {
            return String(value[value.index(after: value.startIndex)..<end])
        }
        if value.filter({ $0 == ":" }).count == 1,
           let separator = value.lastIndex(of: ":") {
            return String(value[..<separator])
        }
        return value
    }

    private func dnsServers(for profile: ProviderProfile) -> [String] {
        switch profile.mode {
        case .googleScriptRelay, .psiphonFronting:
            return ["198.18.0.53"]
        case .dnsTunnel:
            return ["198.18.0.53"]
        case .xrayCore:
            return []
        case .mitmFronting:
            return ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
        }
    }

    private func resolvedRelayIPv4Addresses(profile: ProviderProfile) -> [String] {
        let hosts = routeBypassHosts(profile: profile)
        return Array(Set(hosts.flatMap(resolveIPv4))).sorted()
    }

    private func resolvedRelayIPv6Addresses(profile: ProviderProfile) -> [String] {
        let hosts = routeBypassHosts(profile: profile)
        return Array(Set(hosts.flatMap(resolveIPv6))).sorted()
    }

    private func routeBypassHosts(profile: ProviderProfile) -> Set<String> {
        switch profile.mode {
        case .googleScriptRelay:
            return googleRelayHosts(profile: profile)
        case .xrayCore:
            return xrayOutboundHosts(profile: profile)
        case .dnsTunnel:
            return dnsTunnelBypassHosts(profile: profile)
        case .mitmFronting:
            return []
        case .psiphonFronting:
            return psiphonFrontingHosts(profile: profile)
        }
    }

    private func googleRelayHosts(profile: ProviderProfile) -> Set<String> {
        var hosts = Set<String>()
        if let host = URL(string: profile.transportURL.trimmingCharacters(in: .whitespacesAndNewlines))?.host {
            hosts.insert(host)
            if host.contains("script.google.com") {
                hosts.insert("script.googleusercontent.com")
                hosts.insert("www.google.com")
            }
        }

        for deployment in profile.scriptDeployments {
            let value = deployment.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !value.isEmpty else { continue }
            if let host = URL(string: value)?.host {
                hosts.insert(host)
                if host.contains("script.google.com") {
                    hosts.insert("script.googleusercontent.com")
                    hosts.insert("www.google.com")
                }
            } else {
                hosts.insert("script.google.com")
                hosts.insert("script.googleusercontent.com")
                hosts.insert("www.google.com")
            }
        }

        return hosts
    }

    private func xrayOutboundHosts(profile: ProviderProfile) -> Set<String> {
        var hosts = Set<String>()

        switch profile.xrayInput {
        case .url(let value):
            hosts.formUnion(hostsFromShareLink(value))
        case .json(let json):
            hosts.formUnion(hostsFromXrayJSON(json))
        case nil:
            break
        }

        return hosts
    }

    private func dnsTunnelBypassHosts(profile: ProviderProfile) -> Set<String> {
        var hosts = Set<String>()

        if profile.dnsProtocol == .moavXDNS {
            hosts.formUnion(hostsFromXrayJSON(profile.dnsXDNSConfigJSON))
        }

        return hosts
    }

    private func psiphonFrontingHosts(profile: ProviderProfile) -> Set<String> {
        var hosts = Set<String>()
        hosts.formUnion(hostsFromJSONStrings(profile.psiphonConfigJSON))
        hosts.formUnion(hostsFromJSONStrings(profile.psiphonEmbeddedServerEntries))
        return hosts.filter { !$0.isEmpty }
    }

    private func hostsFromJSONStrings(_ value: String) -> Set<String> {
        let pattern = #""((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})""#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
        let nsRange = NSRange(value.startIndex..<value.endIndex, in: value)
        return Set(regex.matches(in: value, range: nsRange).compactMap { match in
            guard match.numberOfRanges > 1,
                  let range = Range(match.range(at: 1), in: value)
            else { return nil }
            return normalizedRouteHost(String(value[range]))
        })
    }

    private func hostsFromShareLink(_ value: String) -> Set<String> {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        let scheme = trimmed.split(separator: ":", maxSplits: 1).first?.lowercased() ?? ""

        if scheme == "vmess",
           let encoded = trimmed.split(separator: "://", maxSplits: 1).last,
           let data = Data(base64Encoded: String(encoded).base64Padded()),
           let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            return Set(["add", "address", "host", "server"].compactMap { key in
                normalizedRouteHost(object[key] as? String)
            })
        }

        if let host = URL(string: trimmed)?.host ?? URLComponents(string: trimmed)?.host,
           let normalized = normalizedRouteHost(host) {
            return [normalized]
        }

        guard let authorityStart = trimmed.range(of: "://")?.upperBound else { return [] }
        let authority = trimmed[authorityStart...]
            .split(separator: "?", maxSplits: 1).first?
            .split(separator: "/", maxSplits: 1).first ?? ""
        let hostPort = authority.split(separator: "@", maxSplits: 1).last.map(String.init) ?? String(authority)

        if hostPort.hasPrefix("["),
           let end = hostPort.firstIndex(of: "]") {
            return Set([normalizedRouteHost(String(hostPort[hostPort.index(after: hostPort.startIndex)..<end]))].compactMap { $0 })
        }

        let host = hostPort.split(separator: ":", maxSplits: 1).first.map(String.init) ?? hostPort
        return Set([normalizedRouteHost(host)].compactMap { $0 })
    }

    private func hostsFromXrayJSON(_ json: String) -> Set<String> {
        guard let data = json.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let outbounds = object["outbounds"] as? [[String: Any]]
        else {
            return []
        }

        var hosts = Set<String>()
        for outbound in outbounds {
            let protocolName = (outbound["protocol"] as? String ?? "").lowercased()
            if ["freedom", "blackhole", "dns"].contains(protocolName) {
                continue
            }
            hosts.formUnion(outboundServerAddresses(outbound))
        }
        return hosts
    }

    private func outboundServerAddresses(_ outbound: [String: Any]) -> Set<String> {
        guard let settings = outbound["settings"] as? [String: Any] else { return [] }
        var hosts = Set<String>()

        if let vnext = settings["vnext"] as? [[String: Any]] {
            for server in vnext {
                if let host = normalizedRouteHost(server["address"] as? String) {
                    hosts.insert(host)
                }
            }
        }

        if let servers = settings["servers"] as? [[String: Any]] {
            for server in servers {
                if let host = normalizedRouteHost(server["address"] as? String) {
                    hosts.insert(host)
                }
            }
        }

        if let host = normalizedRouteHost(settings["address"] as? String) {
            hosts.insert(host)
        }

        return hosts
    }

    private func normalizedRouteHost(_ value: String?) -> String? {
        guard var host = value?.trimmingCharacters(in: .whitespacesAndNewlines), !host.isEmpty else {
            return nil
        }
        if host.hasPrefix("[") && host.hasSuffix("]") {
            host.removeFirst()
            host.removeLast()
        }
        if host.hasSuffix(".") {
            host.removeLast()
        }
        let lowercased = host.lowercased()
        guard !["0.0.0.0", "127.0.0.1", "::1", "localhost"].contains(lowercased) else {
            return nil
        }
        return host
    }

    private func resolveIPv4(host: String) -> [String] {
        if isIPv4Literal(host) {
            return [host]
        }
        if isIPv6Literal(host) {
            return []
        }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP

        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let result else {
            NSLog("[VCG PacketTunnel] failed to resolve relay host %@", host)
            return []
        }
        defer { freeaddrinfo(result) }

        var addresses: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = result
        while let current = cursor {
            var address = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let status = getnameinfo(
                current.pointee.ai_addr,
                socklen_t(current.pointee.ai_addrlen),
                &address,
                socklen_t(address.count),
                nil,
                0,
                NI_NUMERICHOST
            )
            if status == 0 {
                addresses.append(String(cString: address))
            }
            cursor = current.pointee.ai_next
        }
        return addresses
    }

    private func resolveIPv6(host: String) -> [String] {
        if isIPv6Literal(host) {
            return [host]
        }
        if isIPv4Literal(host) {
            return []
        }
        var hints = addrinfo()
        hints.ai_family = AF_INET6
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP

        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let result else {
            NSLog("[VCG PacketTunnel] failed to resolve relay IPv6 host %@", host)
            return []
        }
        defer { freeaddrinfo(result) }

        var addresses: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = result
        while let current = cursor {
            var address = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let status = getnameinfo(
                current.pointee.ai_addr,
                socklen_t(current.pointee.ai_addrlen),
                &address,
                socklen_t(address.count),
                nil,
                0,
                NI_NUMERICHOST
            )
            if status == 0 {
                addresses.append(String(cString: address))
            }
            cursor = current.pointee.ai_next
        }
        return addresses
    }

    private func isIPv4Literal(_ host: String) -> Bool {
        var address = in_addr()
        return host.withCString { inet_pton(AF_INET, $0, &address) == 1 }
    }

    private func isIPv6Literal(_ host: String) -> Bool {
        var address = in6_addr()
        return host.withCString { inet_pton(AF_INET6, $0, &address) == 1 }
    }

    private func startXray(profile: ProviderProfile) async throws {
        guard let xrayInput = profile.xrayInput else {
            throw PacketTunnelError.missingXrayConfiguration
        }

        try await startXray(profile: profile, input: xrayInput, configFileName: "xray-final.json")
    }

    private func startXray(profile: ProviderProfile, input xrayInput: XrayInput, configFileName: String) async throws {

        guard let dataDir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            throw PacketTunnelError.missingDataDirectory
        }

        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)

        let finalConfigPath = dataDir.appendingPathComponent(configFileName)
        let tunnel = XRayTunnel(packetFlow: packetFlow)
        xrayTunnel = tunnel

        let config: XrayIntermediateConfig = switch xrayInput {
        case .json(let json):
            .json(json)
        case .url(let url):
            .url(url)
        }

        let sniffing = SniffingConfiguration(
            destOverride: ["http", "tls", "quic"],
            enabled: true,
            routeOnly: false,
            domainsExcluded: [],
            metadataOnly: false
        )

        try await tunnel.run(
            dataDir: dataDir,
            config: config,
            finalConfigPath: finalConfigPath,
            inboundSniffing: sniffing
        )
    }

    private func startDNSTunnel(profile: ProviderProfile) async throws {
        switch profile.dnsProtocol {
        case .moavXDNS:
            guard let dnsInput = profile.dnsXrayInput else {
                throw PacketTunnelError.missingDNSConfiguration
            }
            try await startXray(profile: profile, input: dnsInput, configFileName: "dns-xdns-final.json")
        case .masterDNS, .dnstt, .slipstream:
            guard let dataDir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
                throw PacketTunnelError.missingDataDirectory
            }

            try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)

            let tunnel = DNSRelayTunnel(packetFlow: packetFlow)
            dnsRelayTunnel = tunnel
            try await tunnel.start(profile: profile, dataDir: dataDir)
        }
    }

    private func startGoogleScriptRelay(profile: ProviderProfile) async throws {
        guard let dataDir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            throw PacketTunnelError.missingDataDirectory
        }

        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)

        let finalConfigPath = dataDir.appendingPathComponent("google-relay-xray-final.json")
        let tunnel = GoogleScriptRelayTunnel(packetFlow: packetFlow)
        googleRelayTunnel = tunnel
        try await tunnel.start(profile: profile, dataDir: dataDir, finalConfigPath: finalConfigPath)
    }

    private func startPsiphonFronting(profile: ProviderProfile) async throws {
        guard let dataDir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            throw PacketTunnelError.missingDataDirectory
        }

        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)

        let tunnel = PsiphonFrontingTunnel(packetFlow: packetFlow)
        psiphonTunnel = tunnel
        try await tunnel.start(profile: profile, dataDir: dataDir)
    }
}

private extension String {
    func base64Padded() -> String {
        let remainder = count % 4
        guard remainder != 0 else { return self }
        return self + String(repeating: "=", count: 4 - remainder)
    }
}
