import Foundation
import NetworkExtension

enum TunnelControllerError: Error, LocalizedError {
    case missingBundleIdentifier
    case missingXrayConfiguration
    case invalidXrayShareLink
    case invalidXrayJSON
    case missingRelayTransport
    case missingRelayAuth
    case placeholderRelayAuth
    case invalidTunnelKey
    case placeholderTunnelKey
    case missingDNSConfiguration
    case unsupportedDNSTransport(String)
    case mitmCoreNotLinked
    case missingPsiphonConfig
    case missingPsiphonServerEntries
    case missingTunnelManager
    case tunnelStopTimedOut
    case preferenceOperationTimedOut(String)

    var errorDescription: String? {
        switch self {
        case .missingBundleIdentifier:
            "The app bundle identifier is missing."
        case .missingXrayConfiguration:
            "Add a config link or JSON config before connecting."
        case .invalidXrayShareLink:
            "Config link must start with vless://, vmess://, trojan://, ss://, or socks://."
        case .invalidXrayJSON:
            "Config JSON must be valid JSON."
        case .missingRelayTransport:
            "A real Apps Script /exec URL must be baked into this test build before connecting."
        case .missingRelayAuth:
            "Add the Worker auth token before connecting."
        case .placeholderRelayAuth:
            "Replace the sample Worker auth token before connecting."
        case .invalidTunnelKey:
            "Tunnel key must be exactly 64 hex characters."
        case .placeholderTunnelKey:
            "Replace the sample tunnel key before connecting."
        case .missingDNSConfiguration:
            "Add the DNS tunnel domain, resolver list, and selected DNS transport credential before connecting."
        case .unsupportedDNSTransport(let name):
            "\(name) is separated from the Vibe transport now, but its native engine is not linked into this build yet."
        case .mitmCoreNotLinked:
            "Pure MITM is separated from the Vibe transport now, but its packet transport engine is not linked into this build yet."
        case .missingPsiphonConfig:
            "Add the Shirokhorshid/Psiphon config JSON before connecting."
        case .missingPsiphonServerEntries:
            "Add Shirokhorshid/Psiphon embedded server entries before connecting."
        case .missingTunnelManager:
            "The VPN profile was not installed."
        case .tunnelStopTimedOut:
            "The previous VPN session is still stuck in iOS. Reset the VibeCodeGit VPN profile and try again."
        case .preferenceOperationTimedOut(let operation):
            "\(operation) timed out. iOS may be waiting for the VPN permission prompt."
        }
    }
}

@MainActor
final class TunnelController {
    static let shared = TunnelController()

    var onStatusChange: (@MainActor (TunnelStatus) -> Void)?

    private let tunnelName = "VibeCodeGit VPN"
    private let managerSchemaVersion = "2026-05-24-vpn-profile-5"
    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?

    private init() {
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] note in
            guard let connection = note.object as? NEVPNConnection else { return }
            let status = TunnelStatus(connection.status)
            Task { @MainActor [weak self] in
                self?.onStatusChange?(status)
            }
        }
    }

    deinit {
        if let observer {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    func prepare() async {
        NSLog("[VCG] load tunnel manager")
        do {
            manager = try await loadOrCreateManager()
            NSLog("[VCG] tunnel manager loaded=%@", manager == nil ? "false" : "true")
            if let status = manager?.connection.status {
                onStatusChange?(TunnelStatus(status))
            }
        } catch {
            NSLog("[VCG] tunnel manager load failed: %@", String(describing: error))
            onStatusChange?(.failed(error.localizedDescription))
        }
    }

    func start(profile: RelayProfile) async throws {
        NSLog("[VCG] start requested mode=%@", profile.mode.rawValue)
        try await stopActiveTunnelBeforeStartIfNeeded()
        try await install(profile: profile)

        guard let manager else {
            throw TunnelControllerError.missingTunnelManager
        }

        try manager.connection.startVPNTunnel()
        NSLog("[VCG] startVPNTunnel returned")
        onStatusChange?(.connecting)
    }

    private func stopActiveTunnelBeforeStartIfNeeded() async throws {
        let activeManager: NETunnelProviderManager
        if let manager {
            activeManager = manager
        } else {
            activeManager = try await loadOrCreateManager()
            manager = activeManager
        }

        switch activeManager.connection.status {
        case .connected, .connecting, .reasserting, .disconnecting:
            activeManager.connection.stopVPNTunnel()
            for _ in 0..<20 {
                try? await Task.sleep(nanoseconds: 250_000_000)
                let status = activeManager.connection.status
                if status == .disconnected || status == .invalid {
                    return
                }
            }
            throw TunnelControllerError.tunnelStopTimedOut
        default:
            return
        }
    }

    func install(profile: RelayProfile) async throws {
        NSLog("[VCG] install requested mode=%@", profile.mode.rawValue)
        try validate(profile)
        NSLog("[VCG] profile validation passed")

        let manager = try await configuredManager(profile: profile)
        try await save(manager)
        NSLog("[VCG] manager saved")
        try await load(manager)
        NSLog("[VCG] manager reloaded")
        self.manager = manager
    }

    private func validate(_ profile: RelayProfile) throws {
        switch profile.mode {
        case .xrayCore:
            let shareLink = profile.activeCoreShareLink.trimmingCharacters(in: .whitespacesAndNewlines)
            let configJSON = profile.activeCoreConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines)
            if shareLink.isEmpty, configJSON.isEmpty {
                throw TunnelControllerError.missingXrayConfiguration
            }
            if !configJSON.isEmpty {
                guard let data = configJSON.data(using: .utf8) else {
                    throw TunnelControllerError.invalidXrayJSON
                }
                do {
                    _ = try JSONSerialization.jsonObject(with: data)
                } catch {
                    throw TunnelControllerError.invalidXrayJSON
                }
            }
            if !shareLink.isEmpty {
                let scheme = shareLink.split(separator: ":", maxSplits: 1).first?.lowercased() ?? ""
                let allowedSchemes = ["vless", "vmess", "trojan", "ss", "socks"]
                if !allowedSchemes.contains(scheme) {
                    throw TunnelControllerError.invalidXrayShareLink
                }
            }
        case .googleScriptRelay:
            let transportURL = profile.transportURL.trimmingCharacters(in: .whitespacesAndNewlines)
            let deployments = profile.scriptDeployments
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty && !$0.contains("your-deployment-id") && !$0.contains("CHANGE_ME") && !$0.contains("MISSING_GOOGLE_APPS_SCRIPT_DEPLOYMENT") }
            if transportURL.isEmpty ||
                transportURL.contains("your-deployment-id") ||
                transportURL.contains("CHANGE_ME") ||
                transportURL.contains("MISSING_GOOGLE_APPS_SCRIPT_DEPLOYMENT") {
                if deployments.isEmpty {
                    throw TunnelControllerError.missingRelayTransport
                }
            }

            let relayAuth = profile.relayAuth.trimmingCharacters(in: .whitespacesAndNewlines)
            if relayAuth.isEmpty {
                throw TunnelControllerError.missingRelayAuth
            }
            if relayAuth == "change-me-relay-auth" || relayAuth.contains("CHANGE_ME") {
                throw TunnelControllerError.placeholderRelayAuth
            }

            let tunnelKey = profile.tunnelKeyHex.trimmingCharacters(in: .whitespacesAndNewlines)
            if tunnelKey.contains("CHANGE_ME") {
                throw TunnelControllerError.placeholderTunnelKey
            }
            let isHex = tunnelKey.allSatisfy { character in
                character.isNumber || ("a"..."f").contains(character) || ("A"..."F").contains(character)
            }
            if tunnelKey.count != 64 || !isHex {
                throw TunnelControllerError.invalidTunnelKey
            }
        case .dnsTunnel:
            let domain = profile.dnsTunnelDomain.trimmingCharacters(in: .whitespacesAndNewlines)
            let resolvers = profile.dnsResolversText.trimmingCharacters(in: .whitespacesAndNewlines)
            if domain.isEmpty || resolvers.isEmpty {
                throw TunnelControllerError.missingDNSConfiguration
            }

            switch profile.dnsProtocol {
            case .moavXDNS:
                let configJSON = profile.dnsXDNSConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines)
                guard let data = configJSON.data(using: .utf8),
                      (try? JSONSerialization.jsonObject(with: data)) != nil
                else {
                    throw TunnelControllerError.invalidXrayJSON
                }
            case .masterDNS, .dnstt:
                if profile.dnsEncryptionKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    throw TunnelControllerError.missingDNSConfiguration
                }
            case .slipstream:
                throw TunnelControllerError.unsupportedDNSTransport(profile.dnsProtocol.title)
            }
        case .mitmFronting:
            throw TunnelControllerError.mitmCoreNotLinked
        case .psiphonFronting:
            let config = profile.psiphonConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !config.isEmpty else {
                throw TunnelControllerError.missingPsiphonConfig
            }
            guard let data = config.data(using: .utf8),
                  (try? JSONSerialization.jsonObject(with: data)) != nil
            else {
                throw TunnelControllerError.missingPsiphonConfig
            }
            if profile.psiphonEmbeddedServerEntries.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                throw TunnelControllerError.missingPsiphonServerEntries
            }
        }
    }

    func stop() async {
        if manager == nil {
            manager = try? await loadOrCreateManager()
        }
        manager?.connection.stopVPNTunnel()
        onStatusChange?(.disconnected)
    }

    func resetVibeCodeGitManagers() async {
        do {
            let managers = try await loadAllManagers()
            for manager in managers where manager.localizedDescription == tunnelName {
                manager.connection.stopVPNTunnel()
                try await remove(manager)
            }
            manager = nil
            onStatusChange?(.disconnected)
        } catch {
            NSLog("[VCG] tunnel manager reset failed: %@", String(describing: error))
            onStatusChange?(.failed(error.localizedDescription))
        }
    }

    func currentStatus() async -> TunnelStatus {
        if manager == nil {
            manager = try? await loadOrCreateManager()
        }
        guard let status = manager?.connection.status else {
            return .disconnected
        }
        return TunnelStatus(status)
    }

    func fetchMetrics(quotaBudget: Int) async throws -> RelayMetrics {
        guard let session = manager?.connection as? NETunnelProviderSession else {
            return RelayMetrics(quotaBudget: quotaBudget)
        }

        let response: Data? = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data?, Error>) in
            let lock = NSLock()
            var didResume = false
            func finish(_ result: Result<Data?, Error>) {
                lock.lock()
                guard !didResume else {
                    lock.unlock()
                    return
                }
                didResume = true
                lock.unlock()

                switch result {
                case .success(let data):
                    continuation.resume(returning: data)
                case .failure(let error):
                    continuation.resume(throwing: error)
                }
            }

            DispatchQueue.global().asyncAfter(deadline: .now() + 5) {
                finish(.success(nil))
            }

            do {
                try session.sendProviderMessage(Data("metrics".utf8)) { data in
                    finish(.success(data))
                }
            } catch {
                finish(.failure(error))
            }
        }

        guard let response else {
            return RelayMetrics(quotaBudget: quotaBudget)
        }

        let providerMetrics = try JSONDecoder().decode(ProviderMetrics.self, from: response)
        return RelayMetrics(
            requestsToday: providerMetrics.requestsToday,
            quotaBudget: quotaBudget,
            uploadBytes: providerMetrics.uploadBytes,
            downloadBytes: providerMetrics.downloadBytes,
            latencyMS: providerMetrics.latencyMS,
            packetReadCount: providerMetrics.packetReadCount ?? 0,
            packetReadBytes: providerMetrics.packetReadBytes ?? 0,
            packetWriteCount: providerMetrics.packetWriteCount ?? 0,
            packetWriteBytes: providerMetrics.packetWriteBytes ?? 0,
            udpDropCount: providerMetrics.udpDropCount ?? 0,
            ipv6DropCount: providerMetrics.ipv6DropCount ?? 0
        )
    }

    func runProviderSelfTest() async throws -> [StageTestResult] {
        guard let session = manager?.connection as? NETunnelProviderSession else {
            return [
                StageTestResult(
                    id: "provider_goose",
                    title: "PacketTunnel Goose -> Internet",
                    status: .blocked,
                    detail: "PacketTunnel session is not available.",
                    latencyMS: nil
                ),
                StageTestResult(
                    id: "provider_socks",
                    title: "Provider SOCKS -> Goose -> Internet",
                    status: .blocked,
                    detail: "PacketTunnel session is not available.",
                    latencyMS: nil
                )
            ]
        }

        let response: ProviderMessageResponse = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<ProviderMessageResponse, Error>) in
            let lock = NSLock()
            var didResume = false
            func finish(_ result: Result<ProviderMessageResponse, Error>) {
                lock.lock()
                guard !didResume else {
                    lock.unlock()
                    return
                }
                didResume = true
                lock.unlock()

                switch result {
                case .success(let response):
                    continuation.resume(returning: response)
                case .failure(let error):
                    continuation.resume(throwing: error)
                }
            }

            DispatchQueue.global().asyncAfter(deadline: .now() + 12) {
                finish(.success(.timedOut))
            }

            do {
                try session.sendProviderMessage(Data("selftest".utf8)) { data in
                    finish(.success(.data(data)))
                }
            } catch {
                finish(.failure(error))
            }
        }

        switch response {
        case .timedOut:
            return [
                StageTestResult(
                    id: "provider_goose",
                    title: "PacketTunnel Goose -> Internet",
                    status: .failed,
                    detail: "PacketTunnel self-test timed out; continuing with app traffic tests.",
                    latencyMS: nil
                ),
                StageTestResult(
                    id: "provider_socks",
                    title: "Provider SOCKS -> Goose -> Internet",
                    status: .failed,
                    detail: "PacketTunnel self-test timed out; continuing with app traffic tests.",
                    latencyMS: nil
                )
            ]
        case .data(let data):
            guard let data else {
                return [
                    StageTestResult(
                        id: "provider_goose",
                        title: "PacketTunnel Goose -> Internet",
                        status: .failed,
                        detail: "PacketTunnel returned no self-test data.",
                        latencyMS: nil
                    ),
                    StageTestResult(
                        id: "provider_socks",
                        title: "Provider SOCKS -> Goose -> Internet",
                        status: .failed,
                        detail: "PacketTunnel returned no self-test data.",
                        latencyMS: nil
                    )
                ]
            }

            let report = try JSONDecoder().decode(ProviderSelfTestReport.self, from: data)
            return report.stages.map {
                StageTestResult(
                    id: $0.id,
                    title: $0.title,
                    status: $0.status,
                    detail: $0.detail,
                    latencyMS: $0.latencyMS
                )
            }
        }
    }

    private func loadOrCreateManager() async throws -> NETunnelProviderManager {
        let managers = try await loadAllManagers()
        let expectedProviderBundleIdentifier = try packetTunnelBundleIdentifier()
        let namedManagers = managers.filter { $0.localizedDescription == tunnelName }
        let matchingManagers = namedManagers.filter { manager in
            guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else {
                return false
            }
            let schemaVersion = proto.providerConfiguration?["managerSchemaVersion"] as? String
            return proto.providerBundleIdentifier == expectedProviderBundleIdentifier &&
                schemaVersion == managerSchemaVersion
        }

        if let existing = matchingManagers.first {
            for staleManager in namedManagers where staleManager !== existing {
                staleManager.connection.stopVPNTunnel()
                try? await remove(staleManager)
            }
            return existing
        }

        if let reusable = namedManagers.first(where: { manager in
            guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else {
                return false
            }
            return proto.providerBundleIdentifier == expectedProviderBundleIdentifier
        }) {
            for staleManager in namedManagers where staleManager !== reusable {
                staleManager.connection.stopVPNTunnel()
                try? await remove(staleManager)
            }
            return reusable
        }

        for staleManager in namedManagers {
            staleManager.connection.stopVPNTunnel()
            try? await remove(staleManager)
        }

        return NETunnelProviderManager()
    }

    private func configuredManager(profile: RelayProfile) async throws -> NETunnelProviderManager {
        let manager = try await loadOrCreateManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = try packetTunnelBundleIdentifier()
        proto.serverAddress = profile.displayName
        var providerConfiguration = profile.providerConfiguration
        providerConfiguration["managerSchemaVersion"] = managerSchemaVersion as NSString
        proto.providerConfiguration = providerConfiguration

        manager.localizedDescription = tunnelName
        manager.protocolConfiguration = proto
        manager.isEnabled = true
        return manager
    }

    private func packetTunnelBundleIdentifier() throws -> String {
        guard let bundleIdentifier = Bundle.main.bundleIdentifier else {
            throw TunnelControllerError.missingBundleIdentifier
        }
        return "\(bundleIdentifier).PacketTunnel"
    }

    private func loadAllManagers() async throws -> [NETunnelProviderManager] {
        try await withCheckedThrowingContinuation { continuation in
            NETunnelProviderManager.loadAllFromPreferences { managers, error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: managers ?? [])
                }
            }
        }
    }

    private func save(_ manager: NETunnelProviderManager) async throws {
        try await runPreferenceOperation("Saving VPN profile") { completion in
            manager.saveToPreferences(completionHandler: completion)
        }
    }

    private func load(_ manager: NETunnelProviderManager) async throws {
        try await runPreferenceOperation("Loading VPN profile") { completion in
            manager.loadFromPreferences(completionHandler: completion)
        }
    }

    private func runPreferenceOperation(
        _ name: String,
        operation: (@escaping @Sendable (Error?) -> Void) -> Void
    ) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let lock = NSLock()
            var didResume = false

            func finish(_ result: Result<Void, Error>) {
                lock.lock()
                guard !didResume else {
                    lock.unlock()
                    return
                }
                didResume = true
                lock.unlock()

                switch result {
                case .success:
                    continuation.resume()
                case .failure(let error):
                    continuation.resume(throwing: error)
                }
            }

            DispatchQueue.global().asyncAfter(deadline: .now() + 30) {
                finish(.failure(TunnelControllerError.preferenceOperationTimedOut(name)))
            }

            operation { error in
                if let error {
                    finish(.failure(error))
                } else {
                    finish(.success(()))
                }
            }
        }
    }

    private func remove(_ manager: NETunnelProviderManager) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            manager.removeFromPreferences { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }
}

private enum ProviderMessageResponse {
    case data(Data?)
    case timedOut
}

private struct ProviderMetrics: Decodable {
    let requestsToday: Int
    let uploadBytes: Int
    let downloadBytes: Int
    let latencyMS: Int
    let packetReadCount: Int?
    let packetReadBytes: Int?
    let packetWriteCount: Int?
    let packetWriteBytes: Int?
    let udpDropCount: Int?
    let ipv6DropCount: Int?
}

private struct ProviderSelfTestReport: Decodable {
    let stages: [ProviderSelfTestStage]
}

private struct ProviderSelfTestStage: Decodable {
    let id: String
    let title: String
    let status: StageStatus
    let detail: String
    let latencyMS: Int?
}

extension TunnelStatus {
    init(_ vpnStatus: NEVPNStatus) {
        switch vpnStatus {
        case .connected:
            self = .connected
        case .connecting, .reasserting:
            self = .connecting
        case .disconnecting, .disconnected, .invalid:
            self = .disconnected
        @unknown default:
            self = .disconnected
        }
    }
}
