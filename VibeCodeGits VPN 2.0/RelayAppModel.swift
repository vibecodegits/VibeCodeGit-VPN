import Foundation
import Combine
import Network

@MainActor
final class RelayAppModel: ObservableObject {
    @Published var profile: RelayProfile = .sample
    @Published var status: TunnelStatus = .disconnected
    @Published var metrics = RelayMetrics()
    @Published var stageTests = StageTestResult.plan(for: .appsScript)
    @Published var scannerTests = StageTestResult.plan(for: .sniIPScan)
    @Published var resolverScannerTests = StageTestResult.resolverScanPlan
    @Published var selectedTransport: TransportTab = .appsScript
    @Published var connectedTransport: TransportTab?
    @Published var internetHealth: LinkHealth = .unknown
    @Published var backupRouteHealth: LinkHealth = .unknown
    @Published var showsDetailedLog = false
    @Published var isRunningStageTests = false
    @Published var isRunningScanner = false
    @Published var isRunningResolverScanner = false
    @Published var logs: [String] = [
        "Apps Script route is active for this build.",
        "Route: iPhone -> Goose -> Apps Script -> VPS Worker -> Goose Server -> Internet.",
        "Stage tests report the failing hop."
    ]

    private let tunnelController = TunnelController.shared
    private var statsTask: Task<Void, Never>?
    private var connectAfterStageTests = false
    private var runProviderTestWhenConnected = false
    private var isRunningConnectedStageTests = false
    private var pendingTransport: TransportTab?
    private var didAttemptLaunchProfileInstall = false
    private var healthTask: Task<Void, Never>?
    private var lastInternetHealthCheck: Date?
    private var lastBackupHealthCheck: Date?
    private let healthRefreshInterval: TimeInterval = 600

    init() {
        tunnelController.onStatusChange = { [weak self] status in
            guard let self else { return }
            self.status = status
            switch status {
            case .connected:
                metrics.latencyMS = 0
                appendLog("Packet tunnel is active.")
                if connectedTransport == nil {
                    connectedTransport = pendingTransport ?? inferredTransportForCurrentProfile()
                }
                pendingTransport = connectedTransport
                startStats()
                if runProviderTestWhenConnected == true {
                    runProviderStageFromConnection()
                }
            case .connecting:
                if connectedTransport == nil {
                    connectedTransport = pendingTransport ?? inferredTransportForCurrentProfile()
                }
                appendLog("Starting packet tunnel...")
            case .disconnected:
                connectedTransport = nil
                pendingTransport = nil
                statsTask?.cancel()
                statsTask = nil
            case .failed(let message):
                if connectedTransport == nil {
                    connectedTransport = pendingTransport ?? inferredTransportForCurrentProfile()
                }
                appendLog(message)
            }
        }

        Task {
            NSLog("[VCG] prepare requested")
            await tunnelController.prepare()
            NSLog("[VCG] prepare completed")
            let currentStatus = await tunnelController.currentStatus()
            status = currentStatus
            startHealthMonitor()
            #if DEBUG
            if Self.shouldRunMasterDNSDeviceTest {
                NSLog("[VCG] debug MasterDNS device test requested")
                await runMasterDNSDeviceTest()
                return
            }
            if Self.shouldRunHcaptchaSNITest {
                NSLog("[VCG] debug hCaptcha SNI test requested")
                await runHcaptchaSNITest()
                return
            }
            if Self.shouldRunAutomatedTransportSweep {
                NSLog("[VCG] debug transport sweep requested")
                await runAutomatedTransportSweep()
                return
            }
            if currentStatus.isConnected {
                NSLog("[VCG] debug connected startup; running connected checks without stopping tunnel")
                await runConnectedStageTests()
            } else {
                await installLaunchProfileIfPossible()
            }
            #else
            await installLaunchProfileIfPossible()
            #endif
        }
    }

    deinit {
        healthTask?.cancel()
    }

    private func installLaunchProfileIfPossible() async {
        guard !didAttemptLaunchProfileInstall, !status.isConnected else { return }
        didAttemptLaunchProfileInstall = true
        if !canConnectSelectedTransport {
            selectedTransport = .appsScript
            stageTests = StageTestResult.plan(for: .appsScript)
        }
        normalizeProfile()
        do {
            try await tunnelController.install(profile: profile)
            appendLog("VPN profile is ready.")
        } catch {
            appendLog("VPN profile setup needs attention: \(error.localizedDescription)")
        }
    }

    private func inferredTransportForCurrentProfile() -> TransportTab {
        switch profile.mode {
        case .googleScriptRelay:
            return .appsScript
        case .xrayCore:
            if selectedTransport == .vibeCore {
                return selectedTransport
            }
            return .vibeCore
        case .dnsTunnel:
            return .dns
        case .mitmFronting:
            return .mitm
        case .psiphonFronting:
            return .shirokhorshid
        }
    }

    private func runProviderStageFromConnection() {
        Task {
            await runConnectedStageTests()
        }
    }

    private func runConnectedStageTests() async {
        guard !isRunningConnectedStageTests else { return }
        isRunningConnectedStageTests = true
        runProviderTestWhenConnected = false
        defer {
            isRunningConnectedStageTests = false
            writeStageTestReport()
        }

        updateStage("provider_goose", status: .running, detail: "Asking PacketTunnel to run Goose HTTP test...", latencyMS: nil)
        updateStage("provider_socks", status: .running, detail: "Asking PacketTunnel to test local SOCKS -> Goose...", latencyMS: nil)
        await runProviderSelfTest()
        await runVPNInternetStages()
        await runVPNStabilityStage()
        if let latestMetrics = try? await tunnelController.fetchMetrics(quotaBudget: metrics.quotaBudget) {
            metrics = latestMetrics
        }
    }

    private func waitForConnectedStageTests() async {
        for _ in 0..<50 {
            let currentStatus = await tunnelController.currentStatus()
            status = currentStatus
            if currentStatus.isConnected {
                if isRunningConnectedStageTests {
                    await waitForConnectedStageRunToFinish(timeoutSeconds: 90)
                    return
                }
                await runConnectedStageTests()
                return
            }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }

        runProviderTestWhenConnected = false
        let detail = "VPN did not reach connected status after startVPNTunnel."
        updateStage("provider_goose", status: .failed, detail: detail, latencyMS: nil)
        updateStage("provider_socks", status: .blocked, detail: detail, latencyMS: nil)
        updateStage("vpn_ip_urlsession", status: .blocked, detail: detail, latencyMS: nil)
        updateStage("vpn_domain_urlsession", status: .blocked, detail: detail, latencyMS: nil)
        updateStage("ipv6_bypass_guard", status: .blocked, detail: detail, latencyMS: nil)
        updateStage("vpn_stability", status: .blocked, detail: detail, latencyMS: nil)
    }

    func connect() {
        guard status != .connecting else { return }
        guard canConnectSelectedTransport else {
            appendLog("\(selectedTransport.title) is a configuration view, not a connectable VPN transport.")
            return
        }
        let transport = selectedTransport
        status = .connecting
        pendingTransport = transport
        connectedTransport = transport
        normalizeProfile()
        appendLog("Starting \(transport.title) profile...")

        Task {
            do {
                let startProfile = try await profilePreparedForTunnelStart(profile)
                try await tunnelController.start(profile: startProfile)
            } catch {
                if pendingTransport == nil {
                    pendingTransport = transport
                }
                connectedTransport = transport
                status = .failed(error.localizedDescription)
                appendLog(error.localizedDescription)
            }
        }
    }

    func disconnect() {
        statsTask?.cancel()
        statsTask = nil
        Task {
            await tunnelController.stop()
            if profile.mode == .dnsTunnel, profile.dnsProtocol == .masterDNS {
                await MasterDNSBackupClient.shared.stop()
            }
            appendLog("Tunnel stop requested.")
        }
    }

    func saveProfile() {
        guard canConnectSelectedTransport else {
            appendLog("\(selectedTransport.title) does not install a VPN profile yet.")
            return
        }
        normalizeProfile()
        appendLog("Installing \(selectedTransport.title) VPN profile...")

        Task {
            do {
                try await tunnelController.install(profile: profile)
                appendLog("VPN profile installed. You can connect now.")
            } catch {
                status = .failed(error.localizedDescription)
                appendLog(error.localizedDescription)
            }
        }
    }

    func resetVPNSettings() {
        appendLog("Resetting the VibeCodeGit VPN profile...")
        Task {
            await tunnelController.resetVibeCodeGitManagers()
            if !canConnectSelectedTransport {
                selectedTransport = .appsScript
                stageTests = StageTestResult.plan(for: .appsScript)
            }
            normalizeProfile()
            do {
                try await tunnelController.install(profile: profile)
                appendLog("Fresh VPN profile installed.")
            } catch {
                status = .failed(error.localizedDescription)
                appendLog(error.localizedDescription)
            }
        }
    }

    func writeSupportReport() {
        guard let directory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            appendLog("Could not open the app Documents folder for log export.")
            return
        }

        let report = SupportReport(
            generatedAt: ISO8601DateFormatter().string(from: Date()),
            selectedTransport: selectedTransport.rawValue,
            connectedTransport: connectedTransport?.rawValue,
            status: status.title,
            internetHealth: internetHealth.reportLabel,
            backupRouteHealth: backupRouteHealth.reportLabel,
            profile: SafeProfileSnapshot(profile: profile),
            stages: stageTests,
            scannerStages: scannerTests,
            resolverStages: resolverScannerTests,
            metrics: metrics,
            logs: logs
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        do {
            let data = try encoder.encode(report)
            try data.write(to: directory.appendingPathComponent("support-report.json"), options: .atomic)
            appendLog("Support report saved as support-report.json.")
        } catch {
            appendLog("Support report failed: \(error.localizedDescription)")
        }
    }

    func refreshReachability(force: Bool = false) {
        refreshInternetHealth(force: force)
        refreshBackupRouteHealth(force: force)
    }

    func refreshInternetHealth(force: Bool = false) {
        guard !internetHealth.isChecking else { return }
        if !force, let lastInternetHealthCheck, Date().timeIntervalSince(lastInternetHealthCheck) < healthRefreshInterval {
            return
        }
        internetHealth = .checking
        Task {
            let result = await cloudflareReachability()
            lastInternetHealthCheck = Date()
            internetHealth = result
            NSLog("[VCG] internet health: %@", result.reportLabel)
        }
    }

    func refreshBackupRouteHealth(force: Bool = false) {
        guard !backupRouteHealth.isChecking else { return }
        if !force, let lastBackupHealthCheck, Date().timeIntervalSince(lastBackupHealthCheck) < healthRefreshInterval {
            return
        }
        backupRouteHealth = .checking
        Task {
            let result = await masterDNSBackupReachability()
            lastBackupHealthCheck = Date()
            backupRouteHealth = result
            NSLog("[VCG] backup health: %@", result.reportLabel)
        }
    }

    private func startHealthMonitor() {
        guard healthTask == nil else { return }
        refreshReachability(force: true)
        healthTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 600_000_000_000)
                self?.refreshReachability(force: true)
            }
        }
    }

    func addDeployment() {
        profile.scriptDeployments.append("")
    }

    func removeDeployment(at offsets: IndexSet) {
        for index in offsets.sorted(by: >) {
            profile.scriptDeployments.remove(at: index)
        }
    }

    func runStageTests() {
        guard !isRunningStageTests else { return }
        let transport = selectedTransport
        normalizeProfile()
        runProviderTestWhenConnected = false
        isRunningStageTests = true
        stageTests = StageTestResult.plan(for: transport).map {
            StageTestResult(id: $0.id, title: $0.title, status: .running, detail: "Running...", latencyMS: nil)
        }
        if status.isConnected {
            appendLog("Running connected stage tests without stopping packet tunnel...")
        } else {
            appendLog("Running phone stage tests...")
        }

        Task {
            switch transport {
            case .appsScript:
                await runAppStageTests()
            case .vibeCore:
                await runVibeCoreStageTests()
            case .sniIPScan:
                await runScanStageTests()
            case .dns:
                await runDNSTransportStageTests()
            case .mitm:
                await runMITMStageTests()
            case .shirokhorshid:
                await runPsiphonStageTests()
            }
            isRunningStageTests = false
            appendLog("Stage tests completed.")
        }
    }

    func runScanner() {
        guard !isRunningScanner else { return }
        syncDiscoveryWithSelectedTransport()
        isRunningScanner = true
        scannerTests = StageTestResult.plan(for: .sniIPScan).map {
            StageTestResult(id: $0.id, title: $0.title, status: .running, detail: "Running...", latencyMS: nil)
        }
        appendLog("Running scanner discovery...")

        Task {
            let summary = await runScannerStageTests()
            applyDiscoverySummary(summary)
            isRunningScanner = false
            appendLog("Scanner discovery completed.")
        }
    }

    func runResolverScanner() {
        guard !isRunningResolverScanner else { return }
        isRunningResolverScanner = true
        resolverScannerTests = StageTestResult.resolverScanPlan.map {
            StageTestResult(id: $0.id, title: $0.title, status: .running, detail: "Running...", latencyMS: nil)
        }
        appendLog("Running DNS resolver discovery...")

        Task {
            await runResolverScannerStageTests()
            isRunningResolverScanner = false
            appendLog("Resolver discovery completed.")
        }
    }

    func applyDNSProtocolDefaults() {
        if selectedTransport == .dns {
            profile.applyDNSRuntimeDefaults()
        } else {
            profile.applyDNSProtocolDefaults()
        }
        stageTests = StageTestResult.plan(for: selectedTransport)
        resolverScannerTests = StageTestResult.resolverScanPlan
    }

    func applyScanProviderDefaults() {
        profile.applyScanProviderDefaults()
        scannerTests = StageTestResult.plan(for: .sniIPScan)
    }

    func syncDiscoveryWithSelectedTransport() {
        guard selectedTransport.supportsCDNDiscovery else { return }
        let previous = profile.scanProvider
        profile.applyDetectedScanProviderIfSafe()
        if previous != profile.scanProvider {
            appendLog("Discovery CDN set to \(profile.scanProvider.title) from the selected config.")
        }
        scannerTests = StageTestResult.plan(for: .sniIPScan)
    }

    private func applyDiscoverySummary(_ summary: CDNScanSummary) {
        guard selectedTransport.supportsCDNDiscovery, summary.successCount > 0 else { return }
        if let bestSNI = summary.bestSNI {
            promoteScanSNI(bestSNI)
        }

        switch selectedTransport {
        case .vibeCore:
            if let bestIP = summary.bestIP {
                profile.coreEndpointOverride = bestIP
            }
            if profile.activeCoreIsSpoofable {
                profile.sniSpoofingEnabled = true
            }
            appendLog("Discovery feed applied to Vibe: \(summary.bestIP ?? "config host") + \(summary.bestSNI ?? "current SNI").")
        case .shirokhorshid:
            appendLog("Discovery feed is ready for Shirokhorshid fronting: \(summary.bestIP ?? "candidate IP") + \(summary.bestSNI ?? "candidate SNI").")
        default:
            break
        }
    }

    private func promoteScanSNI(_ hostname: String) {
        let normalized = hostname.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty else { return }
        var values = scanValues(from: profile.scanSNIHostname)
        values.removeAll { $0.caseInsensitiveCompare(normalized) == .orderedSame }
        values.insert(normalized, at: 0)
        profile.scanSNIHostname = values.joined(separator: "\n")
    }

    var connectionSubtitle: String {
        if status.isConnected, let connectedTransport {
            return "Connected via \(connectedTransport.title)"
        }
        if case .connecting = status, let connectedTransport {
            return "Connecting via \(connectedTransport.title)"
        }
        if case .failed = status, let connectedTransport {
            return "Failed on \(connectedTransport.title)"
        }
        return canConnectSelectedTransport ? "Ready for \(selectedTransport.title)" : "\(selectedTransport.title) setup"
    }

    var canConnectSelectedTransport: Bool {
        switch selectedTransport {
        case .appsScript, .vibeCore:
            return true
        case .dns:
            return profile.dnsProtocol == .masterDNS || profile.dnsProtocol == .moavXDNS
        case .mitm:
            return false
        case .shirokhorshid:
            return profile.hasPsiphonConfig
        case .sniIPScan:
            return false
        }
    }

    func selectTransport(_ transport: TransportTab) {
        selectedTransport = transport
        stageTests = StageTestResult.plan(for: transport)
        switch transport {
        case .appsScript:
            profile.mode = .googleScriptRelay
        case .vibeCore:
            profile.mode = .xrayCore
            profile.applyVibeCoreDefaultsIfNeeded()
        case .dns:
            profile.applyDNSRuntimeDefaults()
        case .mitm:
            profile.applyMITMDefaults()
        case .shirokhorshid:
            profile.applyShirokhorshidDefaults()
        case .sniIPScan:
            break
        }
        if transport.supportsCDNDiscovery {
            syncDiscoveryWithSelectedTransport()
        }
    }

    private func startStats() {
        statsTask?.cancel()
        statsTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                do {
                    self.metrics = try await self.tunnelController.fetchMetrics(
                        quotaBudget: self.metrics.quotaBudget
                    )
                } catch {
                    NSLog("[VCG] metrics poll failed: %@", String(describing: error))
                }
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    private func appendLog(_ text: String) {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        NSLog("[VCG] %@", text)
        logs.insert("\(formatter.string(from: Date()))  \(text)", at: 0)
        if logs.count > 80 {
            logs.removeLast(logs.count - 80)
        }
    }

    private func profilePreparedForTunnelStart(_ source: RelayProfile) async throws -> RelayProfile {
        var prepared = source
        guard prepared.mode == .dnsTunnel, prepared.dnsProtocol == .masterDNS else {
            return prepared
        }

        appendLog("Starting MasterDNS local SOCKS core...")
        let port = try await MasterDNSBackupClient.shared.prepareTunnelSOCKSPort()
        prepared.dnsExternalSOCKSPort = Int(port)
        profile.dnsExternalSOCKSPort = Int(port)
        appendLog("MasterDNS local SOCKS is ready on 127.0.0.1:\(port).")
        return prepared
    }

    private func normalizeProfile() {
        switch selectedTransport {
        case .appsScript:
            profile.applyFixedRelayDefaults()
        case .vibeCore:
            profile.applyVibeCoreDefaultsIfNeeded()
        case .dns:
            profile.applyDNSRuntimeDefaults()
        case .mitm:
            profile.applyMITMDefaults()
        case .shirokhorshid:
            profile.applyShirokhorshidDefaults()
        case .sniIPScan:
            break
        }
        profile.mtu = min(max(profile.mtu, 576), 1420)
        profile.scriptDeployments = profile.scriptDeployments
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        profile.sniPool = profile.sniPool
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private func runAppStageTests() async {
        updateStage("config", status: .running, detail: "Checking fixed test route...", latencyMS: nil)
        guard let execURL = URL(string: profile.transportURL.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            updateStage("config", status: .failed, detail: "Apps Script URL is not a valid URL.", latencyMS: nil)
            markNetworkStagesBlocked("Config failed before network tests.")
            return
        }

        if !profile.hasAppsScriptExecURL {
            updateStage(
                "config",
                status: .failed,
                detail: "No real Apps Script /exec deployment is baked into this build.",
                latencyMS: nil
            )
            await runVPSControlStage()
            markNetworkStagesBlocked("Deploy Apps Script first; this is the current leak.")
            return
        }
        updateStage("config", status: .passed, detail: "Apps Script /exec endpoint is fixed in the build.", latencyMS: nil)

        if status.isConnected {
            updateStage("phone_vps_control", status: .blocked, detail: "VPN is active; raw phone reachability must be tested before connecting.", latencyMS: nil)
            updateStage("phone_apps_script", status: .blocked, detail: "VPN is active; this app request would go through the tunnel.", latencyMS: nil)
            updateStage("apps_script_vps", status: .blocked, detail: "Skipped during connected run; Goose POST is the real connected test.", latencyMS: nil)
            await runConnectedStageTests()
            return
        }

        await runVPSControlStage()

        updateStage("phone_apps_script", status: .running, detail: "GET \(execURL.host ?? "Apps Script")...", latencyMS: nil)
        let scriptProbe = await fetch(url: execURL)
        updateStage(
            "phone_apps_script",
            status: scriptProbe.ok ? .passed : .failed,
            detail: scriptProbe.detail,
            latencyMS: scriptProbe.latencyMS
        )
        guard scriptProbe.ok else {
            updateStage("apps_script_vps", status: .blocked, detail: "Apps Script did not answer from the phone.", latencyMS: nil)
            updateStage("provider_goose", status: .blocked, detail: "Connect after Apps Script is reachable.", latencyMS: nil)
            updateStage("provider_socks", status: .blocked, detail: "Connect after Apps Script is reachable.", latencyMS: nil)
            updateStage("vpn_ip_urlsession", status: .blocked, detail: "Connect after Apps Script is reachable.", latencyMS: nil)
            updateStage("vpn_domain_urlsession", status: .blocked, detail: "Connect after Apps Script is reachable.", latencyMS: nil)
            updateStage("ipv6_bypass_guard", status: .blocked, detail: "Connect after Apps Script is reachable.", latencyMS: nil)
            updateStage("vpn_stability", status: .blocked, detail: "Connect after Apps Script is reachable.", latencyMS: nil)
            connectAfterStageTests = false
            return
        }

        var healthComponents = URLComponents(url: execURL, resolvingAgainstBaseURL: false)
        healthComponents?.queryItems = [URLQueryItem(name: "mode", value: "health")]
        let healthURL = healthComponents?.url ?? execURL
        updateStage("apps_script_vps", status: .running, detail: "Asking Apps Script to health-check VPS...", latencyMS: nil)
        let vpsProbe = await fetch(url: healthURL)
        let vpsOK = vpsProbe.ok && vpsProbe.preview.contains("\"ok\":true")
        let healthMissing = vpsProbe.ok && vpsProbe.preview.contains("VibeCodeGit Apps Script forwarder OK")
        updateStage(
            "apps_script_vps",
            status: vpsOK ? .passed : (healthMissing ? .blocked : .failed),
            detail: healthMissing ? "Health route is not deployed; encrypted Goose POST will prove this hop after VPN connects." : vpsProbe.detail,
            latencyMS: vpsProbe.latencyMS
        )

        if connectAfterStageTests {
            connectAfterStageTests = false
            runProviderTestWhenConnected = true
            updateStage("provider_goose", status: .blocked, detail: "Raw phone tests passed. Connecting VPN, then provider Goose test will run.", latencyMS: nil)
            updateStage("provider_socks", status: .blocked, detail: "Waiting for PacketTunnel Goose test.", latencyMS: nil)
            updateStage("vpn_ip_urlsession", status: .blocked, detail: "Waiting for PacketTunnel Goose test.", latencyMS: nil)
            updateStage("vpn_domain_urlsession", status: .blocked, detail: "Waiting for PacketTunnel Goose test.", latencyMS: nil)
            updateStage("ipv6_bypass_guard", status: .blocked, detail: "Waiting for connected traffic tests.", latencyMS: nil)
            updateStage("vpn_stability", status: .blocked, detail: "Waiting for connected traffic tests.", latencyMS: nil)
            connect()
            await waitForConnectedStageTests()
            return
        }

        updateStage("provider_goose", status: .blocked, detail: "Connect the VPN, then run tests again.", latencyMS: nil)
        updateStage("provider_socks", status: .blocked, detail: "Connect the VPN, then run tests again.", latencyMS: nil)
        updateStage("vpn_ip_urlsession", status: .blocked, detail: "Connect the VPN, then run tests again.", latencyMS: nil)
        updateStage("vpn_domain_urlsession", status: .blocked, detail: "Connect the VPN, then run tests again.", latencyMS: nil)
        updateStage("ipv6_bypass_guard", status: .blocked, detail: "Connect the VPN, then run tests again.", latencyMS: nil)
        updateStage("vpn_stability", status: .blocked, detail: "Connect the VPN, then run tests again.", latencyMS: nil)
    }

    private func runVibeCoreStageTests() async {
        let title = selectedCoreTransportTitle
        updateStage("core_config", status: .running, detail: "Checking selected \(title) config...", latencyMS: nil)
        guard validateActiveCoreConfig() else {
            updateStage("core_config", status: .failed, detail: "Selected \(title) config is missing or invalid.", latencyMS: nil)
            updateStage("core_profile", status: .blocked, detail: "Fix the selected config first.", latencyMS: nil)
            updateStage("core_packet_tunnel", status: .blocked, detail: "Fix the selected config first.", latencyMS: nil)
            updateStage("core_internet", status: .blocked, detail: "Fix the selected config first.", latencyMS: nil)
            updateStage("core_stability", status: .blocked, detail: "Fix the selected config first.", latencyMS: nil)
            return
        }

        updateStage("core_config", status: .passed, detail: "\(profile.coreConfigSource.title) is usable.", latencyMS: nil)
        updateStage("core_profile", status: .passed, detail: "\(title) profile can be installed with the selected config.", latencyMS: nil)

        guard status.isConnected else {
            updateStage("core_packet_tunnel", status: .blocked, detail: "Connect \(title), then run this test again.", latencyMS: nil)
            updateStage("core_internet", status: .blocked, detail: "Connect \(title), then run this test again.", latencyMS: nil)
            updateStage("core_stability", status: .blocked, detail: "Connect \(title), then run this test again.", latencyMS: nil)
            return
        }

        updateStage("core_packet_tunnel", status: .passed, detail: "PacketTunnel reports connected.", latencyMS: nil)
        updateStage("core_internet", status: .running, detail: "TCP GET IPv4-only domain through active \(title)...", latencyMS: nil)
        let probe = await tcpHTTPProbe(host: "ipv4.icanhazip.com", hostHeader: "ipv4.icanhazip.com")
        updateStage(
            "core_internet",
            status: probe.ok ? .passed : .failed,
            detail: probe.detail,
            latencyMS: probe.latencyMS
        )

        await runCoreStabilityStage()
    }

    private var selectedCoreTransportTitle: String {
        switch selectedTransport {
        case .shirokhorshid:
            return "Fronting"
        case .mitm:
            return "MITM"
        case .dns:
            return "XDNS"
        default:
            return "Vibe"
        }
    }

    private func runPsiphonStageTests() async {
        updateStage("psiphon_config", status: .running, detail: "Checking Psiphon config and server entries...", latencyMS: nil)
        guard profile.hasPsiphonConfig else {
            updateStage("psiphon_config", status: .failed, detail: "Add Psiphon config JSON and embedded server entries.", latencyMS: nil)
            updateStage("psiphon_profile", status: .blocked, detail: "Psiphon config is missing.", latencyMS: nil)
            updateStage("psiphon_packet_tunnel", status: .blocked, detail: "Psiphon config is missing.", latencyMS: nil)
            updateStage("psiphon_internet", status: .blocked, detail: "Psiphon config is missing.", latencyMS: nil)
            updateStage("psiphon_stability", status: .blocked, detail: "Psiphon config is missing.", latencyMS: nil)
            return
        }

        updateStage("psiphon_config", status: .passed, detail: "Psiphon config and embedded server entries are present.", latencyMS: nil)
        updateStage("psiphon_profile", status: .passed, detail: "PacketTunnel will start Psiphon and bridge traffic through its SOCKS port.", latencyMS: nil)

        guard status.isConnected else {
            updateStage("psiphon_packet_tunnel", status: .blocked, detail: "Connect Shirokhorshid, then run this test again.", latencyMS: nil)
            updateStage("psiphon_internet", status: .blocked, detail: "Connect Shirokhorshid, then run this test again.", latencyMS: nil)
            updateStage("psiphon_stability", status: .blocked, detail: "Connect Shirokhorshid, then run this test again.", latencyMS: nil)
            return
        }

        updateStage("psiphon_packet_tunnel", status: .passed, detail: "PacketTunnel reports connected through Psiphon.", latencyMS: nil)
        updateStage("psiphon_internet", status: .running, detail: "TCP GET IPv4-only domain through active Psiphon tunnel...", latencyMS: nil)
        let probe = await tcpHTTPProbe(host: "ipv4.icanhazip.com", hostHeader: "ipv4.icanhazip.com")
        updateStage(
            "psiphon_internet",
            status: probe.ok ? .passed : .failed,
            detail: probe.detail,
            latencyMS: probe.latencyMS
        )

        await runPsiphonStabilityStage()
    }

    private func runPsiphonStabilityStage() async {
        guard status.isConnected else {
            updateStage("psiphon_stability", status: .failed, detail: "PacketTunnel disconnected before stability watch started.", latencyMS: nil)
            return
        }

        let watchSeconds = 15
        updateStage("psiphon_stability", status: .running, detail: "Watching connected status for \(watchSeconds) seconds...", latencyMS: nil)
        let startedAt = Date()

        for _ in 1...watchSeconds {
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            let currentStatus = await tunnelController.currentStatus()
            status = currentStatus
            if !currentStatus.isConnected {
                let elapsed = Int(Date().timeIntervalSince(startedAt))
                updateStage("psiphon_stability", status: .failed, detail: "Disconnected after \(elapsed) seconds.", latencyMS: elapsed * 1_000)
                return
            }
        }

        updateStage("psiphon_stability", status: .passed, detail: "Still connected after \(watchSeconds) seconds.", latencyMS: watchSeconds * 1_000)
    }

    private func runMITMStageTests() async {
        updateStage("mitm_config", status: .passed, detail: "MITM profile is isolated from the Vibe config.", latencyMS: nil)
        updateStage("mitm_profile", status: .passed, detail: "Pure MITM now uses its own runtime mode.", latencyMS: nil)
        updateStage("mitm_packet_tunnel", status: .blocked, detail: "MITM packet transport core is not linked into this build.", latencyMS: nil)
        updateStage("mitm_internet", status: .blocked, detail: "Waiting for native MITM transport core.", latencyMS: nil)
        updateStage("mitm_stability", status: .blocked, detail: "Waiting for native MITM transport core.", latencyMS: nil)
    }

    private func validateActiveCoreConfig() -> Bool {
        switch profile.coreConfigSource {
        case .shareLink:
            let shareLink = profile.activeCoreShareLink.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !shareLink.isEmpty else { return false }
            let scheme = shareLink.split(separator: ":", maxSplits: 1).first?.lowercased() ?? ""
            return ["vless", "vmess", "trojan", "ss", "socks"].contains(scheme)
        case .jsonConfig, .moavJSON:
            let json = profile.activeCoreConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let data = json.data(using: .utf8), !json.isEmpty else { return false }
            return (try? JSONSerialization.jsonObject(with: data)) != nil
        }
    }

    private func validateDNSXDNSConfig() -> Bool {
        let json = profile.dnsXDNSConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = json.data(using: .utf8), !json.isEmpty else { return false }
        return (try? JSONSerialization.jsonObject(with: data)) != nil
    }

    private func runCoreStabilityStage() async {
        guard status.isConnected else {
            updateStage("core_stability", status: .failed, detail: "PacketTunnel disconnected before stability watch started.", latencyMS: nil)
            return
        }

        let watchSeconds = 15
        updateStage("core_stability", status: .running, detail: "Watching connected status for \(watchSeconds) seconds...", latencyMS: nil)
        let startedAt = Date()

        for _ in 1...watchSeconds {
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            let currentStatus = await tunnelController.currentStatus()
            status = currentStatus
            if !currentStatus.isConnected {
                let elapsed = Int(Date().timeIntervalSince(startedAt))
                updateStage("core_stability", status: .failed, detail: "Disconnected after \(elapsed) seconds.", latencyMS: elapsed * 1_000)
                return
            }
        }

        updateStage("core_stability", status: .passed, detail: "Still connected after \(watchSeconds) seconds.", latencyMS: watchSeconds * 1_000)
    }

    private func runScanStageTests() async {
        let range = profile.scanIPRange.trimmingCharacters(in: .whitespacesAndNewlines)
        let sni = profile.scanSNIHostname.trimmingCharacters(in: .whitespacesAndNewlines)
        updateStage("scan_config", status: .running, detail: "Checking scanner inputs...", latencyMS: nil)
        guard !range.isEmpty, !sni.isEmpty, sni.contains(".") else {
            updateStage("scan_config", status: .failed, detail: "Scanner needs an IP range and a valid SNI hostname.", latencyMS: nil)
            updateStage("scan_engine", status: .blocked, detail: "Fix scanner inputs first.", latencyMS: nil)
            updateStage("scan_results", status: .blocked, detail: "Fix scanner inputs first.", latencyMS: nil)
            return
        }

        updateStage("scan_config", status: .passed, detail: "\(profile.scanProvider.title): \(range) with \(sni).", latencyMS: nil)
        let result = await runCDNSNIProbeSet()
        updateStage(
            "scan_engine",
            status: result.successCount > 0 ? .passed : .failed,
            detail: result.engineDetail,
            latencyMS: result.bestLatencyMS
        )
        updateStage(
            "scan_results",
            status: result.successCount > 0 ? .passed : .blocked,
            detail: result.resultDetail,
            latencyMS: result.bestLatencyMS
        )
    }

    @discardableResult
    private func runScannerStageTests() async -> CDNScanSummary {
        let range = profile.scanIPRange.trimmingCharacters(in: .whitespacesAndNewlines)
        let sni = profile.scanSNIHostname.trimmingCharacters(in: .whitespacesAndNewlines)
        updateScannerStage("scan_config", status: .running, detail: "Checking scanner inputs...", latencyMS: nil)
        guard !range.isEmpty, !sni.isEmpty, sni.contains(".") else {
            updateScannerStage("scan_config", status: .failed, detail: "Scanner needs an IP range and a valid SNI hostname.", latencyMS: nil)
            updateScannerStage("scan_engine", status: .blocked, detail: "Fix scanner inputs first.", latencyMS: nil)
            updateScannerStage("scan_results", status: .blocked, detail: "Fix scanner inputs first.", latencyMS: nil)
            return CDNScanSummary(
                successCount: 0,
                totalCount: 0,
                bestLatencyMS: nil,
                bestIP: nil,
                bestSNI: nil,
                engineDetail: "Scanner needs an IP range and a valid SNI hostname.",
                resultDetail: "Fix scanner inputs first."
            )
        }

        updateScannerStage("scan_config", status: .passed, detail: "\(profile.scanProvider.title): \(range) with \(sni).", latencyMS: nil)
        let result = await runCDNSNIProbeSet()
        updateScannerStage(
            "scan_engine",
            status: result.successCount > 0 ? .passed : .failed,
            detail: result.engineDetail,
            latencyMS: result.bestLatencyMS
        )
        updateScannerStage(
            "scan_results",
            status: result.successCount > 0 ? .passed : .blocked,
            detail: result.resultDetail,
            latencyMS: result.bestLatencyMS
        )
        return result
    }

    private func runResolverScannerStageTests() async {
        let resolvers = resolverScanCandidates(from: profile.dnsResolversText)
        updateResolverScannerStage("resolver_config", status: .running, detail: "Checking resolver candidates...", latencyMS: nil)
        guard !resolvers.isEmpty else {
            updateResolverScannerStage("resolver_config", status: .failed, detail: "Add at least one resolver.", latencyMS: nil)
            updateResolverScannerStage("resolver_probe", status: .blocked, detail: "Resolver list is empty.", latencyMS: nil)
            updateResolverScannerStage("resolver_results", status: .blocked, detail: "Resolver list is empty.", latencyMS: nil)
            return
        }

        let sample = Array(resolvers.prefix(8))
        updateResolverScannerStage("resolver_config", status: .passed, detail: "\(resolvers.count) resolver candidate(s), testing \(sample.count).", latencyMS: nil)

        var successes: [(String, Int)] = []
        for resolver in sample {
            let probe = await dnsResolverProbe(resolver: resolver, domain: profile.dnsTunnelDomain)
            if probe.ok {
                successes.append((resolver, probe.latencyMS ?? 0))
            }
        }

        if successes.isEmpty {
            updateResolverScannerStage("resolver_probe", status: .failed, detail: "No resolver answered the DNS probe.", latencyMS: nil)
            updateResolverScannerStage("resolver_results", status: .blocked, detail: "No resolver candidates to feed DNS transports.", latencyMS: nil)
            return
        }

        let best = successes.min { $0.1 < $1.1 }!
        let detail = "\(successes.count)/\(sample.count) resolver(s) answered. Best: \(best.0)."
        updateResolverScannerStage("resolver_probe", status: .passed, detail: detail, latencyMS: best.1)
        updateResolverScannerStage(
            "resolver_results",
            status: .passed,
            detail: successes.map(\.0).prefix(4).joined(separator: ", "),
            latencyMS: best.1
        )
    }

    private func runCDNSNIProbeSet() async -> CDNScanSummary {
        let ips = scanCandidateIPs(from: profile.scanIPRange)
        let snis = scanValues(from: profile.scanSNIHostname).filter { $0.contains(".") }
        guard !ips.isEmpty, !snis.isEmpty else {
            return CDNScanSummary(
                successCount: 0,
                totalCount: 0,
                bestLatencyMS: nil,
                bestIP: nil,
                bestSNI: nil,
                engineDetail: "No usable IP/SNI candidates.",
                resultDetail: "No candidate feed."
            )
        }

        var attempts = 0
        var successes: [(ip: String, sni: String, latency: Int)] = []
        for ip in ips.prefix(10) {
            for sni in snis.prefix(6) {
                attempts += 1
                let probe = await tlsSNIProbe(ip: ip, sni: sni)
                if probe.ok {
                    successes.append((ip: ip, sni: sni, latency: probe.latencyMS ?? 0))
                }
                if attempts >= 24 || successes.count >= 5 {
                    break
                }
            }
            if attempts >= 24 || successes.count >= 5 {
                break
            }
        }

        guard !successes.isEmpty else {
            return CDNScanSummary(
                successCount: 0,
                totalCount: attempts,
                bestLatencyMS: nil,
                bestIP: nil,
                bestSNI: nil,
                engineDetail: "0/\(attempts) TLS SNI probe(s) reached ready state.",
                resultDetail: "No working CDN/SNI pair found in this low-volume pass."
            )
        }

        let best = successes.min { $0.latency < $1.latency }!
        let feed = successes
            .prefix(3)
            .map { "\($0.ip) + \($0.sni)" }
            .joined(separator: ", ")
        return CDNScanSummary(
            successCount: successes.count,
            totalCount: attempts,
            bestLatencyMS: best.latency,
            bestIP: best.ip,
            bestSNI: best.sni,
            engineDetail: "\(successes.count)/\(attempts) TLS SNI probe(s) passed. Best: \(best.ip) + \(best.sni).",
            resultDetail: feed
        )
    }

    private func scanCandidateIPs(from text: String) -> [String] {
        var seen = Set<String>()
        var output: [String] = []
        for value in scanValues(from: text) {
            for candidate in ipv4Candidates(from: value) {
                if seen.insert(candidate).inserted {
                    output.append(candidate)
                }
                if output.count >= 32 {
                    return output
                }
            }
        }
        return output
    }

    private func resolverScanCandidates(from text: String) -> [String] {
        var seen = Set<String>()
        var output: [String] = []
        for value in scanValues(from: text) {
            let expanded = value.contains("/") ? ipv4Candidates(from: value).map { "\($0):53" } : [value]
            for resolver in expanded {
                if seen.insert(resolver).inserted {
                    output.append(resolver)
                }
                if output.count >= 24 {
                    return output
                }
            }
        }
        return output
    }

    private func scanValues(from text: String) -> [String] {
        text
            .split(whereSeparator: { $0.isNewline || $0 == "," || $0 == ";" || $0 == " " || $0 == "\t" })
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines.union(CharacterSet(charactersIn: "\"'"))) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
    }

    private func ipv4Candidates(from value: String) -> [String] {
        let parts = value.split(separator: "/", maxSplits: 1).map(String.init)
        guard let base = ipv4Number(parts[0]) else { return [] }
        guard parts.count == 2 else { return [ipv4String(base)] }
        guard let prefix = Int(parts[1]), (0...32).contains(prefix) else { return [] }

        let mask: UInt32 = prefix == 0 ? 0 : UInt32.max << UInt32(32 - prefix)
        let network = UInt64(base & mask)
        let broadcast = UInt64((base & mask) | ~mask)
        let count = broadcast >= network ? broadcast - network + 1 : 1
        let first = network + (count > 2 ? 1 : 0)
        let last = broadcast - (count > 2 ? 1 : 0)
        let span = last >= first ? last - first : 0
        let points = [
            first,
            first + span / 8,
            first + span / 4,
            first + (span * 3) / 8,
            first + span / 2,
            first + (span * 5) / 8,
            first + (span * 3) / 4,
            first + (span * 7) / 8,
            last
        ]

        var seen = Set<UInt64>()
        return points.compactMap { point in
            guard point <= UInt64(UInt32.max), seen.insert(point).inserted else { return nil }
            return ipv4String(UInt32(point))
        }
    }

    private func ipv4Number(_ text: String) -> UInt32? {
        let parts = text.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard let octet = UInt32(part), octet <= 255 else { return nil }
            value = (value << 8) | octet
        }
        return value
    }

    private func ipv4String(_ value: UInt32) -> String {
        [
            (value >> 24) & 0xff,
            (value >> 16) & 0xff,
            (value >> 8) & 0xff,
            value & 0xff
        ].map(String.init).joined(separator: ".")
    }

    private func tlsSNIProbe(ip: String, sni: String) async -> StageProbe {
        let startedAt = Date()
        return await withCheckedContinuation { continuation in
            let queue = DispatchQueue(label: "vcg.tls-sni.probe.\(UUID().uuidString)")
            let tlsOptions = NWProtocolTLS.Options()
            sni.withCString {
                sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, $0)
            }
            let tcpOptions = NWProtocolTCP.Options()
            let parameters = NWParameters(tls: tlsOptions, tcp: tcpOptions)
            let connection = NWConnection(host: NWEndpoint.Host(ip), port: .https, using: parameters)
            let completion = ProbeCompletion(startedAt: startedAt, connection: connection, continuation: continuation)

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    completion.finish(ok: true, detail: "TLS SNI ready for \(ip) + \(sni).")
                case .failed(let error):
                    completion.finish(ok: false, detail: error.localizedDescription)
                case .waiting(let error):
                    completion.finish(ok: false, detail: error.localizedDescription)
                default:
                    break
                }
            }

            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + 5) {
                completion.finish(ok: false, detail: "TLS SNI probe timed out.")
            }
        }
    }

    private func dnsResolverProbe(resolver: String, domain: String) async -> StageProbe {
        let startedAt = Date()
        let endpoint = resolverEndpoint(from: resolver)
        let queryDomain = domain.contains(".") ? domain : "example.com"
        let queryID = UInt16.random(in: 1...UInt16.max)
        guard let query = dnsQuery(id: queryID, domain: queryDomain, qtype: 6) else {
            return StageProbe(ok: false, detail: "DNS query could not be encoded.", latencyMS: nil, preview: "")
        }

        return await withCheckedContinuation { continuation in
            let queue = DispatchQueue(label: "vcg.resolver.probe.\(UUID().uuidString)")
            let port = NWEndpoint.Port(rawValue: endpoint.port) ?? NWEndpoint.Port(rawValue: 53)!
            let connection = NWConnection(host: NWEndpoint.Host(endpoint.host), port: port, using: .udp)
            let completion = ProbeCompletion(startedAt: startedAt, connection: connection, continuation: continuation)

            func receive() {
                connection.receiveMessage { data, _, _, error in
                    if let error {
                        completion.finish(ok: false, detail: error.localizedDescription)
                        return
                    }
                    guard let data, data.count >= 12 else {
                        completion.finish(ok: false, detail: "Resolver returned no DNS response.")
                        return
                    }
                    let responseID = UInt16(data[0]) << 8 | UInt16(data[1])
                    let isResponse = (data[2] & 0x80) != 0
                    let rcode = data[3] & 0x0f
                    let ok = responseID == queryID && isResponse && rcode == 0
                    completion.finish(ok: ok, detail: ok ? "DNS response from \(resolver)." : "DNS response had rcode \(rcode).")
                }
            }

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.send(content: query, completion: .contentProcessed { error in
                        if let error {
                            completion.finish(ok: false, detail: error.localizedDescription)
                        } else {
                            receive()
                        }
                    })
                case .failed(let error):
                    completion.finish(ok: false, detail: error.localizedDescription)
                case .waiting(let error):
                    completion.finish(ok: false, detail: error.localizedDescription)
                default:
                    break
                }
            }

            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + 3) {
                completion.finish(ok: false, detail: "Resolver probe timed out.")
            }
        }
    }

    private func resolverEndpoint(from value: String) -> (host: String, port: UInt16) {
        let text = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.hasPrefix("["),
           let end = text.firstIndex(of: "]") {
            let host = String(text[text.index(after: text.startIndex)..<end])
            let rest = text[text.index(after: end)...]
            if rest.hasPrefix(":"),
               let port = UInt16(rest.dropFirst()) {
                return (host, port)
            }
            return (host, 53)
        }

        if text.filter({ $0 == ":" }).count == 1,
           let separator = text.lastIndex(of: ":"),
           let port = UInt16(text[text.index(after: separator)...]) {
            return (String(text[..<separator]), port)
        }

        return (text, 53)
    }

    private func dnsQuery(id: UInt16, domain: String, qtype: UInt16) -> Data? {
        var data = Data()
        appendUInt16(id, to: &data)
        appendUInt16(0x0100, to: &data)
        appendUInt16(1, to: &data)
        appendUInt16(0, to: &data)
        appendUInt16(0, to: &data)
        appendUInt16(0, to: &data)

        for label in domain.split(separator: ".") {
            guard label.utf8.count <= 63 else { return nil }
            data.append(UInt8(label.utf8.count))
            data.append(contentsOf: label.utf8)
        }
        data.append(0)
        appendUInt16(qtype, to: &data)
        appendUInt16(1, to: &data)
        return data
    }

    private func appendUInt16(_ value: UInt16, to data: inout Data) {
        data.append(UInt8((value >> 8) & 0xff))
        data.append(UInt8(value & 0xff))
    }

    private func runDNSTransportStageTests() async {
        let domain = profile.dnsTunnelDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        let key = profile.dnsEncryptionKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvers = dnsResolvers(from: profile.dnsResolversText)

        updateStage("dns_config", status: .running, detail: "Checking \(profile.dnsProtocol.title) settings...", latencyMS: nil)
        guard domain.contains(".") else {
            updateStage("dns_config", status: .failed, detail: "DNS transport needs an authoritative tunnel domain.", latencyMS: nil)
            updateStage("dns_resolvers", status: .blocked, detail: "Fix the tunnel domain first.", latencyMS: nil)
            updateStage("dns_core", status: .blocked, detail: "Fix the tunnel domain first.", latencyMS: nil)
            updateStage("dns_packet_tunnel", status: .blocked, detail: "Fix the tunnel domain first.", latencyMS: nil)
            return
        }

        let keyDetail = profile.dnsProtocol.usesSeparateKey
            ? (key.isEmpty ? "Key is missing." : "Key is present.")
            : "XDNS uses the embedded VLESS credential."
        if profile.dnsProtocol.usesSeparateKey, key.isEmpty {
            updateStage("dns_config", status: .failed, detail: "\(profile.dnsProtocol.title) needs \(profile.dnsProtocol.keyFieldTitle).", latencyMS: nil)
            updateStage("dns_resolvers", status: .blocked, detail: "Fix DNS credential first.", latencyMS: nil)
            updateStage("dns_core", status: .blocked, detail: "Fix DNS credential first.", latencyMS: nil)
            updateStage("dns_packet_tunnel", status: .blocked, detail: "Fix DNS credential first.", latencyMS: nil)
            return
        }
        updateStage("dns_config", status: .passed, detail: "\(profile.dnsProtocol.title) uses \(domain). \(keyDetail)", latencyMS: nil)

        if profile.dnsProtocol == .moavXDNS {
            updateStage("dns_resolvers", status: .passed, detail: "XDNS resolver path is embedded in the DNS profile.", latencyMS: nil)
            guard validateDNSXDNSConfig() else {
                updateStage("dns_core", status: .failed, detail: "Embedded XDNS config is missing or invalid.", latencyMS: nil)
                updateStage("dns_packet_tunnel", status: .blocked, detail: "Fix the XDNS config first.", latencyMS: nil)
                return
            }
            updateStage("dns_core", status: .passed, detail: "MoaV XDNS config is ready for PacketTunnel XDNS.", latencyMS: nil)
            guard status.isConnected else {
                updateStage("dns_packet_tunnel", status: .blocked, detail: "Connect DNS, then run this test again.", latencyMS: nil)
                return
            }
            updateStage("dns_packet_tunnel", status: .running, detail: "TCP GET IPv4-only domain through active DNS tunnel...", latencyMS: nil)
            let probe = await tcpHTTPProbe(host: "ipv4.icanhazip.com", hostHeader: "ipv4.icanhazip.com")
            updateStage(
                "dns_packet_tunnel",
                status: probe.ok ? .passed : .failed,
                detail: probe.detail,
                latencyMS: probe.latencyMS
            )
            return
        }

        updateStage("dns_resolvers", status: .running, detail: "Checking resolver pool...", latencyMS: nil)
        guard !resolvers.isEmpty else {
            updateStage("dns_resolvers", status: .failed, detail: "Add at least one recursive resolver for DNS tunneling.", latencyMS: nil)
            updateStage("dns_core", status: .blocked, detail: "Resolver pool is empty.", latencyMS: nil)
            updateStage("dns_packet_tunnel", status: .blocked, detail: "Resolver pool is empty.", latencyMS: nil)
            return
        }

        updateStage(
            "dns_resolvers",
            status: .passed,
            detail: "\(resolvers.count) resolver(s), \(profile.dnsResolverStrategy.title) strategy.",
            latencyMS: nil
        )
        if profile.dnsProtocol == .dnstt || profile.dnsProtocol == .slipstream {
            updateStage(
                "dns_core",
                status: .failed,
                detail: "\(profile.dnsProtocol.title) is listed for configuration, but only MasterDNS and MoaV XDNS are wired in this build.",
                latencyMS: nil
            )
            updateStage(
                "dns_packet_tunnel",
                status: .blocked,
                detail: "Switch DNS protocol to MasterDNS or MoaV XDNS for a connectable DNS tunnel.",
                latencyMS: nil
            )
            return
        }

        updateStage(
            "dns_core",
            status: .passed,
            detail: profile.dnsProtocol == .masterDNS
                ? "MasterDNS app SOCKS bridge is wired into PacketTunnel."
                : "\(profile.dnsProtocol.title) is wired into PacketTunnel.",
            latencyMS: nil
        )
        guard status.isConnected else {
            updateStage("dns_packet_tunnel", status: .blocked, detail: "Connect DNS, then run this test again.", latencyMS: nil)
            return
        }
        updateStage("dns_packet_tunnel", status: .running, detail: "TCP GET IPv4-only domain through active DNS tunnel...", latencyMS: nil)
        let probe = await tcpHTTPProbe(host: "ipv4.icanhazip.com", hostHeader: "ipv4.icanhazip.com")
        updateStage(
            "dns_packet_tunnel",
            status: probe.ok ? .passed : .failed,
            detail: probe.detail,
            latencyMS: probe.latencyMS
        )
    }

    private func dnsResolvers(from text: String) -> [String] {
        text.split(whereSeparator: { $0.isNewline || $0 == "," || $0 == " " || $0 == "\t" })
            .map(String.init)
            .filter { !$0.isEmpty }
    }

    private func runRoadmapStageTests(firstStageID: String, blockedDetail: String) async {
        if stageTests.contains(where: { $0.id == firstStageID }) {
            updateStage(firstStageID, status: .passed, detail: "Tab and configuration surface are present.", latencyMS: nil)
        }
        for stage in stageTests where stage.id != firstStageID {
            updateStage(stage.id, status: .blocked, detail: blockedDetail, latencyMS: nil)
        }
    }

    private func runProviderSelfTest() async {
        guard status.isConnected else {
            updateStage("provider_goose", status: .blocked, detail: "Connect the VPN, then run this connected test.", latencyMS: nil)
            updateStage("provider_socks", status: .blocked, detail: "Connect the VPN, then run this connected test.", latencyMS: nil)
            updateStage("ipv6_bypass_guard", status: .blocked, detail: "Connect the VPN, then run this connected test.", latencyMS: nil)
            updateStage("vpn_stability", status: .blocked, detail: "Connect the VPN, then run this connected test.", latencyMS: nil)
            return
        }

        do {
            let providerStages = try await tunnelController.runProviderSelfTest()
            for providerStage in providerStages {
                updateStage(
                    providerStage.id,
                    status: providerStage.status,
                    detail: providerStage.detail,
                    latencyMS: providerStage.latencyMS
                )
            }

            if let gooseStage = providerStages.last(where: { $0.id == "provider_goose" }) {
                if gooseStage.status == .passed, gooseStage.detail.contains("through Goose") {
                    updateStage(
                        "apps_script_vps",
                        status: .passed,
                        detail: "Encrypted Goose POST crossed Apps Script -> VPS Worker and returned internet bytes.",
                        latencyMS: gooseStage.latencyMS
                    )
                } else if gooseStage.status == .failed {
                    updateStage(
                        "apps_script_vps",
                        status: .failed,
                        detail: "Encrypted Goose POST did not prove Apps Script -> VPS Worker: \(gooseStage.detail)",
                        latencyMS: gooseStage.latencyMS
                    )
                }
            }
        } catch {
            updateStage("provider_goose", status: .failed, detail: error.localizedDescription, latencyMS: nil)
            updateStage("provider_socks", status: .failed, detail: error.localizedDescription, latencyMS: nil)
        }
    }

    private func runVPNInternetStages() async {
        guard status.isConnected else {
            updateStage("vpn_ip_urlsession", status: .blocked, detail: "PacketTunnel is not connected.", latencyMS: nil)
            updateStage("vpn_domain_urlsession", status: .blocked, detail: "PacketTunnel is not connected.", latencyMS: nil)
            updateStage("ipv6_bypass_guard", status: .blocked, detail: "PacketTunnel is not connected.", latencyMS: nil)
            updateStage("vpn_stability", status: .blocked, detail: "PacketTunnel is not connected.", latencyMS: nil)
            return
        }
        updateStage("vpn_ip_urlsession", status: .running, detail: "TCP GET Cloudflare IPv4 through active VPN...", latencyMS: nil)
        let ipProbe = await tcpHTTPProbe(host: "104.16.185.241", hostHeader: "104.16.185.241")
        updateStage(
            "vpn_ip_urlsession",
            status: ipProbe.ok ? .passed : .failed,
            detail: ipProbe.detail,
            latencyMS: ipProbe.latencyMS
        )

        updateStage("vpn_domain_urlsession", status: .running, detail: "TCP GET IPv4-only domain through active VPN...", latencyMS: nil)
        let domainProbe = await tcpHTTPProbe(host: "ipv4.icanhazip.com", hostHeader: "ipv4.icanhazip.com")
        updateStage(
            "vpn_domain_urlsession",
            status: domainProbe.ok ? .passed : .failed,
            detail: domainProbe.detail,
            latencyMS: domainProbe.latencyMS
        )

        await runIPv6BypassGuardStage()
    }

    private func runIPv6BypassGuardStage() async {
        updateStage("ipv6_bypass_guard", status: .running, detail: "Checking PacketTunnel IPv6 capture counters...", latencyMS: nil)
        guard let latestMetrics = try? await tunnelController.fetchMetrics(quotaBudget: metrics.quotaBudget) else {
            updateStage(
                "ipv6_bypass_guard",
                status: .blocked,
                detail: "PacketTunnel metrics did not answer.",
                latencyMS: nil
            )
            return
        }

        metrics = latestMetrics
        if latestMetrics.ipv6DropCount > 0 {
            updateStage(
                "ipv6_bypass_guard",
                status: .passed,
                detail: "PacketTunnel captured and blocked \(latestMetrics.ipv6DropCount) IPv6 packet(s). UDP drops: \(latestMetrics.udpDropCount).",
                latencyMS: latestMetrics.latencyMS
            )
        } else {
            updateStage(
                "ipv6_bypass_guard",
                status: .blocked,
                detail: "No IPv6 packets observed yet. Try FaceTime, then rerun tests or pull logs.",
                latencyMS: nil
            )
        }
    }

    private func runVPNStabilityStage() async {
        guard status.isConnected else {
            updateStage(
                "vpn_stability",
                status: .failed,
                detail: "PacketTunnel disconnected before stability watch started.",
                latencyMS: nil
            )
            return
        }

        let watchSeconds = 30
        updateStage("vpn_stability", status: .running, detail: "Watching connected status for \(watchSeconds) seconds...", latencyMS: nil)
        let startedAt = Date()

        for second in 1...watchSeconds {
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            let currentStatus = await tunnelController.currentStatus()
            status = currentStatus

            if !currentStatus.isConnected {
                let elapsed = Int(Date().timeIntervalSince(startedAt))
                updateStage(
                    "vpn_stability",
                    status: .failed,
                    detail: "Disconnected after \(elapsed) seconds. Status: \(currentStatus.title).",
                    latencyMS: elapsed * 1_000
                )
                return
            }

            if second == 10 || second == 20 {
                if let latestMetrics = try? await tunnelController.fetchMetrics(quotaBudget: metrics.quotaBudget) {
                    metrics = latestMetrics
                }
            }
        }

        updateStage(
            "vpn_stability",
            status: .passed,
            detail: "Still connected after \(watchSeconds) seconds.",
            latencyMS: watchSeconds * 1_000
        )
    }

    private func tcpHTTPProbe(host: String, hostHeader: String) async -> StageProbe {
        let startedAt = Date()
        return await withCheckedContinuation { continuation in
            let queue = DispatchQueue(label: "vcg.tcp.probe.\(UUID().uuidString)")
            let connection = NWConnection(host: NWEndpoint.Host(host), port: .http, using: .tcp)
            let lock = NSLock()
            var didFinish = false

            func finish(ok: Bool, detail: String, preview: String = "") {
                lock.lock()
                if didFinish {
                    lock.unlock()
                    return
                }
                didFinish = true
                lock.unlock()

                let elapsed = Int(Date().timeIntervalSince(startedAt) * 1_000)
                connection.cancel()
                continuation.resume(returning: StageProbe(ok: ok, detail: detail, latencyMS: elapsed, preview: preview))
            }

            func receive() {
                connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, error in
                    if let error {
                        finish(ok: false, detail: error.localizedDescription)
                        return
                    }
                    if let data, !data.isEmpty {
                        let body = String(data: data, encoding: .utf8) ?? ""
                        let preview = String(body.replacingOccurrences(of: "\n", with: " ").prefix(160))
                        let firstLine = body.split(separator: "\r\n", maxSplits: 1).first.map(String.init) ?? "TCP bytes received"
                        finish(ok: body.contains("HTTP/"), detail: firstLine, preview: preview)
                        return
                    }
                    if isComplete {
                        finish(ok: false, detail: "TCP connection closed without HTTP bytes.")
                        return
                    }
                    receive()
                }
            }

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let request = "GET / HTTP/1.1\r\nHost: \(hostHeader)\r\nConnection: close\r\n\r\n"
                    connection.send(content: Data(request.utf8), completion: .contentProcessed { error in
                        if let error {
                            finish(ok: false, detail: error.localizedDescription)
                        } else {
                            receive()
                        }
                    })
                case .failed(let error):
                    finish(ok: false, detail: error.localizedDescription)
                case .waiting(let error):
                    finish(ok: false, detail: error.localizedDescription)
                default:
                    break
                }
            }

            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + 18) {
                finish(ok: false, detail: "The TCP probe timed out.")
            }
        }
    }

    private func fetch(url: URL, acceptClientErrors: Bool = false, timeout: TimeInterval = 18) async -> StageProbe {
        let startedAt = Date()
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = timeout
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData

        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout + 4
        configuration.waitsForConnectivity = false
        let session = URLSession(configuration: configuration)

        do {
            let (data, response) = try await session.data(for: request)
            let elapsed = Int(Date().timeIntervalSince(startedAt) * 1_000)
            let statusCode = (response as? HTTPURLResponse)?.statusCode ?? -1
            let body = String(data: data, encoding: .utf8) ?? ""
            let ok = acceptClientErrors ? (200..<500).contains(statusCode) : (200..<400).contains(statusCode)
            let trimmed = body
                .replacingOccurrences(of: "\n", with: " ")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let preview = String(trimmed.prefix(160))
            let detail = ok ? "HTTP \(statusCode) in \(elapsed) ms. \(preview)" : "HTTP \(statusCode). \(preview)"
            return StageProbe(ok: ok, detail: detail, latencyMS: elapsed, preview: preview)
        } catch {
            return StageProbe(ok: false, detail: error.localizedDescription, latencyMS: nil, preview: "")
        }
    }

    private func cloudflareReachability() async -> LinkHealth {
        guard let url = URL(string: "https://www.cloudflare.com/cdn-cgi/trace") else {
            return .offline("Cloudflare URL is invalid.")
        }
        let probe = await fetch(url: url, acceptClientErrors: true, timeout: 6)
        return probe.ok ? .online(probe.latencyMS) : .offline(probe.detail)
    }

    private func masterDNSBackupReachability() async -> LinkHealth {
        let result = await MasterDNSBackupClient.shared.check()
        return result.ok ? .online(result.latencyMS) : .offline(result.detail)
    }

    private func runVPSControlStage() async {
        guard let url = URL(string: TestRelayDefaults.vpsWorkerHealthURL) else {
            updateStage("phone_vps_control", status: .failed, detail: "VPS health URL is invalid.", latencyMS: nil)
            return
        }

        updateStage("phone_vps_control", status: .running, detail: "GET VPS Worker health directly from phone...", latencyMS: nil)
        let probe = await fetch(url: url)
        updateStage(
            "phone_vps_control",
            status: probe.ok ? .passed : .failed,
            detail: probe.detail,
            latencyMS: probe.latencyMS
        )
    }

    private func markNetworkStagesBlocked(_ detail: String) {
        updateStage("phone_apps_script", status: .blocked, detail: detail, latencyMS: nil)
        updateStage("apps_script_vps", status: .blocked, detail: detail, latencyMS: nil)
        updateStage("provider_goose", status: .blocked, detail: detail, latencyMS: nil)
        updateStage("provider_socks", status: .blocked, detail: detail, latencyMS: nil)
        updateStage("vpn_ip_urlsession", status: .blocked, detail: detail, latencyMS: nil)
        updateStage("vpn_domain_urlsession", status: .blocked, detail: detail, latencyMS: nil)
        updateStage("ipv6_bypass_guard", status: .blocked, detail: detail, latencyMS: nil)
    }

    private func updateStage(_ id: String, status: StageStatus, detail: String, latencyMS: Int?) {
        guard let index = stageTests.firstIndex(where: { $0.id == id }) else { return }
        stageTests[index] = StageTestResult(
            id: stageTests[index].id,
            title: stageTests[index].title,
            status: status,
            detail: detail,
            latencyMS: latencyMS
        )
        if status != .running {
            appendLog("\(stageTests[index].title): \(status.title) - \(detail)")
        }
        writeStageTestReport()
    }

    private func updateScannerStage(_ id: String, status: StageStatus, detail: String, latencyMS: Int?) {
        guard let index = scannerTests.firstIndex(where: { $0.id == id }) else { return }
        scannerTests[index] = StageTestResult(
            id: scannerTests[index].id,
            title: scannerTests[index].title,
            status: status,
            detail: detail,
            latencyMS: latencyMS
        )
        if status != .running {
            appendLog("\(scannerTests[index].title): \(status.title) - \(detail)")
        }
    }

    private func updateResolverScannerStage(_ id: String, status: StageStatus, detail: String, latencyMS: Int?) {
        guard let index = resolverScannerTests.firstIndex(where: { $0.id == id }) else { return }
        resolverScannerTests[index] = StageTestResult(
            id: resolverScannerTests[index].id,
            title: resolverScannerTests[index].title,
            status: status,
            detail: detail,
            latencyMS: latencyMS
        )
        if status != .running {
            appendLog("\(resolverScannerTests[index].title): \(status.title) - \(detail)")
        }
    }

    private func writeStageTestReport() {
        guard let directory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            return
        }

        let report = StageTestSnapshot(
            generatedAt: ISO8601DateFormatter().string(from: Date()),
            stages: stageTests,
            metrics: metrics
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(report) else {
            return
        }

        try? data.write(to: directory.appendingPathComponent("stage-tests.json"), options: .atomic)
    }

    private func waitForConnectedStageRunToFinish(timeoutSeconds: Int) async {
        for _ in 0..<(timeoutSeconds * 2) {
            if !isRunningConnectedStageTests {
                return
            }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
    }

    #if DEBUG
    private static var shouldRunMasterDNSDeviceTest: Bool {
        ProcessInfo.processInfo.arguments.contains("--autotest-masterdns") ||
            ProcessInfo.processInfo.environment["VCG_AUTOTEST_MASTERDNS"] == "1"
    }

    private static var shouldRunAutomatedTransportSweep: Bool {
        ProcessInfo.processInfo.arguments.contains("--autotest-all-transports") ||
            ProcessInfo.processInfo.environment["VCG_AUTOTEST_ALL_TRANSPORTS"] == "1"
    }

    private static var shouldRunHcaptchaSNITest: Bool {
            ProcessInfo.processInfo.arguments.contains("--autotest-hcaptcha-sni") ||
            ProcessInfo.processInfo.environment["VCG_AUTOTEST_HCAPTCHA_SNI"] == "1"
    }

    private func runMasterDNSDeviceTest() async {
        appendLog("MasterDNS device test started.")
        await tunnelController.stop()
        try? await Task.sleep(nanoseconds: 2_000_000_000)

        selectTransport(.dns)
        profile.dnsProtocol = .masterDNS
        profile.applyDNSRuntimeDefaults()
        stageTests = StageTestResult.plan(for: .dns).map {
            StageTestResult(id: $0.id, title: $0.title, status: .running, detail: "Running MasterDNS device test...", latencyMS: nil)
        }

        backupRouteHealth = .checking
        backupRouteHealth = await masterDNSBackupReachability()
        appendLog("MasterDNS backup route: \(backupRouteHealth.reportLabel).")
        writeSupportReport()

        await connectAndRunDNSStageTests(label: "MasterDNS")
        let latestMetrics = (try? await tunnelController.fetchMetrics(quotaBudget: metrics.quotaBudget)) ?? metrics
        metrics = latestMetrics
        let currentStatus = await tunnelController.currentStatus()
        status = currentStatus

        let snapshot = TransportSweepSnapshot(
            transport: TransportTab.dns.rawValue,
            title: "MasterDNS",
            generatedAt: ISO8601DateFormatter().string(from: Date()),
            attemptedConnection: true,
            connectedAtEnd: currentStatus.isConnected,
            note: "Debug-only MasterDNS test. iOS DNS is pointed at FakeDNS; MasterDNS uses the resolver pool underneath.",
            stages: stageTests,
            metrics: latestMetrics
        )
        writeTransportSweepReport(snapshots: [snapshot], completed: true)
        writeSupportReport()
        appendLog("MasterDNS device test completed.")
    }

    private func runHcaptchaSNITest() async {
        appendLog("hCaptcha SNI device test started.")
        await tunnelController.stop()
        try? await Task.sleep(nanoseconds: 2_000_000_000)

        selectTransport(.vibeCore)
        profile.mode = .xrayCore
        profile.coreConfigSource = .shareLink
        profile.xrayShareLink = TestRelayDefaults.vibeCoreShareLink
        profile.xrayConfigJSON = ""
        profile.sniSpoofingEnabled = true
        profile.scanProvider = .cloudflare
        profile.scanIPRange = ScanProvider.cloudflare.defaultIPRange
        profile.scanSNIHostname = "hcaptcha.com"
        normalizeProfile()

        stageTests = StageTestResult.plan(for: .vibeCore).map {
            StageTestResult(id: $0.id, title: $0.title, status: .running, detail: "Testing Vibe with hcaptcha.com SNI...", latencyMS: nil)
        }
        scannerTests = StageTestResult.plan(for: .sniIPScan).map {
            StageTestResult(id: $0.id, title: $0.title, status: .running, detail: "Testing Cloudflare IPs with hcaptcha.com SNI...", latencyMS: nil)
        }

        let scanSummary = await runScannerStageTests()
        if let bestIP = scanSummary.bestIP {
            profile.coreEndpointOverride = bestIP
            appendLog("Vibe endpoint override set to \(bestIP) for hCaptcha SNI test.")
        } else {
            profile.coreEndpointOverride = ""
            appendLog("No scanner endpoint override found; Vibe will use the config host.")
        }
        await connectAndRunCoreStageTests(label: "Vibe hCaptcha SNI")

        let latestMetrics = (try? await tunnelController.fetchMetrics(quotaBudget: metrics.quotaBudget)) ?? metrics
        metrics = latestMetrics
        let currentStatus = await tunnelController.currentStatus()
        status = currentStatus

        let snapshot = TransportSweepSnapshot(
            transport: TransportTab.vibeCore.rawValue,
            title: "Vibe hCaptcha SNI",
            generatedAt: ISO8601DateFormatter().string(from: Date()),
            attemptedConnection: true,
            connectedAtEnd: currentStatus.isConnected,
            note: "SNI spoofing enabled; provider share link sends sni=\(scanSummary.bestSNI ?? "hcaptcha.com") and endpoint=\(scanSummary.bestIP ?? "share-link-host").",
            stages: stageTests + scannerTests,
            metrics: latestMetrics
        )
        writeHcaptchaSNITestReport(snapshot: snapshot)
        appendLog("hCaptcha SNI device test completed.")
    }

    private func runAutomatedTransportSweep() async {
        appendLog("Automated transport sweep started.")
        await tunnelController.stop()
        try? await Task.sleep(nanoseconds: 2_000_000_000)

        var snapshots: [TransportSweepSnapshot] = []
        for transport in TransportTab.transportCases {
            let snapshot = await runAutomatedTransportCase(transport)
            snapshots.append(snapshot)
            writeTransportSweepReport(snapshots: snapshots, completed: false)
        }

        await tunnelController.stop()
        writeTransportSweepReport(snapshots: snapshots, completed: true)
        appendLog("Automated transport sweep completed.")
    }

    private func runAutomatedTransportCase(_ transport: TransportTab) async -> TransportSweepSnapshot {
        appendLog("Autotest: \(transport.title)")
        await tunnelController.stop()
        try? await Task.sleep(nanoseconds: 1_500_000_000)

        selectTransport(transport)
        applyAutomatedDefaults(for: transport)
        stageTests = StageTestResult.plan(for: transport).map {
            StageTestResult(id: $0.id, title: $0.title, status: .running, detail: "Running automated device test...", latencyMS: nil)
        }

        var attemptedConnection = false
        var note: String?
        var extraStages: [StageTestResult] = []

        switch transport {
        case .appsScript:
            connectAfterStageTests = true
            await runAppStageTests()
            await waitForConnectedStageRunToFinish(timeoutSeconds: 90)
            attemptedConnection = true
        case .vibeCore:
            await runScannerStageTests()
            extraStages = scannerTests
            attemptedConnection = true
            await connectAndRunCoreStageTests(label: transport.title)
        case .dns:
            await runResolverScannerStageTests()
            extraStages = resolverScannerTests
            attemptedConnection = canConnectSelectedTransport
            if attemptedConnection {
                await connectAndRunDNSStageTests(label: transport.title)
            } else {
                await runDNSTransportStageTests()
                note = "\(profile.dnsProtocol.title) is not connectable in this build."
            }
        case .mitm:
            attemptedConnection = false
            await runMITMStageTests()
            note = "\(transport.title) is isolated from Vibe; native MITM engine is not linked yet."
        case .shirokhorshid:
            await runScannerStageTests()
            extraStages = scannerTests
            attemptedConnection = canConnectSelectedTransport
            if attemptedConnection {
                await connectAndRunPsiphonStageTests(label: transport.title)
            } else {
                await runPsiphonStageTests()
                note = "Shirokhorshid/Psiphon config or embedded server entries are missing."
            }
        case .sniIPScan:
            await runScanStageTests()
            note = "Scan is a tool tab, not a VPN transport."
        }
        stageTests.append(contentsOf: extraStages)

        let latestMetrics = (try? await tunnelController.fetchMetrics(quotaBudget: metrics.quotaBudget)) ?? metrics
        metrics = latestMetrics
        let currentStatus = await tunnelController.currentStatus()
        status = currentStatus

        let snapshot = TransportSweepSnapshot(
            transport: transport.rawValue,
            title: transport.title,
            generatedAt: ISO8601DateFormatter().string(from: Date()),
            attemptedConnection: attemptedConnection,
            connectedAtEnd: currentStatus.isConnected,
            note: note,
            stages: stageTests,
            metrics: latestMetrics
        )

        await tunnelController.stop()
        try? await Task.sleep(nanoseconds: 1_500_000_000)
        return snapshot
    }

    private func applyAutomatedDefaults(for transport: TransportTab) {
        switch transport {
        case .appsScript:
            profile.applyFixedRelayDefaults()
        case .vibeCore:
            profile.mode = .xrayCore
            profile.coreConfigSource = .shareLink
            profile.xrayShareLink = TestRelayDefaults.vibeCoreShareLink
            profile.xrayConfigJSON = ""
        case .dns:
            profile.dnsProtocol = .masterDNS
            profile.applyDNSRuntimeDefaults()
        case .mitm:
            profile.applyMITMDefaults()
        case .shirokhorshid:
            profile.applyShirokhorshidDefaults()
        case .sniIPScan:
            profile.applyScanProviderDefaults()
        }
        normalizeProfile()
    }

    private func connectAndRunCoreStageTests(label: String) async {
        do {
            try await tunnelController.start(profile: profile)
            let connected = await waitForTunnelConnection(seconds: 90)
            guard connected else {
                await tunnelController.stop()
                markAllCurrentStagesFailed("\(label) did not reach connected status after startVPNTunnel.")
                return
            }
            await runVibeCoreStageTests()
        } catch {
            markAllCurrentStagesFailed("\(label) failed to start: \(error.localizedDescription)")
        }
    }

    private func connectAndRunDNSStageTests(label: String) async {
        do {
            let startProfile = try await profilePreparedForTunnelStart(profile)
            try await tunnelController.start(profile: startProfile)
            let connected = await waitForTunnelConnection(seconds: 90)
            guard connected else {
                await tunnelController.stop()
                markAllCurrentStagesFailed("\(label) did not reach connected status after startVPNTunnel.")
                return
            }
            await runDNSTransportStageTests()
        } catch {
            markAllCurrentStagesFailed("\(label) failed to start: \(error.localizedDescription)")
        }
    }

    private func connectAndRunPsiphonStageTests(label: String) async {
        do {
            try await tunnelController.start(profile: profile)
            let connected = await waitForTunnelConnection(seconds: max(30, profile.psiphonEstablishTunnelTimeoutSeconds + 10))
            guard connected else {
                await tunnelController.stop()
                markAllCurrentStagesFailed("\(label) did not reach connected status after startVPNTunnel.")
                return
            }
            await runPsiphonStageTests()
        } catch {
            markAllCurrentStagesFailed("\(label) failed to start: \(error.localizedDescription)")
        }
    }

    private func waitForTunnelConnection(seconds: Int) async -> Bool {
        for _ in 0..<(seconds * 2) {
            let currentStatus = await tunnelController.currentStatus()
            status = currentStatus
            if currentStatus.isConnected {
                return true
            }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
        return false
    }

    private func markAllCurrentStagesFailed(_ detail: String) {
        for stage in stageTests {
            updateStage(stage.id, status: .failed, detail: detail, latencyMS: nil)
        }
    }

    private func writeTransportSweepReport(snapshots: [TransportSweepSnapshot], completed: Bool) {
        guard let directory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            return
        }

        let report = TransportSweepReport(
            generatedAt: ISO8601DateFormatter().string(from: Date()),
            completed: completed,
            snapshots: snapshots
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(report) else {
            return
        }
        try? data.write(to: directory.appendingPathComponent("transport-sweep.json"), options: .atomic)
    }

    private func writeHcaptchaSNITestReport(snapshot: TransportSweepSnapshot) {
        guard let directory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            return
        }

        let report = TransportSweepReport(
            generatedAt: ISO8601DateFormatter().string(from: Date()),
            completed: true,
            snapshots: [snapshot]
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(report) else {
            return
        }
        try? data.write(to: directory.appendingPathComponent("hcaptcha-sni-report.json"), options: .atomic)
    }
    #endif

}

enum LinkHealth: Equatable {
    case unknown
    case checking
    case online(Int?)
    case offline(String)

    var isChecking: Bool {
        if case .checking = self { return true }
        return false
    }

    var reportLabel: String {
        switch self {
        case .unknown:
            return "not checked"
        case .checking:
            return "checking"
        case .online(let latency):
            return latency.map { "online \($0) ms" } ?? "online"
        case .offline(let detail):
            return "offline: \(detail)"
        }
    }
}

struct SupportReport: Codable, Equatable {
    let generatedAt: String
    let selectedTransport: String
    let connectedTransport: String?
    let status: String
    let internetHealth: String
    let backupRouteHealth: String
    let profile: SafeProfileSnapshot
    let stages: [StageTestResult]
    let scannerStages: [StageTestResult]
    let resolverStages: [StageTestResult]
    let metrics: RelayMetrics
    let logs: [String]
}

struct SafeProfileSnapshot: Codable, Equatable {
    let mode: String
    let appScriptDeploymentID: String
    let coreConfigSource: String
    let coreTransport: String
    let coreOutbound: String
    let coreProvider: String
    let coreSpoofable: Bool
    let sniSpoofingEnabled: Bool
    let scanProvider: String
    let scanIPRange: String
    let scanSNIHostname: String
    let dnsProtocol: String
    let dnsTunnelDomain: String
    let dnsResolverStrategy: String
    let psiphonConfigured: Bool
    let mtu: Int

    init(profile: RelayProfile) {
        let summary = profile.coreConfigSummary
        mode = profile.mode.rawValue
        appScriptDeploymentID = profile.appScriptDeploymentID
        coreConfigSource = profile.coreConfigSource.title
        coreTransport = summary.transportLabel
        coreOutbound = summary.outboundLabel
        coreProvider = summary.providerLabel
        coreSpoofable = summary.isSpoofable
        sniSpoofingEnabled = profile.sniSpoofingEnabled
        scanProvider = profile.scanProvider.title
        scanIPRange = profile.scanIPRange
        scanSNIHostname = profile.scanSNIHostname
        dnsProtocol = profile.dnsProtocol.title
        dnsTunnelDomain = profile.dnsTunnelDomain
        dnsResolverStrategy = profile.dnsResolverStrategy.title
        psiphonConfigured = profile.hasPsiphonConfig
        mtu = profile.mtu
    }
}

struct StageProbe {
    let ok: Bool
    let detail: String
    let latencyMS: Int?
    let preview: String
}

nonisolated private final class ProbeCompletion: @unchecked Sendable {
    private let lock = NSLock()
    private var didFinish = false
    private let startedAt: Date
    private let connection: NWConnection
    private let continuation: CheckedContinuation<StageProbe, Never>

    init(startedAt: Date, connection: NWConnection, continuation: CheckedContinuation<StageProbe, Never>) {
        self.startedAt = startedAt
        self.connection = connection
        self.continuation = continuation
    }

    func finish(ok: Bool, detail: String) {
        lock.lock()
        if didFinish {
            lock.unlock()
            return
        }
        didFinish = true
        lock.unlock()

        let elapsed = Int(Date().timeIntervalSince(startedAt) * 1_000)
        connection.cancel()
        continuation.resume(returning: StageProbe(ok: ok, detail: detail, latencyMS: elapsed, preview: ""))
    }
}

struct CDNScanSummary {
    let successCount: Int
    let totalCount: Int
    let bestLatencyMS: Int?
    let bestIP: String?
    let bestSNI: String?
    let engineDetail: String
    let resultDetail: String
}

enum StageStatus: String, Codable {
    case waiting
    case running
    case passed
    case failed
    case blocked

    var title: String {
        switch self {
        case .waiting:
            "Waiting"
        case .running:
            "Running"
        case .passed:
            "Pass"
        case .failed:
            "Fail"
        case .blocked:
            "Blocked"
        }
    }
}

struct StageTestResult: Identifiable, Codable, Equatable {
    let id: String
    let title: String
    let status: StageStatus
    let detail: String
    let latencyMS: Int?

    static func plan(for transport: TransportTab) -> [StageTestResult] {
        switch transport {
        case .appsScript:
            appsScriptPlan
        case .vibeCore:
            corePlan(label: "Vibe")
        case .sniIPScan:
            scanPlan
        case .dns:
            dnsPlan
        case .mitm:
            mitmPlan
        case .shirokhorshid:
            psiphonPlan
        }
    }

    private static let appsScriptPlan = [
        StageTestResult(id: "config", title: "Fixed test config", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "phone_vps_control", title: "Phone -> VPS Worker control", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "phone_apps_script", title: "Phone -> Apps Script", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "apps_script_vps", title: "Apps Script -> VPS Worker", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "provider_goose", title: "PacketTunnel Goose -> Internet", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "provider_socks", title: "Provider SOCKS -> Goose -> Internet", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "vpn_ip_urlsession", title: "App IPv4 -> Internet", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "vpn_domain_urlsession", title: "App domain -> Internet", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "ipv6_bypass_guard", title: "IPv6 bypass guard", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "vpn_stability", title: "VPN stays connected", status: .waiting, detail: "Not run yet.", latencyMS: nil)
    ]

    private static func corePlan(label: String) -> [StageTestResult] {
        [
            StageTestResult(id: "core_config", title: "\(label) config", status: .waiting, detail: "Not run yet.", latencyMS: nil),
            StageTestResult(id: "core_profile", title: "\(label) profile", status: .waiting, detail: "Not run yet.", latencyMS: nil),
            StageTestResult(id: "core_packet_tunnel", title: "PacketTunnel \(label)", status: .waiting, detail: "Not run yet.", latencyMS: nil),
            StageTestResult(id: "core_internet", title: "\(label) -> Internet", status: .waiting, detail: "Not run yet.", latencyMS: nil),
            StageTestResult(id: "core_stability", title: "\(label) stays connected", status: .waiting, detail: "Not run yet.", latencyMS: nil)
        ]
    }

    private static let psiphonPlan = [
        StageTestResult(id: "psiphon_config", title: "Psiphon config", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "psiphon_profile", title: "Psiphon profile", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "psiphon_packet_tunnel", title: "PacketTunnel Psiphon", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "psiphon_internet", title: "Psiphon -> Internet", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "psiphon_stability", title: "Psiphon stays connected", status: .waiting, detail: "Not run yet.", latencyMS: nil)
    ]

    private static let mitmPlan = [
        StageTestResult(id: "mitm_config", title: "MITM config", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "mitm_profile", title: "MITM profile", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "mitm_packet_tunnel", title: "PacketTunnel MITM", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "mitm_internet", title: "MITM -> Internet", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "mitm_stability", title: "MITM stays connected", status: .waiting, detail: "Not run yet.", latencyMS: nil)
    ]

    private static let scanPlan = [
        StageTestResult(id: "scan_config", title: "Scan target", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "scan_engine", title: "CDN/SNI probe", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "scan_results", title: "Candidate feed", status: .waiting, detail: "Not run yet.", latencyMS: nil)
    ]

    static let resolverScanPlan = [
        StageTestResult(id: "resolver_config", title: "Resolver candidates", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "resolver_probe", title: "Resolver probe", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "resolver_results", title: "Resolver feed", status: .waiting, detail: "Not run yet.", latencyMS: nil)
    ]

    private static let dnsPlan = [
        StageTestResult(id: "dns_config", title: "DNS tunnel config", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "dns_resolvers", title: "Resolver pool", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "dns_core", title: "DNS tunnel bridge", status: .waiting, detail: "Not run yet.", latencyMS: nil),
        StageTestResult(id: "dns_packet_tunnel", title: "PacketTunnel DNS route", status: .waiting, detail: "Not run yet.", latencyMS: nil)
    ]

}

struct StageTestSnapshot: Codable, Equatable {
    let generatedAt: String
    let stages: [StageTestResult]
    let metrics: RelayMetrics
}

#if DEBUG
struct TransportSweepReport: Codable, Equatable {
    let generatedAt: String
    let completed: Bool
    let snapshots: [TransportSweepSnapshot]
}

struct TransportSweepSnapshot: Codable, Equatable {
    let transport: String
    let title: String
    let generatedAt: String
    let attemptedConnection: Bool
    let connectedAtEnd: Bool
    let note: String?
    let stages: [StageTestResult]
    let metrics: RelayMetrics
}
#endif
