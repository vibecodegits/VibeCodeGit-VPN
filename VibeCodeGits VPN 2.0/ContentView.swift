import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 14) {
                    StatusPanel()
                    TransportTabs()
                    ActiveTransportPanel()
                    if model.selectedTransport.supportsCDNDiscovery {
                        CDNDiscoveryPanel()
                    } else if model.selectedTransport == .dns {
                        ResolverDiscoveryPanel()
                    }
                    MetricsStrip()
                    StageTestsPanel()
                    if model.showsDetailedLog {
                        LogPanel()
                    }
                }
                .padding(16)
            }
            .background(AppTheme.background)
            .navigationTitle("")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    AppTitleBar()
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    AppSettingsMenu()
                }
            }
        }
    }
}

private struct AppTitleBar: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        HStack(spacing: 9) {
            Text("VibeCodeGit")
                .font(.headline.weight(.bold))
                .foregroundStyle(AppTheme.textPrimary)
            HealthIndicator(title: "Internet", health: model.internetHealth) {
                model.refreshInternetHealth(force: true)
            }
            HealthIndicator(title: "Backup", health: model.backupRouteHealth) {
                model.refreshBackupRouteHealth(force: true)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

private struct HealthIndicator: View {
    let title: String
    let health: LinkHealth
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 4) {
                if health.isChecking {
                    ProgressView()
                        .controlSize(.mini)
                        .tint(AppTheme.gold)
                        .frame(width: 9, height: 9)
                } else {
                    Circle()
                        .fill(color)
                        .frame(width: 7, height: 7)
                }
                Text(title)
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(AppTheme.textSecondary)
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 4)
            .background(color.opacity(0.10))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(title) health")
    }

    private var color: Color {
        switch health {
        case .unknown, .checking:
            AppTheme.gold
        case .online:
            AppTheme.mint
        case .offline:
            AppTheme.coral
        }
    }
}

private struct AppSettingsMenu: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        Menu {
            Button {
                model.resetVPNSettings()
            } label: {
                Label("Reset VPN Profile", systemImage: "arrow.counterclockwise.circle")
            }

            Button {
                model.writeSupportReport()
            } label: {
                Label("Send Log Report", systemImage: "paperplane")
            }

            Button {
                model.refreshReachability(force: true)
            } label: {
                Label("Refresh Health", systemImage: "arrow.clockwise")
            }

            Toggle(isOn: $model.showsDetailedLog) {
                Label("Detailed Log", systemImage: "doc.text.magnifyingglass")
            }
        } label: {
            Image(systemName: "ellipsis.circle")
                .font(.title3.weight(.semibold))
                .foregroundStyle(AppTheme.textPrimary)
                .frame(width: 34, height: 34)
        }
        .accessibilityLabel("Settings")
    }
}

private struct StatusPanel: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .center, spacing: 12) {
                StatusGlyph(status: model.status)

                VStack(alignment: .leading, spacing: 3) {
                    Text(model.status.title)
                        .font(.title3.weight(.bold))
                        .foregroundStyle(AppTheme.textPrimary)
                    Text(model.connectionSubtitle)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(AppTheme.textSecondary)
                }

                Spacer()
            }

            Button {
                model.status.isConnected ? model.disconnect() : model.connect()
            } label: {
                Label(connectTitle, systemImage: model.status.isConnected ? "stop.fill" : "play.fill")
                    .frame(maxWidth: .infinity, minHeight: 44)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(!model.canConnectSelectedTransport && !model.status.isConnected)
        }
        .sectionSurface()
    }

    private var connectTitle: String {
        if model.status.isConnected {
            return "Disconnect"
        }
        return model.canConnectSelectedTransport ? "Connect" : "Not Wired"
    }
}

private struct StatusGlyph: View {
    let status: TunnelStatus

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 8)
                .fill(color.opacity(0.13))
            Image(systemName: icon)
                .font(.system(size: 23, weight: .bold))
                .foregroundStyle(color)
        }
        .frame(width: 50, height: 50)
    }

    private var icon: String {
        switch status {
        case .connected:
            "checkmark.shield.fill"
        case .connecting:
            "arrow.triangle.2.circlepath"
        case .failed:
            "exclamationmark.triangle.fill"
        case .disconnected:
            "shield.lefthalf.filled"
        }
    }

    private var color: Color {
        switch status {
        case .connected:
            AppTheme.mint
        case .connecting:
            AppTheme.gold
        case .failed:
            AppTheme.coral
        case .disconnected:
            AppTheme.ink
        }
    }
}

private struct TransportTabs: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(TransportTab.transportCases) { tab in
                    Button {
                        model.selectTransport(tab)
                    } label: {
                        VStack(spacing: 6) {
                            Image(systemName: tab.icon)
                                .font(.system(size: 17, weight: .semibold))
                            Text(tab.shortTitle)
                                .font(.caption.weight(.bold))
                                .lineLimit(1)
                                .minimumScaleFactor(0.78)
                        }
                        .foregroundStyle(model.selectedTransport == tab ? AppTheme.tabSelectedText : AppTheme.textSecondary)
                        .frame(width: 82, height: 62)
                        .background(model.selectedTransport == tab ? AppTheme.tabSelected : AppTheme.tabIdle)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .overlay {
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(model.selectedTransport == tab ? AppTheme.tabSelectedBorder : AppTheme.line)
                        }
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(tab.title)
                }
            }
            .padding(.vertical, 2)
        }
    }
}

private struct ActiveTransportPanel: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline) {
                SectionTitle(model.selectedTransport.title)
                StatusPill(title: model.selectedTransport.statusTitle, color: model.selectedTransport.statusColor.swiftUIColor)
            }

            switch model.selectedTransport {
            case .vibeCore:
                CoreTransportView()
            case .sniIPScan:
                ScanTransportView()
            case .appsScript:
                AppsScriptTransportView()
            case .mitm:
                MITMTransportView()
            case .dns:
                DNSTransportView()
            case .shirokhorshid:
                ShirokhorshidTransportView()
            }
        }
        .sectionSurface()
    }
}

private struct AppsScriptTransportView: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            BrandHeader(kind: .appsScript)

            FormField("Deployment ID") {
                TextField("Apps Script deployment ID", text: $model.profile.appScriptDeploymentID)
                    .textFieldStyle(.roundedBorder)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.footnote, design: .monospaced))
            }

            RouteSteps(rows: [
                RouteStepModel(index: 1, title: "iPhone", detail: "PacketTunnel"),
                RouteStepModel(index: 2, title: "Goose", detail: "Encrypted frames"),
                RouteStepModel(index: 3, title: "Apps Script", detail: model.profile.hasAppsScriptExecURL ? maskedURL(model.profile.transportURL) : "Missing /exec"),
                RouteStepModel(index: 4, title: "VPS Worker", detail: "Configured relay endpoint"),
                RouteStepModel(index: 5, title: "Exit", detail: "Goose server")
            ])
        }
    }

    private func maskedURL(_ value: String) -> String {
        guard let url = URL(string: value), let host = url.host else {
            return "Invalid URL"
        }
        return "\(host)/.../exec"
    }
}

private struct ShirokhorshidTransportView: View {
    @EnvironmentObject private var model: RelayAppModel

    private var configState: String {
        model.profile.psiphonConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "Missing" : "Set"
    }

    private var serverEntryState: String {
        model.profile.psiphonEmbeddedServerEntries.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "Missing" : "Set"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            BrandHeader(kind: .psiphon)

            FormField("Psiphon Config JSON") {
                TextEditor(text: $model.profile.psiphonConfigJSON)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(minHeight: 116)
                    .scrollContentBackground(.hidden)
                    .background(AppTheme.inputBackground)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .overlay {
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(AppTheme.line)
                    }
            }

            FormField("Embedded Server Entries") {
                TextEditor(text: $model.profile.psiphonEmbeddedServerEntries)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(minHeight: 94)
                    .scrollContentBackground(.hidden)
                    .background(AppTheme.inputBackground)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .overlay {
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(AppTheme.line)
                    }
            }

            FormField("Establish Timeout") {
                Stepper("\(model.profile.psiphonEstablishTunnelTimeoutSeconds) seconds", value: $model.profile.psiphonEstablishTunnelTimeoutSeconds, in: 5...60, step: 5)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(AppTheme.textPrimary)
            }

            TransportRoadmapView(rows: [
                TransportRoadmapRow(icon: "sun.max", title: "Engine", value: "Psiphon"),
                TransportRoadmapRow(icon: "curlybraces", title: "Config", value: configState),
                TransportRoadmapRow(icon: "list.bullet.rectangle", title: "Server entries", value: serverEntryState),
                TransportRoadmapRow(icon: "iphone.gen3", title: "PacketTunnel", value: "tun2socks -> Psiphon SOCKS")
            ])
        }
    }
}

private struct CoreTransportView: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        let summary = model.profile.coreConfigSummary

        VStack(alignment: .leading, spacing: 12) {
            FormField("Config Source") {
                Picker("Config Source", selection: $model.profile.coreConfigSource) {
                    ForEach(CoreConfigSource.vibeCoreCases) { source in
                        Text(source.title).tag(source)
                    }
                }
                .pickerStyle(.menu)
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            switch model.profile.coreConfigSource {
            case .shareLink:
                FormField("Config Link") {
                    TextField("vless://, vmess://, trojan://, ss://, socks://", text: $model.profile.xrayShareLink, axis: .vertical)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.footnote, design: .monospaced))
                        .lineLimit(2...5)
                }
            case .jsonConfig:
                FormField("JSON Config") {
                    TextEditor(text: $model.profile.xrayConfigJSON)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(minHeight: 118)
                        .scrollContentBackground(.hidden)
                        .background(AppTheme.inputBackground)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .overlay {
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(AppTheme.line)
                        }
                }
            case .moavJSON:
                FormField("MoaV JSON") {
                    TextEditor(text: $model.profile.xrayConfigJSON)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(minHeight: 118)
                        .scrollContentBackground(.hidden)
                        .background(AppTheme.inputBackground)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .overlay {
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(AppTheme.line)
                        }
                }
            }

            Toggle(isOn: $model.profile.sniSpoofingEnabled) {
                HStack(spacing: 8) {
                    Label("SNI spoofing", systemImage: "globe.badge.chevron.backward")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(summary.isSpoofable ? AppTheme.textPrimary : AppTheme.textSecondary)
                    Spacer()
                    StatusPill(title: summary.spoofingLabel, color: summary.isSpoofable ? AppTheme.mint : AppTheme.textSecondary)
                }
            }
            .toggleStyle(.switch)
            .disabled(!summary.isSpoofable)

            TransportRoadmapView(rows: [
                TransportRoadmapRow(icon: "point.3.connected.trianglepath.dotted", title: "Transport", value: summary.transportLabel),
                TransportRoadmapRow(icon: "server.rack", title: "Outbound", value: summary.outboundLabel),
                TransportRoadmapRow(icon: "globe.badge.chevron.backward", title: "SNI", value: summary.sniLabel),
                TransportRoadmapRow(icon: "network", title: "CDN", value: summary.providerLabel)
            ])
        }
    }
}

private struct MITMTransportView: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            TransportRoadmapView(rows: [
                TransportRoadmapRow(icon: "lock.slash", title: "Engine", value: "MITM"),
                TransportRoadmapRow(icon: "network", title: "Route", value: "Fronted HTTP"),
                TransportRoadmapRow(icon: "iphone.gen3", title: "PacketTunnel", value: "Native core pending"),
                TransportRoadmapRow(icon: "xmark.shield", title: "Vibe config", value: "Not shared")
            ])
        }
    }
}

private struct ScanTransportView: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            FormField("CDN Provider") {
                HStack(spacing: 10) {
                    Picker("CDN Provider", selection: $model.profile.scanProvider) {
                        ForEach(ScanProvider.allCases) { provider in
                            Text(provider.title).tag(provider)
                        }
                    }
                    .pickerStyle(.menu)
                    .onChange(of: model.profile.scanProvider) { _, _ in
                        model.applyScanProviderDefaults()
                    }
                    Spacer()
                    StatusPill(title: model.profile.discoveryProviderLabel, color: AppTheme.blue)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            FormField("IP Ranges / Candidates") {
                TextEditor(text: $model.profile.scanIPRange)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.footnote, design: .monospaced))
                    .frame(minHeight: 88)
                    .scrollContentBackground(.hidden)
                    .background(AppTheme.inputBackground)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .overlay {
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(AppTheme.line)
                    }
            }

            FormField("SNI Hostnames") {
                TextEditor(text: $model.profile.scanSNIHostname)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.footnote, design: .monospaced))
                    .frame(minHeight: 88)
                    .scrollContentBackground(.hidden)
                    .background(AppTheme.inputBackground)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .overlay {
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(AppTheme.line)
                    }
            }

            TransportRoadmapView(rows: [
                TransportRoadmapRow(icon: "scope", title: "Discovery target", value: model.profile.scanProvider.title),
                TransportRoadmapRow(icon: "number", title: "IP candidates", value: "\(candidateCount(model.profile.scanIPRange)) entries"),
                TransportRoadmapRow(icon: "globe.badge.chevron.backward", title: "SNI pool", value: "\(candidateCount(model.profile.scanSNIHostname)) hostnames")
            ])
        }
    }

    private func candidateCount(_ text: String) -> Int {
        text
            .split(whereSeparator: { $0.isNewline || $0 == "," || $0 == ";" || $0 == " " || $0 == "\t" })
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
            .count
    }
}

private struct DNSTransportView: View {
    @EnvironmentObject private var model: RelayAppModel

    private var resolverCount: Int {
        model.profile.dnsResolversText
            .split(whereSeparator: { $0.isNewline || $0 == "," || $0 == " " || $0 == "\t" })
            .count
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            FormField("Protocol") {
                Picker("Protocol", selection: $model.profile.dnsProtocol) {
                    ForEach(DNSTransportProtocol.allCases) { transport in
                        Text(transport.title).tag(transport)
                    }
                }
                .pickerStyle(.segmented)
                .onChange(of: model.profile.dnsProtocol) { _, _ in
                    model.applyDNSProtocolDefaults()
                }
            }

            Text(model.profile.dnsProtocol.summary)
                .font(.footnote)
                .foregroundStyle(AppTheme.textSecondary)

            FormField("Tunnel Domain") {
                TextField("s.example.com", text: $model.profile.dnsTunnelDomain)
                    .textFieldStyle(.roundedBorder)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.system(.footnote, design: .monospaced))
            }

            FormField(model.profile.dnsProtocol.keyFieldTitle) {
                if model.profile.dnsProtocol.usesSeparateKey {
                    SecureField("Required by the selected DNS server", text: $model.profile.dnsEncryptionKey)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.footnote, design: .monospaced))
                } else {
                    HStack(spacing: 10) {
                        Image(systemName: "key.horizontal.fill")
                            .foregroundStyle(AppTheme.mint)
                        Text("Embedded VLESS ID in the MoaV XDNS JSON")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(AppTheme.textPrimary)
                        Spacer()
                        StatusPill(title: "Built in", color: AppTheme.mint)
                    }
                    .frame(minHeight: 38)
                    .padding(.horizontal, 12)
                    .background(AppTheme.inputBackground)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .overlay {
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(AppTheme.line)
                    }
                }
            }

            if model.profile.dnsProtocol == .moavXDNS {
                FormField("XDNS JSON") {
                    TextEditor(text: $model.profile.dnsXDNSConfigJSON)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(minHeight: 104)
                        .scrollContentBackground(.hidden)
                        .background(AppTheme.inputBackground)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .overlay {
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(AppTheme.line)
                        }
                }
            }

            FormField("Resolver Strategy") {
                Picker("Resolver Strategy", selection: $model.profile.dnsResolverStrategy) {
                    ForEach(DNSResolverStrategy.allCases) { strategy in
                        Text(strategy.title).tag(strategy)
                    }
                }
                .pickerStyle(.menu)
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            FormField("Resolvers") {
                TextEditor(text: $model.profile.dnsResolversText)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(minHeight: 92)
                    .scrollContentBackground(.hidden)
                    .background(AppTheme.inputBackground)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .overlay {
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(AppTheme.line)
                    }
            }

            TransportRoadmapView(rows: [
                TransportRoadmapRow(icon: "dot.radiowaves.left.and.right", title: "Protocol", value: model.profile.dnsProtocol.title),
                TransportRoadmapRow(icon: "server.rack", title: "Domain", value: model.profile.dnsTunnelDomain.isEmpty ? "Missing" : model.profile.dnsTunnelDomain),
                TransportRoadmapRow(icon: "key.horizontal", title: "Credential", value: model.profile.dnsProtocol.usesSeparateKey ? (model.profile.dnsEncryptionKey.isEmpty ? "Missing" : "Set") : "Embedded"),
                TransportRoadmapRow(icon: "point.3.connected.trianglepath.dotted", title: "Resolvers", value: "\(resolverCount) / \(model.profile.dnsResolverStrategy.title)"),
                TransportRoadmapRow(icon: "iphone.gen3", title: "PacketTunnel", value: packetTunnelStatus)
            ])
        }
    }

    private var packetTunnelStatus: String {
        switch model.profile.dnsProtocol {
        case .moavXDNS:
            "DNS mode -> XDNS core"
        case .masterDNS:
            "MasterDNS app bridge -> PacketTunnel"
        case .dnstt:
            "DNSTT core not wired yet"
        case .slipstream:
            "Slipstream core not wired yet"
        }
    }
}

private struct CDNDiscoveryPanel: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                SectionTitle(model.selectedTransport == .shirokhorshid ? "Fronting Discovery" : "Vibe Discovery")
                StatusPill(title: model.profile.discoveryProviderLabel, color: AppTheme.blue)
                Spacer()
                Button {
                    model.runScanner()
                } label: {
                    Label(model.isRunningScanner ? "Scanning" : "Scan", systemImage: "scope")
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.isRunningScanner)
            }

            ScanTransportView()

            VStack(spacing: 8) {
                ForEach(model.scannerTests) { stage in
                    StageRow(stage: stage)
                }
            }
        }
        .sectionSurface()
        .onAppear {
            model.syncDiscoveryWithSelectedTransport()
        }
    }
}

private struct ResolverDiscoveryPanel: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                SectionTitle("Resolver Discovery")
                StatusPill(title: "DNS", color: AppTheme.blue)
                Spacer()
                Button {
                    model.runResolverScanner()
                } label: {
                    Label(model.isRunningResolverScanner ? "Scanning" : "Scan", systemImage: "dot.radiowaves.left.and.right")
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.isRunningResolverScanner)
            }

            FormField("Resolver Candidates") {
                TextEditor(text: $model.profile.dnsResolversText)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(minHeight: 92)
                    .scrollContentBackground(.hidden)
                    .background(AppTheme.inputBackground)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .overlay {
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(AppTheme.line)
                    }
            }

            VStack(spacing: 8) {
                ForEach(model.resolverScannerTests) { stage in
                    StageRow(stage: stage)
                }
            }
        }
        .sectionSurface()
    }
}

private struct BrandHeader: View {
    enum Kind {
        case appsScript
        case psiphon
    }

    let kind: Kind

    var body: some View {
        HStack(spacing: 12) {
            BrandMark(kind: kind)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(AppTheme.textPrimary)
                Text(subtitle)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(AppTheme.textSecondary)
                    .lineLimit(2)
            }
            Spacer(minLength: 0)
        }
        .frame(minHeight: 52)
    }

    private var title: String {
        switch kind {
        case .appsScript:
            "Google Apps Script"
        case .psiphon:
            "Shirokhorshid Psiphon"
        }
    }

    private var subtitle: String {
        switch kind {
        case .appsScript:
            "Script edge relay"
        case .psiphon:
            "Psiphon meek fronting core"
        }
    }
}

private struct BrandMark: View {
    let kind: BrandHeader.Kind

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 8)
                .fill(background)
            switch kind {
            case .appsScript:
                VStack(spacing: 0) {
                    Text("{ }")
                        .font(.system(size: 18, weight: .black, design: .monospaced))
                        .foregroundStyle(.white)
                    Rectangle()
                        .fill(Color(red: 0.98, green: 0.75, blue: 0.18))
                        .frame(width: 22, height: 4)
                }
            case .psiphon:
                Image(systemName: "sun.max.fill")
                    .font(.system(size: 24, weight: .bold))
                    .foregroundStyle(Color(red: 0.96, green: 0.76, blue: 0.18))
            }
        }
        .frame(width: 48, height: 48)
    }

    private var background: Color {
        switch kind {
        case .appsScript:
            Color(red: 0.16, green: 0.45, blue: 0.86)
        case .psiphon:
            Color(red: 0.04, green: 0.37, blue: 0.18)
        }
    }
}

private struct TransportRoadmapView: View {
    let rows: [TransportRoadmapRow]

    var body: some View {
        VStack(spacing: 8) {
            ForEach(rows) { row in
                HStack(spacing: 10) {
                    Image(systemName: row.icon)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(AppTheme.blue)
                        .frame(width: 24)
                    Text(row.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(AppTheme.textPrimary)
                    Spacer(minLength: 8)
                    Text(row.value)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(AppTheme.textSecondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.72)
                }
                .frame(minHeight: 34)
            }
        }
    }
}

private struct TransportRoadmapRow: Identifiable {
    let id = UUID()
    let icon: String
    let title: String
    let value: String
}

private struct RouteSteps: View {
    let rows: [RouteStepModel]

    var body: some View {
        VStack(spacing: 8) {
            ForEach(rows) { row in
                HStack(spacing: 10) {
                    Text("\(row.index)")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.white)
                        .frame(width: 24, height: 24)
                        .background(AppTheme.ink)
                        .clipShape(RoundedRectangle(cornerRadius: 6))

                    Text(row.title)
                        .font(.subheadline.weight(.bold))
                        .foregroundStyle(AppTheme.textPrimary)

                    Spacer(minLength: 8)

                    Text(row.detail)
                        .font(.caption)
                        .foregroundStyle(AppTheme.textSecondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.72)
                        .textSelection(.enabled)
                }
                .frame(minHeight: 34)
            }
        }
    }
}

private struct RouteStepModel: Identifiable {
    let id = UUID()
    let index: Int
    let title: String
    let detail: String
}

private struct MetricsStrip: View {
    @EnvironmentObject private var model: RelayAppModel

    private let columns = [
        GridItem(.adaptive(minimum: 142), spacing: 8)
    ]

    var body: some View {
        LazyVGrid(columns: columns, spacing: 8) {
            CompactMetric(title: "Latency", value: model.metrics.latencyMS == 0 ? "--" : "\(model.metrics.latencyMS) ms", icon: "speedometer")
            CompactMetric(title: "Traffic", value: model.metrics.trafficLabel, icon: "arrow.up.arrow.down")
            CompactMetric(title: "Packets", value: model.metrics.packetLabel, icon: "square.stack.3d.up")
            CompactMetric(title: "Drops", value: model.metrics.dropLabel, icon: "exclamationmark.shield")
        }
    }
}

private struct CompactMetric: View {
    let title: String
    let value: String
    let icon: String

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(AppTheme.blue)
                .frame(width: 22)
            VStack(alignment: .leading, spacing: 2) {
                Text(value)
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(AppTheme.textPrimary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.72)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(AppTheme.textSecondary)
            }
            Spacer(minLength: 0)
        }
        .frame(minHeight: 58)
        .padding(.horizontal, 12)
        .background(AppTheme.surface)
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay {
            RoundedRectangle(cornerRadius: 8)
                .stroke(AppTheme.line)
        }
    }
}

private struct StageTestsPanel: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                SectionTitle("Stage Tests")
                Spacer()
                HStack(spacing: 6) {
                    Image(systemName: "doc.text.magnifyingglass")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(AppTheme.textSecondary)
                    Toggle("Detailed Log", isOn: $model.showsDetailedLog)
                        .toggleStyle(.switch)
                        .labelsHidden()
                }
                    .accessibilityLabel("Detailed Log")
                Button {
                    model.runStageTests()
                } label: {
                    Label(model.isRunningStageTests ? "Running" : "Run", systemImage: "waveform.path.ecg")
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.isRunningStageTests)
            }

            VStack(spacing: 8) {
                ForEach(model.stageTests) { stage in
                    StageRow(stage: stage)
                }
            }
        }
        .sectionSurface()
    }
}

private struct StageRow: View {
    let stage: StageTestResult

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 6)
                    .fill(iconBackground)
                Image(systemName: icon)
                    .font(.system(size: 15, weight: .bold))
                    .foregroundStyle(color)
            }
            .frame(width: 28, height: 28)

            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(stage.title)
                        .font(.subheadline.weight(.bold))
                        .foregroundStyle(AppTheme.textPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(stage.status.title)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(color)
                        .lineLimit(1)
                    if let latency = stage.latencyMS {
                        Text("\(latency) ms")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(AppTheme.textSecondary)
                            .lineLimit(1)
                    }
                }
                Text(stage.detail)
                    .font(.caption)
                    .foregroundStyle(AppTheme.textSecondary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(rowBackground)
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay {
            RoundedRectangle(cornerRadius: 8)
                .stroke(rowBorder)
        }
    }

    private var icon: String {
        switch stage.status {
        case .waiting:
            "circle"
        case .running:
            "arrow.triangle.2.circlepath"
        case .passed:
            "checkmark.circle.fill"
        case .failed:
            "xmark.octagon.fill"
        case .blocked:
            "minus.circle.fill"
        }
    }

    private var color: Color {
        switch stage.status {
        case .waiting:
            AppTheme.textSecondary
        case .running:
            AppTheme.gold
        case .passed:
            AppTheme.mint
        case .failed:
            AppTheme.coral
        case .blocked:
            AppTheme.ink
        }
    }

    private var iconBackground: Color {
        switch stage.status {
        case .waiting:
            Color(red: 0.91, green: 0.93, blue: 0.92)
        case .running:
            Color(red: 1.00, green: 0.95, blue: 0.80)
        case .passed:
            Color(red: 0.86, green: 0.96, blue: 0.91)
        case .failed:
            Color(red: 0.99, green: 0.86, blue: 0.84)
        case .blocked:
            Color(red: 0.88, green: 0.89, blue: 0.88)
        }
    }

    private var rowBackground: Color {
        switch stage.status {
        case .waiting:
            AppTheme.surface
        case .running:
            Color(red: 1.00, green: 0.98, blue: 0.91)
        case .passed:
            Color(red: 0.93, green: 0.99, blue: 0.96)
        case .failed:
            Color(red: 1.00, green: 0.94, blue: 0.93)
        case .blocked:
            Color(red: 0.95, green: 0.96, blue: 0.95)
        }
    }

    private var rowBorder: Color {
        switch stage.status {
        case .waiting:
            AppTheme.line
        case .running:
            Color(red: 0.91, green: 0.77, blue: 0.38)
        case .passed:
            Color(red: 0.70, green: 0.88, blue: 0.80)
        case .failed:
            Color(red: 0.93, green: 0.72, blue: 0.70)
        case .blocked:
            Color(red: 0.80, green: 0.82, blue: 0.81)
        }
    }
}

private struct LogPanel: View {
    @EnvironmentObject private var model: RelayAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionTitle("Session Log")
            VStack(alignment: .leading, spacing: 8) {
                ForEach(model.logs, id: \.self) { line in
                    Text(line)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(AppTheme.textSecondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .sectionSurface()
    }
}

private struct FormField<Content: View>: View {
    let title: String
    let content: Content

    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.caption.weight(.bold))
                .foregroundStyle(AppTheme.textSecondary)
            content
        }
    }
}

private struct SectionTitle: View {
    let title: String

    init(_ title: String) {
        self.title = title
    }

    var body: some View {
        Text(title)
            .font(.headline.weight(.bold))
            .foregroundStyle(AppTheme.textPrimary)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct StatusPill: View {
    let title: String
    let color: Color

    var body: some View {
        Text(title)
            .font(.caption.weight(.bold))
            .foregroundStyle(color)
            .padding(.horizontal, 9)
            .padding(.vertical, 5)
            .background(color.opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

private extension View {
    func sectionSurface() -> some View {
        padding(16)
            .background(AppTheme.surface)
            .clipShape(RoundedRectangle(cornerRadius: 8))
            .overlay {
                RoundedRectangle(cornerRadius: 8)
                    .stroke(AppTheme.line)
            }
    }
}

private extension ColorProxy {
    var swiftUIColor: Color {
        switch self {
        case .blue:
            AppTheme.blue
        case .green:
            AppTheme.mint
        case .orange:
            AppTheme.gold
        }
    }
}

private enum AppTheme {
    static let background = Color(red: 0.965, green: 0.976, blue: 0.968)
    static let surface = Color.white
    static let line = Color(red: 0.84, green: 0.88, blue: 0.86)
    static let ink = Color(red: 0.10, green: 0.11, blue: 0.11)
    static let textPrimary = Color(red: 0.08, green: 0.09, blue: 0.09)
    static let textSecondary = Color(red: 0.43, green: 0.45, blue: 0.47)
    static let mint = Color(red: 0.00, green: 0.58, blue: 0.42)
    static let coral = Color(red: 0.88, green: 0.28, blue: 0.22)
    static let gold = Color(red: 0.66, green: 0.46, blue: 0.04)
    static let blue = Color(red: 0.10, green: 0.34, blue: 0.78)
    static let inputBackground = Color(red: 0.985, green: 0.99, blue: 0.985)
    static let tabIdle = Color(red: 0.98, green: 0.99, blue: 0.98)
    static let tabSelected = Color(red: 0.10, green: 0.34, blue: 0.78)
    static let tabSelectedBorder = Color(red: 0.04, green: 0.20, blue: 0.52)
    static let tabSelectedText = Color.white
}
