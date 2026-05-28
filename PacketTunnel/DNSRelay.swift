import Foundation
import NetworkExtension

final class DNSRelayTunnel {
    init(packetFlow: NEPacketTunnelFlow) {}

    func start(profile: ProviderProfile, dataDir: URL) async throws {
        ProviderEventLog.write("DNSRelayTunnel blocked: native DNS core disabled in PacketTunnel")
        throw PacketTunnelError.unsupportedMode("\(profile.dnsProtocol.rawValue) is available as an app-side backup probe only in this build.")
    }

    func stop() async {
        ProviderEventLog.write("DNSRelayTunnel stop")
    }

    func metrics() -> ProviderTunnelMetrics {
        ProviderTunnelMetrics()
    }
}
