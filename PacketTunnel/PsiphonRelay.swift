import Foundation
import NetworkExtension

final class PsiphonFrontingTunnel {
    init(packetFlow: NEPacketTunnelFlow) {}

    func start(profile: ProviderProfile, dataDir: URL) async throws {
        ProviderEventLog.write("PsiphonFrontingTunnel blocked: native Psiphon core disabled in PacketTunnel")
        throw PacketTunnelError.unsupportedMode("Shirokhorshid/Psiphon needs a lighter PacketTunnel-safe core before it can run in this build.")
    }

    func stop() async {
        ProviderEventLog.write("PsiphonFrontingTunnel stop")
    }

    func metrics() -> ProviderTunnelMetrics {
        ProviderTunnelMetrics()
    }
}
