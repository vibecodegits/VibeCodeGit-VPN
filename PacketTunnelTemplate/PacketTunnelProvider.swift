import Foundation
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var profile: RelayProfile = .sample
    private var core: RelayCoreBridge?
    private var transport: RelayTransport?
    private var isStopping = false

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        guard let protocolConfiguration = protocolConfiguration as? NETunnelProviderProtocol else {
            completionHandler(NEVPNError(.configurationInvalid))
            return
        }

        profile = RelayProfile.fromProviderConfiguration(protocolConfiguration.providerConfiguration)

        do {
            core = try RelayCoreBridge(profile: profile)
            transport = RelayTransport(profile: profile)
            try applyNetworkSettings { [weak self] error in
                if let error {
                    completionHandler(error)
                    return
                }
                self?.isStopping = false
                self?.readPackets()
                completionHandler(nil)
            }
        } catch {
            completionHandler(error)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        isStopping = true
        core = nil
        transport = nil
        completionHandler()
    }

    private func applyNetworkSettings(completion: @escaping (Error?) -> Void) throws {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: profile.googleHost)
        settings.mtu = NSNumber(value: profile.mtu)

        let ipv4 = NEIPv4Settings(addresses: ["10.64.0.2"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]

        if let relayIP = IPv4Address(profile.googleHost) {
            ipv4.excludedRoutes = [
                NEIPv4Route(destinationAddress: relayIP.text, subnetMask: "255.255.255.255")
            ]
        }

        settings.ipv4Settings = ipv4
        settings.dnsSettings = NEDNSSettings(servers: ["1.1.1.1", "8.8.8.8"])
        setTunnelNetworkSettings(settings, completionHandler: completion)
    }

    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, !self.isStopping else { return }

            for packet in packets {
                Task {
                    await self.handlePacket(packet)
                }
            }

            self.readPackets()
        }
    }

    private func handlePacket(_ packet: Data) async {
        guard let core, let transport else { return }
        do {
            let sealed = try core.sealPacket(packet)
            guard let responseEnvelope = try await transport.sendSealedPacket(sealed) else {
                return
            }
            let responsePacket = try core.openPacket(responseEnvelope)
            packetFlow.writePackets([responsePacket], withProtocols: [NSNumber(value: AF_INET)])
        } catch {
            NSLog("RelayShade packet failed: \(error.localizedDescription)")
        }
    }
}

private struct IPv4Address {
    let text: String

    init?(_ raw: String) {
        let parts = raw.split(separator: ".")
        guard parts.count == 4,
              parts.allSatisfy({ Int($0).map { (0...255).contains($0) } == true })
        else {
            return nil
        }
        text = raw
    }
}
