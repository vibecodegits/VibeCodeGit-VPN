import CryptoKit
import Darwin
import Foundation
import Network
import NetworkExtension
import Security
import SwiftyXrayCore

extension UUID {
    var shortLogID: String {
        String(uuidString.prefix(8))
    }
}

enum GooseRelayError: Error, LocalizedError {
    case missingRelayEndpoint
    case badTunnelKey
    case randomFailed
    case invalidFrame
    case invalidSOCKSRequest
    case noSOCKSPort
    case tun2socksFailed(String)
    case dnsFailed(String)

    var errorDescription: String? {
        switch self {
        case .missingRelayEndpoint:
            "Add a Google Apps Script URL/deployment or direct Worker URL before connecting."
        case .badTunnelKey:
            "Tunnel key must be 64 hex characters."
        case .randomFailed:
            "Secure random generator failed."
        case .invalidFrame:
            "Relay frame was malformed."
        case .invalidSOCKSRequest:
            "SOCKS request was malformed."
        case .noSOCKSPort:
            "Could not bind a local SOCKS relay port."
        case .tun2socksFailed(let message):
            message
        case .dnsFailed(let message):
            message
        }
    }
}

final class GoogleScriptRelayTunnel {
    private let packetFlow: NEPacketTunnelFlow
    private var carrier: GooseCarrier?
    private var socksServer: GooseSOCKSServer?
    private var packetTunnel: DirectGoosePacketTunnel?
    private var fakeDNS: FakeDNSMapper?

    init(packetFlow: NEPacketTunnelFlow) {
        self.packetFlow = packetFlow
    }

    func start(profile: ProviderProfile, dataDir: URL, finalConfigPath: URL) async throws {
        ProviderEventLog.write("GoogleScriptRelayTunnel start")
        let carrier = try GooseCarrier(profile: profile)
        let fakeDNS = FakeDNSMapper()
        let socksServer = GooseSOCKSServer(carrier: carrier, fakeDNS: fakeDNS)
        let socksPort = try socksServer.start()
        carrier.start()

        let packetTunnel = DirectGoosePacketTunnel(packetFlow: packetFlow, fakeDNS: fakeDNS)
        self.carrier = carrier
        self.socksServer = socksServer
        self.packetTunnel = packetTunnel
        self.fakeDNS = fakeDNS

        do {
            try packetTunnel.start(socksPort: socksPort)
            ProviderEventLog.write("GoogleScriptRelayTunnel started socksPort=\(socksPort)")
        } catch {
            await stop()
            throw error
        }
    }

    func stop() async {
        ProviderEventLog.write("GoogleScriptRelayTunnel stop")
        packetTunnel?.stop()
        packetTunnel = nil
        socksServer?.stop()
        socksServer = nil
        carrier?.stop()
        carrier = nil
        fakeDNS = nil
    }

    func metrics() -> ProviderTunnelMetrics {
        var metrics = carrier?.metrics() ?? ProviderTunnelMetrics()
        if let packetMetrics = packetTunnel?.metrics() {
            metrics.packetReadCount = packetMetrics.readCount
            metrics.packetReadBytes = packetMetrics.readBytes
            metrics.packetWriteCount = packetMetrics.writeCount
            metrics.packetWriteBytes = packetMetrics.writeBytes
            metrics.udpDropCount = packetMetrics.udpDropCount
            metrics.ipv6DropCount = packetMetrics.ipv6DropCount
        }
        return metrics
    }
}

struct DirectGoosePacketMetrics {
    let readCount: Int
    let readBytes: Int
    let writeCount: Int
    let writeBytes: Int
    let udpDropCount: Int
    let ipv6DropCount: Int
}

final class DirectGoosePacketTunnel: NSObject {
    private weak var packetFlow: NEPacketTunnelFlow?
    private var client: OutlineClient?
    private var tunnel: Tun2socksTunnelProtocol?
    private let dnsProxy: GooseDNSPacketProxy
    private var isRunning = false
    private let metricsLock = NSLock()
    private var packetReadCount = 0
    private var packetReadBytes = 0
    private var packetWriteCount = 0
    private var packetWriteBytes = 0
    private var packetLogCount = 0
    private var tunWriteLogCount = 0
    private var packetReturnLogCount = 0
    private var udpDropLogCount = 0
    private var ipv6DropLogCount = 0
    private var udpDropCount = 0
    private var ipv6DropCount = 0

    init(packetFlow: NEPacketTunnelFlow, fakeDNS: FakeDNSMapper) {
        self.packetFlow = packetFlow
        dnsProxy = GooseDNSPacketProxy(packetFlow: packetFlow, fakeDNS: fakeDNS)
    }

    func start(socksPort: UInt16) throws {
        guard !isRunning else { return }

        let clientResult = OutlineNewClient("endpoint: 127.0.0.1:\(socksPort)")
        if let error = clientResult?.error {
            throw GooseRelayError.tun2socksFailed(error.description)
        }
        guard let client = clientResult?.client else {
            throw GooseRelayError.tun2socksFailed("Could not create tun2socks client.")
        }

        let tunnelResult = Tun2socksConnectOutlineTunnel(self, client, true)
        if let error = tunnelResult?.error {
            throw GooseRelayError.tun2socksFailed(error.description)
        }
        guard let tunnel = tunnelResult?.tunnel else {
            throw GooseRelayError.tun2socksFailed("Could not bind tun2socks to Goose.")
        }

        self.client = client
        self.tunnel = tunnel
        isRunning = true
        ProviderEventLog.write("DirectGoosePacketTunnel started on SOCKS port \(socksPort)")
        read()
    }

    func stop() {
        if isRunning {
            ProviderEventLog.write("DirectGoosePacketTunnel stopping")
        }
        isRunning = false
        tunnel?.disconnect()
        tunnel = nil
        client = nil
    }

    private func read() {
        guard isRunning else { return }
        packetFlow?.readPackets { [weak self] packets, _ in
            self?.writeToTunnel(packets)
            self?.read()
        }
    }

    private func writeToTunnel(_ packets: [Data]) {
        guard let tunnel else { return }
        recordRead(packets)
        for packet in packets {
            logPacketRead(packet)
            if dnsProxy.handle(packet) {
                continue
            }
            if shouldDropUnsupportedIPv6(packet) {
                continue
            }
            if shouldDropUnsupportedUDP(packet) {
                continue
            }
            var bytesWritten = 0
            do {
                try tunnel.write(packet, ret0_: &bytesWritten)
                logTunWrite(packet: packet, bytesWritten: bytesWritten)
            } catch {
                ProviderEventLog.write("tun2socks write failed: \(String(describing: error))")
            }
        }
    }

    func metrics() -> DirectGoosePacketMetrics {
        metricsLock.lock()
        let snapshot = DirectGoosePacketMetrics(
            readCount: packetReadCount,
            readBytes: packetReadBytes,
            writeCount: packetWriteCount,
            writeBytes: packetWriteBytes,
            udpDropCount: udpDropCount,
            ipv6DropCount: ipv6DropCount
        )
        metricsLock.unlock()
        return snapshot
    }

    private func recordRead(_ packets: [Data]) {
        metricsLock.lock()
        packetReadCount += packets.count
        packetReadBytes += packets.reduce(0) { $0 + $1.count }
        metricsLock.unlock()
    }

    private func recordWrite(_ data: Data) {
        metricsLock.lock()
        packetWriteCount += 1
        packetWriteBytes += data.count
        metricsLock.unlock()
    }

    private func logPacketRead(_ packet: Data) {
        metricsLock.lock()
        guard packetLogCount < 30 else {
            metricsLock.unlock()
            return
        }
        packetLogCount += 1
        let index = packetLogCount
        metricsLock.unlock()

        ProviderEventLog.write("packetFlow read #\(index): \(packetSummary(packet))")
    }

    private func logTunWrite(packet: Data, bytesWritten: Int) {
        metricsLock.lock()
        guard tunWriteLogCount < 30 else {
            metricsLock.unlock()
            return
        }
        tunWriteLogCount += 1
        let index = tunWriteLogCount
        metricsLock.unlock()

        ProviderEventLog.write("tun2socks accepted packet #\(index): bytesWritten=\(bytesWritten) \(packetSummary(packet))")
    }

    private func logPacketReturn(_ packet: Data) {
        metricsLock.lock()
        guard packetReturnLogCount < 30 else {
            metricsLock.unlock()
            return
        }
        packetReturnLogCount += 1
        let index = packetReturnLogCount
        metricsLock.unlock()

        ProviderEventLog.write("tun2socks returned packet #\(index): \(packetSummary(packet))")
    }

    private func shouldDropUnsupportedUDP(_ packet: Data) -> Bool {
        guard let ipv4 = IPv4PacketSummary(packet),
              ipv4.protocolNumber == UInt8(IPPROTO_UDP)
        else {
            return false
        }

        metricsLock.lock()
        udpDropCount += 1
        if udpDropLogCount < 20 {
            udpDropLogCount += 1
            let index = udpDropLogCount
            metricsLock.unlock()
            ProviderEventLog.write("drop unsupported UDP #\(index): \(packetSummary(packet))")
        } else {
            metricsLock.unlock()
        }
        return true
    }

    private func shouldDropUnsupportedIPv6(_ packet: Data) -> Bool {
        guard let firstByte = packet.first, firstByte >> 4 == 6 else {
            return false
        }

        metricsLock.lock()
        ipv6DropCount += 1
        if ipv6DropLogCount < 20 {
            ipv6DropLogCount += 1
            let index = ipv6DropLogCount
            metricsLock.unlock()
            ProviderEventLog.write("drop unsupported IPv6 #\(index): \(packetSummary(packet))")
        } else {
            metricsLock.unlock()
        }
        return true
    }
}

extension DirectGoosePacketTunnel: Tun2socksTunWriterProtocol {
    func close() throws {
        ProviderEventLog.write("tun2socks requested tunnel close")
        stop()
    }

    func write(_ p0: Data?, n: UnsafeMutablePointer<Int>?) throws {
        guard let data = p0, !data.isEmpty else { return }
        n?.pointee = data.count
        recordWrite(data)
        logPacketReturn(data)
        let family = (data.first ?? 0) >> 4 == 6 ? AF_INET6 : AF_INET
        packetFlow?.writePackets([data], withProtocols: [NSNumber(value: family)])
    }
}

private func packetSummary(_ data: Data) -> String {
    guard let ipv4 = IPv4PacketSummary(data) else {
        let version = data.isEmpty ? 0 : data.byte(at: 0) >> 4
        return "ipVersion=\(version) bytes=\(data.count)"
    }
    return "IPv4 \(ipv4.source):\(ipv4.sourcePort ?? 0) -> \(ipv4.destination):\(ipv4.destinationPort ?? 0) proto=\(ipv4.protocolNumber) bytes=\(data.count)"
}

private struct IPv4PacketSummary {
    let source: String
    let destination: String
    let sourcePort: UInt16?
    let destinationPort: UInt16?
    let protocolNumber: UInt8

    init?(_ packet: Data) {
        guard packet.count >= 20, packet.byte(at: 0) >> 4 == 4 else { return nil }
        let headerLength = Int(packet.byte(at: 0) & 0x0F) * 4
        guard headerLength >= 20, packet.count >= headerLength else { return nil }
        protocolNumber = packet.byte(at: 9)
        source = "\(packet.byte(at: 12)).\(packet.byte(at: 13)).\(packet.byte(at: 14)).\(packet.byte(at: 15))"
        destination = "\(packet.byte(at: 16)).\(packet.byte(at: 17)).\(packet.byte(at: 18)).\(packet.byte(at: 19))"

        if (protocolNumber == IPPROTO_TCP || protocolNumber == IPPROTO_UDP), packet.count >= headerLength + 4 {
            sourcePort = UInt16(packet.byte(at: headerLength)) << 8 | UInt16(packet.byte(at: headerLength + 1))
            destinationPort = UInt16(packet.byte(at: headerLength + 2)) << 8 | UInt16(packet.byte(at: headerLength + 3))
        } else {
            sourcePort = nil
            destinationPort = nil
        }
    }
}

final class FakeDNSMapper {
    private let lock = NSLock()
    private var nextHost: UInt16 = 1
    private var ipByDomain: [String: String] = [:]
    private var domainByIP: [String: String] = [:]

    func ip(for domain: String) -> String {
        let normalized = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        lock.lock()
        defer { lock.unlock() }

        if let existing = ipByDomain[normalized] {
            return existing
        }

        let host = nextHost
        nextHost = nextHost == UInt16.max - 1 ? 1 : nextHost + 1
        let ip = "198.19.\(Int(host >> 8)).\(Int(host & 0x00FF))"
        ipByDomain[normalized] = ip
        domainByIP[ip] = normalized
        return ip
    }

    func domain(for ip: String) -> String? {
        lock.lock()
        let domain = domainByIP[ip]
        lock.unlock()
        return domain
    }
}

final class GooseDNSPacketProxy {
    private weak var packetFlow: NEPacketTunnelFlow?
    private let fakeDNS: FakeDNSMapper

    init(packetFlow: NEPacketTunnelFlow, fakeDNS: FakeDNSMapper) {
        self.packetFlow = packetFlow
        self.fakeDNS = fakeDNS
    }

    func handle(_ packet: Data) -> Bool {
        guard let dnsPacket = IPv4DNSPacket(packet) else {
            return false
        }

        ProviderEventLog.write("DNS intercepted id=\(dnsPacket.queryID) \(dnsPacket.sourceAddressString):\(dnsPacket.sourcePort) -> \(dnsPacket.destinationAddressString):\(dnsPacket.destinationPort)")
        Task { [weak self] in
            guard let self else { return }
            let dnsResponse = DNSMessage.fakeDNSResponse(for: dnsPacket.payload, mapper: self.fakeDNS)
            if let answer = DNSMessage.answerSummary(for: dnsPacket.payload, mapper: self.fakeDNS) {
                ProviderEventLog.write("FakeDNS \(answer)")
            }

            guard let responsePacket = dnsPacket.responsePacket(payload: dnsResponse) else {
                return
            }
            ProviderEventLog.write("DNS response id=\(dnsPacket.queryID) bytes=\(dnsResponse.count)")
            self.packetFlow?.writePackets([responsePacket], withProtocols: [NSNumber(value: AF_INET)])
        }

        return true
    }
}

private struct IPv4DNSPacket {
    let sourceAddress: [UInt8]
    let destinationAddress: [UInt8]
    let sourcePort: UInt16
    let destinationPort: UInt16
    let payload: Data

    var queryID: UInt16 {
        guard payload.count >= 2 else { return 0 }
        return payload.uint16BE(at: 0)
    }

    var sourceAddressString: String {
        sourceAddress.map(String.init).joined(separator: ".")
    }

    var destinationAddressString: String {
        destinationAddress.map(String.init).joined(separator: ".")
    }

    init?(_ packet: Data) {
        guard packet.count >= 28 else { return nil }
        guard packet.byte(at: 0) >> 4 == 4 else { return nil }
        let headerLength = Int(packet.byte(at: 0) & 0x0F) * 4
        guard headerLength >= 20, packet.count >= headerLength + 8 else { return nil }
        guard packet.byte(at: 9) == UInt8(IPPROTO_UDP) else { return nil }

        let flagsAndFragment = packet.uint16BE(at: 6)
        guard flagsAndFragment & 0x1FFF == 0 else { return nil }

        let totalLength = min(Int(packet.uint16BE(at: 2)), packet.count)
        guard totalLength >= headerLength + 8 else { return nil }

        let udpOffset = headerLength
        let sourcePort = packet.uint16BE(at: udpOffset)
        let destinationPort = packet.uint16BE(at: udpOffset + 2)
        guard destinationPort == 53 else { return nil }

        let udpLength = Int(packet.uint16BE(at: udpOffset + 4))
        guard udpLength >= 8, udpOffset + udpLength <= totalLength else { return nil }

        self.sourceAddress = packet.bytes(in: 12, count: 4)
        self.destinationAddress = packet.bytes(in: 16, count: 4)
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.payload = Data(packet.bytes(in: udpOffset + 8, count: udpLength - 8))
    }

    func responsePacket(payload dnsPayload: Data) -> Data? {
        let udpLength = 8 + dnsPayload.count
        let totalLength = 20 + udpLength
        guard udpLength <= UInt16.max, totalLength <= UInt16.max else {
            return nil
        }

        var packet = Data()
        packet.reserveCapacity(totalLength)
        packet.appendByte(0x45)
        packet.appendByte(0x00)
        packet.appendUInt16BE(UInt16(totalLength))
        packet.appendUInt16BE(0)
        packet.appendUInt16BE(0)
        packet.appendByte(64)
        packet.appendByte(UInt8(IPPROTO_UDP))
        packet.appendUInt16BE(0)
        packet.append(contentsOf: destinationAddress)
        packet.append(contentsOf: sourceAddress)

        let checksum = IPv4DNSPacket.ipv4Checksum(packet)
        packet.replaceByte(at: 10, with: UInt8(checksum >> 8))
        packet.replaceByte(at: 11, with: UInt8(checksum & 0x00FF))

        packet.appendUInt16BE(destinationPort)
        packet.appendUInt16BE(sourcePort)
        packet.appendUInt16BE(UInt16(udpLength))
        packet.appendUInt16BE(0)
        packet.append(dnsPayload)
        return packet
    }

    private static func ipv4Checksum(_ header: Data) -> UInt16 {
        var sum: UInt32 = 0
        var offset = 0
        while offset + 1 < header.count {
            sum += UInt32(header.uint16BE(at: offset))
            offset += 2
        }
        if offset < header.count {
            sum += UInt32(header.byte(at: offset)) << 8
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }
}

private enum DNSMessage {
    private struct Question {
        let name: String
        let type: UInt16
        let qclass: UInt16
        let endOffset: Int
    }

    static func fakeDNSResponse(for query: Data, mapper: FakeDNSMapper) -> Data {
        guard let question = firstQuestion(in: query) else {
            return servfail(for: query)
        }

        if question.type == 1, question.qclass == 1 {
            return aRecordResponse(for: query, question: question, ip: mapper.ip(for: question.name))
        }

        return noErrorNoData(for: query, question: question)
    }

    static func answerSummary(for query: Data, mapper: FakeDNSMapper) -> String? {
        guard let question = firstQuestion(in: query), question.type == 1, question.qclass == 1 else {
            return nil
        }
        return "\(question.name) -> \(mapper.ip(for: question.name))"
    }

    static func servfail(for query: Data) -> Data {
        guard query.count >= 12 else {
            return query
        }

        let queryFlags = query.uint16BE(at: 2)
        var response = Data()
        response.appendUInt16BE(query.uint16BE(at: 0))
        response.appendUInt16BE(0x8000 | (queryFlags & 0x0100) | 0x0080 | 0x0002)
        response.appendUInt16BE(query.uint16BE(at: 4))
        response.appendUInt16BE(0)
        response.appendUInt16BE(0)
        response.appendUInt16BE(0)
        response.append(contentsOf: query.dropFirst(12))
        return response
    }

    private static func noErrorNoData(for query: Data, question: Question) -> Data {
        guard query.count >= question.endOffset else {
            return servfail(for: query)
        }

        let queryFlags = query.uint16BE(at: 2)
        var response = Data()
        response.appendUInt16BE(query.uint16BE(at: 0))
        response.appendUInt16BE(0x8000 | (queryFlags & 0x0100) | 0x0080)
        response.appendUInt16BE(1)
        response.appendUInt16BE(0)
        response.appendUInt16BE(0)
        response.appendUInt16BE(0)
        response.append(contentsOf: query.bytes(in: 12, count: question.endOffset - 12))
        return response
    }

    private static func aRecordResponse(for query: Data, question: Question, ip: String) -> Data {
        guard query.count >= question.endOffset,
              let address = ipv4Bytes(ip)
        else {
            return servfail(for: query)
        }

        let queryFlags = query.uint16BE(at: 2)
        var response = Data()
        response.appendUInt16BE(query.uint16BE(at: 0))
        response.appendUInt16BE(0x8000 | (queryFlags & 0x0100) | 0x0080)
        response.appendUInt16BE(1)
        response.appendUInt16BE(1)
        response.appendUInt16BE(0)
        response.appendUInt16BE(0)
        response.append(contentsOf: query.bytes(in: 12, count: question.endOffset - 12))
        response.appendUInt16BE(0xC00C)
        response.appendUInt16BE(1)
        response.appendUInt16BE(1)
        response.appendUInt32BE(60)
        response.appendUInt16BE(4)
        response.append(contentsOf: address)
        return response
    }

    private static func firstQuestion(in query: Data) -> Question? {
        guard query.count >= 12, query.uint16BE(at: 4) > 0 else {
            return nil
        }

        var offset = 12
        var labels: [String] = []
        while offset < query.count {
            let length = Int(query.byte(at: offset))
            offset += 1
            if length == 0 {
                break
            }
            guard length & 0xC0 == 0, offset + length <= query.count else {
                return nil
            }
            let label = String(data: Data(query.bytes(in: offset, count: length)), encoding: .utf8) ?? ""
            guard !label.isEmpty else {
                return nil
            }
            labels.append(label)
            offset += length
        }

        guard !labels.isEmpty, offset + 4 <= query.count else {
            return nil
        }

        let type = query.uint16BE(at: offset)
        let qclass = query.uint16BE(at: offset + 2)
        return Question(name: labels.joined(separator: "."), type: type, qclass: qclass, endOffset: offset + 4)
    }

    private static func ipv4Bytes(_ ip: String) -> [UInt8]? {
        let parts = ip.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(4)
        for part in parts {
            guard let byte = UInt8(part) else { return nil }
            bytes.append(byte)
        }
        return bytes
    }
}

private final class GooseDNSOverTCPResolver {
    private let carrier: GooseCarrier
    private let resolverTarget = "1.1.1.1:53"

    init(carrier: GooseCarrier) {
        self.carrier = carrier
    }

    func resolve(query: Data) async throws -> Data {
        guard query.count <= UInt16.max else {
            throw GooseRelayError.dnsFailed("DNS query is too large.")
        }

        let relaySession = try carrier.newSession(target: resolverTarget)
        var wireQuery = Data()
        wireQuery.appendUInt16BE(UInt16(query.count))
        wireQuery.append(query)

        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            let exchange = GooseDNSRelayExchange(relaySession: relaySession, continuation: continuation)
            relaySession.onData = { data in
                exchange.receive(data)
            }
            relaySession.onClose = {
                exchange.fail(GooseRelayError.dnsFailed("DNS relay closed before responding."))
            }
            relaySession.enqueue(wireQuery)

            Task {
                try? await Task.sleep(nanoseconds: 10_000_000_000)
                exchange.fail(GooseRelayError.dnsFailed("DNS-over-Goose timed out."))
            }
        }
    }
}

private final class GooseDNSRelayExchange {
    private let relaySession: GooseRelaySession
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data, Error>?
    private var buffer = Data()
    private var expectedLength: Int?

    init(relaySession: GooseRelaySession, continuation: CheckedContinuation<Data, Error>) {
        self.relaySession = relaySession
        self.continuation = continuation
    }

    func receive(_ data: Data) {
        var continuationToResume: CheckedContinuation<Data, Error>?
        var response: Data?

        lock.lock()
        guard continuation != nil else {
            lock.unlock()
            return
        }

        buffer.append(data)
        if expectedLength == nil, buffer.count >= 2 {
            expectedLength = Int(buffer.uint16BE(at: 0))
            _ = buffer.consume(2)
        }

        if let expectedLength, buffer.count >= expectedLength {
            response = Data(buffer.prefix(expectedLength))
            continuationToResume = continuation
            continuation = nil
        }
        lock.unlock()

        if let continuationToResume, let response {
            relaySession.requestClose()
            continuationToResume.resume(returning: response)
        }
    }

    func fail(_ error: Error) {
        var continuationToResume: CheckedContinuation<Data, Error>?

        lock.lock()
        if continuation != nil {
            continuationToResume = continuation
            continuation = nil
        }
        lock.unlock()

        if let continuationToResume {
            relaySession.requestClose()
            continuationToResume.resume(throwing: error)
        }
    }
}

private final class GooseCarrier {
    private static let maxFramePayload = 256 * 1024
    private static let maxFramesPerBatch = 48
    private static let workersPerEndpoint = 1
    private static let flushCoalesceNanos: UInt64 = 5_000_000

    private let crypto: GooseCrypto
    private let endpoints: [URL]
    private let relayAuth: String
    private let session: URLSession
    private let lock = NSLock()

    private var sessions: [Data: GooseRelaySession] = [:]
    private var txReady = Set<Data>()
    private var endpointCursor = 0
    private var tasks: [Task<Void, Never>] = []
    private var flushTask: Task<Void, Never>?
    private var running = false
    private var requestsToday = 0
    private var uploadBytes = 0
    private var downloadBytes = 0
    private var latencyMS = 0

    init(profile: ProviderProfile) throws {
        let urls = profile.googleRelayURLs.compactMap(URL.init(string:))
        guard !urls.isEmpty else {
            throw GooseRelayError.missingRelayEndpoint
        }

        crypto = try GooseCrypto(hexKey: profile.tunnelKeyHex)
        endpoints = urls
        relayAuth = profile.relayAuth.trimmingCharacters(in: .whitespacesAndNewlines)

        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 130
        configuration.timeoutIntervalForResource = 140
        configuration.httpMaximumConnectionsPerHost = 8
        configuration.waitsForConnectivity = true
        session = URLSession(configuration: configuration)
    }

    func start() {
        lock.lock()
        guard !running else {
            lock.unlock()
            return
        }
        running = true
        let workerCount = max(1, endpoints.count * Self.workersPerEndpoint)
        lock.unlock()

        ProviderEventLog.write("GooseCarrier start endpoints=\(endpoints.count) workers=\(workerCount)")
        tasks = (0..<workerCount).map { _ in
            Task { [weak self] in
                await self?.runWorker()
            }
        }
    }

    func stop() {
        let activeSessions: [Data]
        lock.lock()
        running = false
        activeSessions = Array(sessions.keys)
        sessions.removeAll()
        txReady.removeAll()
        let tasks = self.tasks
        self.tasks.removeAll()
        let flushTask = self.flushTask
        self.flushTask = nil
        lock.unlock()

        ProviderEventLog.write("GooseCarrier stop activeSessions=\(activeSessions.count)")
        tasks.forEach { $0.cancel() }
        flushTask?.cancel()
        Task { [weak self] in
            await self?.sendRST(sessionIDs: activeSessions)
        }
    }

    func newSession(target: String) throws -> GooseRelaySession {
        let relaySession = try GooseRelaySession(target: target)
        relaySession.onTx = { [weak self, id = relaySession.id] in
            self?.markReady(id)
        }

        lock.lock()
        sessions[relaySession.id] = relaySession
        txReady.insert(relaySession.id)
        lock.unlock()
        ProviderEventLog.write("GooseCarrier newSession target=\(target)")
        scheduleFlush()
        return relaySession
    }

    private func markReady(_ id: Data) {
        var shouldFlush = false
        lock.lock()
        if sessions[id] != nil {
            txReady.insert(id)
            shouldFlush = running
        }
        lock.unlock()
        if shouldFlush {
            scheduleFlush()
        }
    }

    private func scheduleFlush() {
        lock.lock()
        guard running, flushTask == nil else {
            lock.unlock()
            return
        }
        let task = Task<Void, Never> { [weak self] in
            guard let self else { return }
            await self.runFlushLoop()
        }
        flushTask = task
        lock.unlock()
    }

    private func runFlushLoop() async {
        try? await Task.sleep(nanoseconds: Self.flushCoalesceNanos)

        while !Task.isCancelled {
            let frames = drainAll()
            if frames.isEmpty {
                break
            }
            _ = await post(frames: frames)
        }

        if finishFlushLoopNeedsReschedule() {
            scheduleFlush()
        }
    }

    private func finishFlushLoopNeedsReschedule() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        flushTask = nil
        return running && !txReady.isEmpty
    }

    private func runWorker() async {
        var idleCount = 0
        while !Task.isCancelled {
            let didWork = await pollOnce()
            gcDoneSessions()
            if didWork {
                idleCount = 0
                continue
            }

            idleCount += 1
            let sleepMS = min(500, 25 + idleCount * 25)
            try? await Task.sleep(nanoseconds: UInt64(sleepMS) * 1_000_000)
        }
    }

    private func pollOnce() async -> Bool {
        let frames = drainAll()
        if frames.isEmpty && !hasOpenSessions() {
            return false
        }

        return await post(frames: frames)
    }

    private func post(frames: [GooseFrame]) async -> Bool {
        let body: Data
        do {
            body = try crypto.encodeBatch(frames)
        } catch {
            return false
        }

        guard let endpoint = nextEndpoint() else {
            return false
        }

        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("text/plain", forHTTPHeaderField: "content-type")
        if !relayAuth.isEmpty {
            request.setValue(relayAuth, forHTTPHeaderField: "x-relay-auth")
        }
        request.httpBody = body

        let payloadBytes = frames.reduce(0) { $0 + $1.payload.count }
        let startedAt = Date()
        recordAttempt(uploadBytes: payloadBytes)

        do {
            let (data, response) = try await session.data(for: request)
            let elapsedMS = Int(Date().timeIntervalSince(startedAt) * 1_000)
            guard let http = response as? HTTPURLResponse else {
                ProviderEventLog.write("GooseCarrier POST returned non-HTTP response")
                return false
            }

            if http.statusCode == 204 || data.isEmpty {
                recordResponse(downloadBytes: 0, latencyMS: elapsedMS)
                return !frames.isEmpty
            }

            guard http.statusCode == 200 else {
                ProviderEventLog.write("GooseCarrier POST HTTP \(http.statusCode)")
                return !frames.isEmpty
            }

            let rxFrames = try crypto.decodeBatch(data)
            let rxPayloadBytes = rxFrames.reduce(0) { $0 + $1.payload.count }
            recordResponse(downloadBytes: rxPayloadBytes, latencyMS: elapsedMS)
            route(rxFrames)
            return !frames.isEmpty || !rxFrames.isEmpty
        } catch {
            ProviderEventLog.write("GooseCarrier POST failed: \(String(describing: error))")
            return false
        }
    }

    private func drainAll() -> [GooseFrame] {
        lock.lock()
        let ids = Array(txReady)
        txReady.removeAll()
        let snapshot = ids.compactMap { sessions[$0] }
        lock.unlock()

        var frames: [GooseFrame] = []
        for relaySession in snapshot {
            if frames.count >= Self.maxFramesPerBatch {
                break
            }
            let remaining = Self.maxFramesPerBatch - frames.count
            frames.append(contentsOf: relaySession.drain(maxPayload: Self.maxFramePayload, maxFrames: remaining))
            if relaySession.hasPendingTx {
                markReady(relaySession.id)
            }
        }
        return frames
    }

    private func route(_ frames: [GooseFrame]) {
        for frame in frames {
            lock.lock()
            let relaySession = sessions[frame.sessionID]
            lock.unlock()
            relaySession?.process(frame)
        }
    }

    private func gcDoneSessions() {
        lock.lock()
        let snapshot = sessions.map { key, value in (key, value) }
        lock.unlock()

        let doneIDs = snapshot.compactMap { key, value in
            value.isDone ? key : nil
        }
        guard !doneIDs.isEmpty else { return }

        lock.lock()
        for id in doneIDs {
            sessions.removeValue(forKey: id)
            txReady.remove(id)
        }
        lock.unlock()
    }

    private func hasOpenSessions() -> Bool {
        lock.lock()
        let hasSessions = !sessions.isEmpty
        lock.unlock()
        return hasSessions
    }

    private func nextEndpoint() -> URL? {
        lock.lock()
        guard !endpoints.isEmpty else {
            lock.unlock()
            return nil
        }
        let endpoint = endpoints[endpointCursor % endpoints.count]
        endpointCursor = (endpointCursor + 1) % endpoints.count
        lock.unlock()
        return endpoint
    }

    private func sendRST(sessionIDs: [Data]) async {
        guard !sessionIDs.isEmpty else { return }
        let frames = sessionIDs.map {
            GooseFrame(sessionID: $0, sequence: 0, flags: GooseFrame.flagRST, target: "", payload: Data())
        }
        guard let body = try? crypto.encodeBatch(frames),
              let endpoint = nextEndpoint()
        else {
            return
        }

        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("text/plain", forHTTPHeaderField: "content-type")
        if !relayAuth.isEmpty {
            request.setValue(relayAuth, forHTTPHeaderField: "x-relay-auth")
        }
        request.httpBody = body
        _ = try? await session.data(for: request)
    }

    func metrics() -> ProviderTunnelMetrics {
        lock.lock()
        let snapshot = ProviderTunnelMetrics(
            requestsToday: requestsToday,
            uploadBytes: uploadBytes,
            downloadBytes: downloadBytes,
            latencyMS: latencyMS
        )
        lock.unlock()
        return snapshot
    }

    private func recordAttempt(uploadBytes: Int) {
        lock.lock()
        requestsToday += 1
        self.uploadBytes += uploadBytes
        lock.unlock()
    }

    private func recordResponse(downloadBytes: Int, latencyMS: Int) {
        lock.lock()
        self.downloadBytes += downloadBytes
        self.latencyMS = latencyMS
        lock.unlock()
    }
}

struct ProviderTunnelMetrics: Codable {
    var requestsToday: Int = 0
    var uploadBytes: Int = 0
    var downloadBytes: Int = 0
    var latencyMS: Int = 0
    var packetReadCount: Int = 0
    var packetReadBytes: Int = 0
    var packetWriteCount: Int = 0
    var packetWriteBytes: Int = 0
    var udpDropCount: Int = 0
    var ipv6DropCount: Int = 0
}

struct ProviderSelfTestReport: Codable {
    let stages: [ProviderSelfTestStage]
}

struct ProviderSelfTestStage: Codable {
    let id: String
    let title: String
    let status: String
    let detail: String
    let latencyMS: Int?
}

enum GooseSelfTester {
    static func run(profile: ProviderProfile) async -> ProviderSelfTestReport {
        var stages: [ProviderSelfTestStage] = []

        let endpoints = profile.googleRelayURLs.compactMap(URL.init(string:))
        guard let endpoint = endpoints.first else {
            return ProviderSelfTestReport(stages: [
                stage(
                    id: "provider_goose",
                    title: "PacketTunnel Goose -> Internet",
                    status: "blocked",
                    detail: "No Apps Script /exec endpoint is configured.",
                    latencyMS: nil
                )
            ])
        }

        let isAppsScript = endpoint.host?.contains("script.google.com") == true &&
            endpoint.path.contains("/macros/s/") &&
            endpoint.path.hasSuffix("/exec") &&
            !endpoint.absoluteString.contains("MISSING_GOOGLE_APPS_SCRIPT_DEPLOYMENT")

        guard isAppsScript else {
            return ProviderSelfTestReport(stages: [
                stage(
                    id: "provider_goose",
                    title: "PacketTunnel Goose -> Internet",
                    status: "blocked",
                    detail: "The active endpoint is not a real Apps Script /exec URL.",
                    latencyMS: nil
                )
            ])
        }

        let getProbe = await get(endpoint)
        stages.append(stage(
            id: "provider_goose",
            title: "PacketTunnel Goose -> Internet",
            status: getProbe.ok ? "passed" : "failed",
            detail: getProbe.detail,
            latencyMS: getProbe.latencyMS
        ))

        guard getProbe.ok else {
            return ProviderSelfTestReport(stages: stages)
        }

        let gooseProbe = await gooseHTTPProbe(endpoint: endpoint, profile: profile)
        stages.append(stage(
            id: "provider_goose",
            title: "PacketTunnel Goose -> Internet",
            status: gooseProbe.ok ? "passed" : "failed",
            detail: gooseProbe.detail,
            latencyMS: gooseProbe.latencyMS
        ))
        guard gooseProbe.ok else {
            stages.append(stage(
                id: "provider_socks",
                title: "Provider SOCKS -> Goose -> Internet",
                status: "blocked",
                detail: "Direct Goose failed before the local SOCKS probe.",
                latencyMS: nil
            ))
            return ProviderSelfTestReport(stages: stages)
        }

        let socksProbe = await socksHTTPProbe(profile: profile)
        stages.append(stage(
            id: "provider_socks",
            title: "Provider SOCKS -> Goose -> Internet",
            status: socksProbe.ok ? "passed" : "failed",
            detail: socksProbe.detail,
            latencyMS: socksProbe.latencyMS
        ))
        return ProviderSelfTestReport(stages: stages)
    }

    private static func get(_ url: URL) async -> ProbeResult {
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 18
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        let response = await send(request: request, decodeBody: false)
        return ProbeResult(ok: response.ok, detail: response.detail, latencyMS: response.latencyMS)
    }

    private static func gooseHTTPProbe(endpoint: URL, profile: ProviderProfile) async -> ProbeResult {
        let crypto: GooseCrypto
        let sessionID: Data
        do {
            crypto = try GooseCrypto(hexKey: profile.tunnelKeyHex)
            sessionID = try SecureRandom.data(count: 16)
        } catch {
            return ProbeResult(ok: false, detail: error.localizedDescription, latencyMS: nil)
        }

        let httpRequest = Data("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n".utf8)
        var outbound = [
            GooseFrame(
                sessionID: sessionID,
                sequence: 0,
                flags: GooseFrame.flagSYN,
                target: "example.com:80",
                payload: httpRequest
            )
        ]
        var responseBody = Data()
        let startedAt = Date()

        for _ in 0..<12 {
            do {
                let encoded = try crypto.encodeBatch(outbound)
                let reply = await post(endpoint: endpoint, body: encoded, relayAuth: profile.relayAuth)
                guard reply.ok, let data = reply.data else {
                    return ProbeResult(ok: false, detail: reply.detail, latencyMS: reply.latencyMS)
                }

                if !data.isEmpty {
                    let frames = try crypto.decodeBatch(data)
                    for frame in frames where frame.sessionID == sessionID {
                        responseBody.append(frame.payload)
                    }
                    if let text = String(data: responseBody, encoding: .utf8), text.contains("HTTP/") {
                        let elapsed = Int(Date().timeIntervalSince(startedAt) * 1_000)
                        let firstLine = text.split(separator: "\r\n", maxSplits: 1).first.map(String.init) ?? "HTTP bytes received"
                        return ProbeResult(ok: true, detail: "\(firstLine) through Goose in \(elapsed) ms.", latencyMS: elapsed)
                    }
                }

                outbound = []
                try? await Task.sleep(nanoseconds: 250_000_000)
            } catch {
                return ProbeResult(ok: false, detail: error.localizedDescription, latencyMS: nil)
            }
        }

        return ProbeResult(ok: false, detail: "No HTTP response bytes returned through Goose.", latencyMS: nil)
    }

    private static func socksHTTPProbe(profile: ProviderProfile) async -> ProbeResult {
        let startedAt = Date()
        do {
            let carrier = try GooseCarrier(profile: profile)
            let socksServer = GooseSOCKSServer(carrier: carrier)
            let socksPort = try socksServer.start()
            carrier.start()
            defer {
                socksServer.stop()
                carrier.stop()
            }

            try await Task.sleep(nanoseconds: 100_000_000)
            let response = try await Task.detached {
                try LocalSOCKSHTTPProbe.fetch(port: socksPort)
            }.value
            let elapsed = Int(Date().timeIntervalSince(startedAt) * 1_000)
            let text = String(data: response, encoding: .utf8) ?? ""
            let firstLine = text.split(separator: "\r\n", maxSplits: 1).first.map(String.init) ?? "HTTP bytes received"
            return ProbeResult(
                ok: text.contains("HTTP/"),
                detail: "\(firstLine) through local SOCKS + Goose in \(elapsed) ms.",
                latencyMS: elapsed
            )
        } catch {
            return ProbeResult(ok: false, detail: error.localizedDescription, latencyMS: nil)
        }
    }

    private static func post(endpoint: URL, body: Data, relayAuth: String) async -> ProbeResponse {
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.timeoutInterval = 22
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("text/plain", forHTTPHeaderField: "content-type")
        let auth = relayAuth.trimmingCharacters(in: .whitespacesAndNewlines)
        if !auth.isEmpty {
            request.setValue(auth, forHTTPHeaderField: "x-relay-auth")
        }
        request.httpBody = body
        return await send(request: request, decodeBody: true)
    }

    private static func send(request: URLRequest, decodeBody: Bool) async -> ProbeResponse {
        let startedAt = Date()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = request.timeoutInterval
        configuration.timeoutIntervalForResource = max(request.timeoutInterval + 4, 24)
        configuration.waitsForConnectivity = false
        let session = URLSession(configuration: configuration)

        do {
            let (data, response) = try await session.data(for: request)
            let elapsed = Int(Date().timeIntervalSince(startedAt) * 1_000)
            let statusCode = (response as? HTTPURLResponse)?.statusCode ?? -1
            let ok = (200..<400).contains(statusCode)
            let body = String(data: data, encoding: .utf8) ?? ""
            let preview = String(body.replacingOccurrences(of: "\n", with: " ").prefix(160))
            let detail = ok ? "HTTP \(statusCode) in \(elapsed) ms. \(preview)" : "HTTP \(statusCode). \(preview)"
            return ProbeResponse(ok: ok, detail: detail, latencyMS: elapsed, data: decodeBody ? data : nil)
        } catch {
            return ProbeResponse(ok: false, detail: error.localizedDescription, latencyMS: nil, data: nil)
        }
    }

    private static func stage(
        id: String,
        title: String,
        status: String,
        detail: String,
        latencyMS: Int?
    ) -> ProviderSelfTestStage {
        ProviderSelfTestStage(
            id: id,
            title: title,
            status: status,
            detail: detail,
            latencyMS: latencyMS
        )
    }
}

private struct ProbeResult {
    let ok: Bool
    let detail: String
    let latencyMS: Int?
}

private struct ProbeResponse {
    let ok: Bool
    let detail: String
    let latencyMS: Int?
    let data: Data?
}

private enum LocalSOCKSProbeError: Error, LocalizedError {
    case timeout(String)
    case closed(String)
    case invalidResponse(String)

    var errorDescription: String? {
        switch self {
        case .timeout(let step):
            "\(step) timed out."
        case .closed(let step):
            "\(step) closed before returning data."
        case .invalidResponse(let detail):
            detail
        }
    }
}

private enum LocalSOCKSHTTPProbe {
    static func fetch(port: UInt16) throws -> Data {
        let socket = try connect(port: port)
        defer { Darwin.close(socket) }

        try send(Data([0x05, 0x01, 0x00]), over: socket, step: "SOCKS method negotiation")
        let method = try receiveAtLeast(2, over: socket, step: "SOCKS method response")
        guard Array(method.prefix(2)) == [0x05, 0x00] else {
            throw LocalSOCKSProbeError.invalidResponse("SOCKS method response was not no-auth.")
        }

        let host = Data("example.com".utf8)
        var request = Data([0x05, 0x01, 0x00, 0x03, UInt8(host.count)])
        request.append(host)
        request.appendUInt16BE(80)
        try send(request, over: socket, step: "SOCKS connect request")
        try readSOCKSConnectReply(from: socket)

        let httpRequest = Data("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n".utf8)
        try send(httpRequest, over: socket, step: "SOCKS HTTP request")
        return try receiveHTTPResponse(over: socket)
    }

    private static func connect(port: UInt16) throws -> Int32 {
        let deadline = Date().addingTimeInterval(8)
        var lastError: Int32 = 0

        repeat {
            let socket = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            guard socket >= 0 else {
                throw posixError("Local SOCKS socket", errno)
            }

            do {
                try configure(socket)
                var address = sockaddr_in()
                address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                address.sin_family = sa_family_t(AF_INET)
                address.sin_port = port.bigEndian
                address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

                let result = withUnsafePointer(to: &address) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                        Darwin.connect(socket, sockaddrPointer, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                if result == 0 {
                    return socket
                }

                lastError = errno
                Darwin.close(socket)
                if lastError != ECONNREFUSED && lastError != ENETDOWN && lastError != ENETUNREACH {
                    throw posixError("Local SOCKS connection", lastError)
                }
            } catch {
                Darwin.close(socket)
                throw error
            }

            usleep(100_000)
        } while Date() < deadline

        if lastError != 0 {
            throw posixError("Local SOCKS connection", lastError)
        }
        throw LocalSOCKSProbeError.timeout("Local SOCKS connection")
    }

    private static func configure(_ socket: Int32) throws {
        var noSIGPIPE: Int32 = 1
        _ = setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &noSIGPIPE, socklen_t(MemoryLayout<Int32>.size))

        var timeout = timeval(tv_sec: 35, tv_usec: 0)
        guard setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0 else {
            throw posixError("Local SOCKS receive timeout setup", errno)
        }
        guard setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0 else {
            throw posixError("Local SOCKS send timeout setup", errno)
        }
    }

    private static func send(_ data: Data, over socket: Int32, step: String) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.bindMemory(to: UInt8.self).baseAddress else { return }
            var sent = 0
            while sent < data.count {
                let result = Darwin.send(socket, base.advanced(by: sent), data.count - sent, 0)
                if result > 0 {
                    sent += result
                } else if result == 0 {
                    throw LocalSOCKSProbeError.closed(step)
                } else if errno != EINTR {
                    throw posixError(step, errno)
                }
            }
        }
    }

    private static func receiveAtLeast(_ count: Int, over socket: Int32, step: String) throws -> Data {
        var out = Data()
        while out.count < count {
            let chunk = try receive(maximum: max(1, count - out.count), over: socket, step: step)
            out.append(chunk)
        }
        return out
    }

    private static func receive(maximum: Int, over socket: Int32, step: String) throws -> Data {
        var buffer = [UInt8](repeating: 0, count: maximum)
        while true {
            let result = Darwin.recv(socket, &buffer, maximum, 0)
            if result > 0 {
                return Data(buffer.prefix(result))
            }
            if result == 0 {
                throw LocalSOCKSProbeError.closed(step)
            }
            if errno == EINTR {
                continue
            }
            if errno == EAGAIN || errno == EWOULDBLOCK {
                throw LocalSOCKSProbeError.timeout(step)
            }
            throw posixError(step, errno)
        }
    }

    private static func readSOCKSConnectReply(from socket: Int32) throws {
        let header = try receiveAtLeast(4, over: socket, step: "SOCKS connect response")
        guard header.byte(at: 0) == 0x05 else {
            throw LocalSOCKSProbeError.invalidResponse("SOCKS connect response had the wrong version.")
        }
        guard header.byte(at: 1) == 0x00 else {
            throw LocalSOCKSProbeError.invalidResponse("SOCKS connect failed with code \(header.byte(at: 1)).")
        }

        let remaining: Int
        switch header.byte(at: 3) {
        case 0x01:
            remaining = 4 + 2
        case 0x03:
            let length = try receiveAtLeast(1, over: socket, step: "SOCKS domain response length")
            remaining = Int(length.byte(at: 0)) + 2
        case 0x04:
            remaining = 16 + 2
        default:
            throw LocalSOCKSProbeError.invalidResponse("SOCKS connect response had an unknown address type.")
        }

        if remaining > 0 {
            _ = try receiveAtLeast(remaining, over: socket, step: "SOCKS connect response address")
        }
    }

    private static func receiveHTTPResponse(over socket: Int32) throws -> Data {
        let startedAt = Date()
        var response = Data()
        while Date().timeIntervalSince(startedAt) < 35 {
            let chunk = try receive(maximum: 64 * 1024, over: socket, step: "HTTP response through local SOCKS")
            response.append(chunk)
            if let text = String(data: response, encoding: .utf8), text.contains("HTTP/") {
                return response
            }
        }
        throw LocalSOCKSProbeError.timeout("HTTP response through local SOCKS")
    }

    private static func posixError(_ step: String, _ code: Int32) -> LocalSOCKSProbeError {
        let message = String(cString: strerror(code))
        return .invalidResponse("\(step) failed: \(message).")
    }
}

private final class GooseRelaySession {
    let id: Data
    let target: String
    var onTx: (() -> Void)?
    var onData: ((Data) -> Void)?
    var onClose: (() -> Void)?

    private let queue: DispatchQueue
    private let queueKey = DispatchSpecificKey<ObjectIdentifier>()
    private var txBuffer = Data()
    private var txSeq: UInt64 = 0
    private var rxSeq: UInt64 = 0
    private var rxQueue: [UInt64: GooseFrame] = [:]
    private var synNeeded = true
    private var closeRequested = false
    private var finSent = false
    private var finSentAt: Date?
    private var rxClosed = false

    init(target: String) throws {
        id = try SecureRandom.data(count: 16)
        self.target = target
        queue = DispatchQueue(label: "vcg.goose.session.\(id.base64EncodedString())")
        queue.setSpecific(key: queueKey, value: ObjectIdentifier(self))
    }

    var hasPendingTx: Bool {
        syncState {
            synNeeded || !txBuffer.isEmpty || (closeRequested && !finSent)
        }
    }

    var isDone: Bool {
        syncState {
            if finSent && rxClosed {
                return true
            }
            if finSent, let finSentAt, Date().timeIntervalSince(finSentAt) > 30 {
                return true
            }
            return false
        }
    }

    func enqueue(_ data: Data) {
        guard !data.isEmpty else { return }
        var callback: (() -> Void)?
        syncState {
            guard !closeRequested else {
                callback = nil
                return
            }
            txBuffer.append(data)
            callback = onTx
        }
        callback?()
    }

    func requestClose() {
        var callback: (() -> Void)?
        syncState {
            closeRequested = true
            callback = onTx
        }
        callback?()
    }

    func drain(maxPayload: Int, maxFrames: Int) -> [GooseFrame] {
        syncState {
            guard synNeeded || !txBuffer.isEmpty || (closeRequested && !finSent) else {
                return []
            }

            var frames: [GooseFrame] = []
            func canAppend() -> Bool { frames.count < maxFrames }

            if synNeeded && canAppend() {
                let payload = takePayload(maxPayload)
                frames.append(
                    GooseFrame(
                        sessionID: id,
                        sequence: txSeq,
                        flags: GooseFrame.flagSYN,
                        target: target,
                        payload: payload
                    )
                )
                txSeq += 1
                synNeeded = false
            }

            while !txBuffer.isEmpty && canAppend() {
                frames.append(
                    GooseFrame(
                        sessionID: id,
                        sequence: txSeq,
                        flags: 0,
                        target: "",
                        payload: takePayload(maxPayload)
                    )
                )
                txSeq += 1
            }

            if closeRequested && !finSent && canAppend() {
                frames.append(
                    GooseFrame(
                        sessionID: id,
                        sequence: txSeq,
                        flags: GooseFrame.flagFIN,
                        target: "",
                        payload: Data()
                    )
                )
                txSeq += 1
                finSent = true
                finSentAt = Date()
            }

            return frames
        }
    }

    func process(_ frame: GooseFrame) {
        queue.async {
            if frame.hasFlag(GooseFrame.flagRST) {
                self.rxClosed = true
                self.onClose?()
                return
            }

            if self.rxClosed || frame.sequence < self.rxSeq {
                return
            }
            if frame.sequence > self.rxSeq {
                self.rxQueue[frame.sequence] = frame
                return
            }

            var current = frame
            while true {
                if !current.payload.isEmpty {
                    self.onData?(current.payload)
                }
                self.rxSeq += 1
                if current.hasFlag(GooseFrame.flagFIN) {
                    self.rxClosed = true
                    self.onClose?()
                    return
                }
                guard let next = self.rxQueue.removeValue(forKey: self.rxSeq) else {
                    return
                }
                current = next
            }
        }
    }

    private func takePayload(_ maxPayload: Int) -> Data {
        guard !txBuffer.isEmpty else { return Data() }
        let count = min(maxPayload, txBuffer.count)
        let payload = txBuffer.consume(count)
        return payload
    }

    private func syncState<T>(_ body: () -> T) -> T {
        if DispatchQueue.getSpecific(key: queueKey) == ObjectIdentifier(self) {
            return body()
        }
        return queue.sync(execute: body)
    }
}

private final class GooseSOCKSServer {
    private let carrier: GooseCarrier
    private let fakeDNS: FakeDNSMapper
    private let queue = DispatchQueue(label: "vcg.goose.socks.listener")
    private let lock = NSLock()
    private var listenSocket: Int32 = -1
    private var clients: [UUID: PosixGooseSOCKSClient] = [:]

    init(carrier: GooseCarrier, fakeDNS: FakeDNSMapper = FakeDNSMapper()) {
        self.carrier = carrier
        self.fakeDNS = fakeDNS
    }

    func start() throws -> UInt16 {
        for port in UInt16(19080)...UInt16(19140) {
            let socket = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            guard socket >= 0 else { continue }

            do {
                try configureListenSocket(socket)

                var address = sockaddr_in()
                address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                address.sin_family = sa_family_t(AF_INET)
                address.sin_port = port.bigEndian
                address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

                let bindResult = withUnsafePointer(to: &address) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                        Darwin.bind(socket, sockaddrPointer, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                guard bindResult == 0, Darwin.listen(socket, 64) == 0 else {
                    Darwin.close(socket)
                    continue
                }

                listenSocket = socket
                queue.async { [weak self] in
                    self?.acceptLoop(socket: socket)
                }
                ProviderEventLog.write("GooseSOCKSServer listening on 127.0.0.1:\(port)")
                return port
            } catch {
                Darwin.close(socket)
                continue
            }
        }
        throw GooseRelayError.noSOCKSPort
    }

    func stop() {
        ProviderEventLog.write("GooseSOCKSServer stop")
        if listenSocket >= 0 {
            Darwin.shutdown(listenSocket, SHUT_RDWR)
            Darwin.close(listenSocket)
            listenSocket = -1
        }
        lock.lock()
        let snapshot = Array(clients.values)
        clients.removeAll()
        lock.unlock()
        snapshot.forEach { $0.close() }
    }

    private func configureListenSocket(_ socket: Int32) throws {
        var reuse: Int32 = 1
        guard setsockopt(socket, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            throw GooseRelayError.noSOCKSPort
        }

        var noSIGPIPE: Int32 = 1
        _ = setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &noSIGPIPE, socklen_t(MemoryLayout<Int32>.size))
    }

    private func acceptLoop(socket: Int32) {
        while true {
            let clientSocket = Darwin.accept(socket, nil, nil)
            if clientSocket >= 0 {
                accept(socket: clientSocket)
                continue
            }

            if errno == EINTR {
                continue
            }
            if errno == EBADF || errno == EINVAL {
                return
            }
            usleep(100_000)
        }
    }

    private func accept(socket clientSocket: Int32) {
        let id = UUID()
        ProviderEventLog.write("SOCKS accept id=\(id.shortLogID)")
        let client = PosixGooseSOCKSClient(id: id, socket: clientSocket, carrier: carrier, fakeDNS: fakeDNS) { [weak self] id in
            self?.lock.lock()
            self?.clients.removeValue(forKey: id)
            self?.lock.unlock()
        }
        lock.lock()
        clients[id] = client
        lock.unlock()
        client.start()
    }
}

private final class PosixGooseSOCKSClient {
    private let id: UUID
    private let socket: Int32
    private let carrier: GooseCarrier
    private let fakeDNS: FakeDNSMapper
    private let onClose: (UUID) -> Void
    private let queue: DispatchQueue
    private let stateLock = NSLock()
    private let writeLock = NSLock()
    private var relaySession: GooseRelaySession?
    private var closed = false
    private var target = "pending"
    private var uplinkBytes = 0
    private var downlinkBytes = 0

    init(id: UUID, socket: Int32, carrier: GooseCarrier, fakeDNS: FakeDNSMapper, onClose: @escaping (UUID) -> Void) {
        self.id = id
        self.socket = socket
        self.carrier = carrier
        self.fakeDNS = fakeDNS
        self.onClose = onClose
        self.queue = DispatchQueue(label: "vcg.goose.socks.client.\(id.uuidString)")
    }

    func start() {
        queue.async { [weak self] in
            self?.run()
        }
    }

    func close() {
        stateLock.lock()
        guard !closed else {
            stateLock.unlock()
            return
        }
        closed = true
        let session = relaySession
        stateLock.unlock()

        ProviderEventLog.write("SOCKS \(id.shortLogID) close target=\(target) up=\(uplinkBytes) down=\(downlinkBytes)")
        session?.requestClose()
        Darwin.shutdown(socket, SHUT_RDWR)
        Darwin.close(socket)
        onClose(id)
    }

    private func run() {
        defer { close() }
        do {
            configureSocket()
            let target = try handshake()
            self.target = target
            ProviderEventLog.write("SOCKS \(id.shortLogID) target=\(target)")
            let session = try carrier.newSession(target: target)
            session.onData = { [weak self] data in
                self?.downlinkBytes += data.count
                try? self?.sendAll(data)
            }
            session.onClose = { [weak self] in
                if let self {
                    ProviderEventLog.write("SOCKS \(self.id.shortLogID) relay closed target=\(self.target) up=\(self.uplinkBytes) down=\(self.downlinkBytes)")
                }
                self?.close()
            }

            stateLock.lock()
            relaySession = session
            stateLock.unlock()

            try stream(to: session)
        } catch {
            ProviderEventLog.write("SOCKS \(id.shortLogID) error target=\(target): \(String(describing: error))")
            return
        }
    }

    private func configureSocket() {
        var noSIGPIPE: Int32 = 1
        _ = setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &noSIGPIPE, socklen_t(MemoryLayout<Int32>.size))
    }

    private func handshake() throws -> String {
        let methodHeader = try receiveExact(2)
        guard methodHeader.byte(at: 0) == 0x05 else {
            throw GooseRelayError.invalidSOCKSRequest
        }

        let methodCount = Int(methodHeader.byte(at: 1))
        if methodCount > 0 {
            _ = try receiveExact(methodCount)
        }
        try sendAll(Data([0x05, 0x00]))

        let requestHeader = try receiveExact(4)
        guard requestHeader.byte(at: 0) == 0x05, requestHeader.byte(at: 1) == 0x01 else {
            throw GooseRelayError.invalidSOCKSRequest
        }

        let host: String
        switch requestHeader.byte(at: 3) {
        case 0x01:
            let bytes = try receiveExact(4)
            host = bytes.map(String.init).joined(separator: ".")
        case 0x03:
            let length = Int(try receiveExact(1).byte(at: 0))
            let bytes = try receiveExact(length)
            host = String(data: bytes, encoding: .utf8) ?? ""
        case 0x04:
            let bytes = try receiveExact(16)
            host = stride(from: 0, to: 16, by: 2).map { index in
                String(format: "%x", UInt16(bytes.byte(at: index)) << 8 | UInt16(bytes.byte(at: index + 1)))
            }.joined(separator: ":")
        default:
            throw GooseRelayError.invalidSOCKSRequest
        }

        let portBytes = try receiveExact(2)
        let port = UInt16(portBytes.byte(at: 0)) << 8 | UInt16(portBytes.byte(at: 1))
        guard !host.isEmpty else {
            throw GooseRelayError.invalidSOCKSRequest
        }

        let relayHost = fakeDNS.domain(for: host) ?? host
        if relayHost != host {
            ProviderEventLog.write("SOCKS \(id.shortLogID) FakeDNS \(host) -> \(relayHost)")
        }

        try sendAll(Data([0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))
        return "\(relayHost):\(port)"
    }

    private func stream(to session: GooseRelaySession) throws {
        while true {
            let data = try receive(maximum: 64 * 1024)
            guard !data.isEmpty else {
                ProviderEventLog.write("SOCKS \(id.shortLogID) local stream ended target=\(target) up=\(uplinkBytes) down=\(downlinkBytes)")
                return
            }
            uplinkBytes += data.count
            session.enqueue(data)
        }
    }

    private func receiveExact(_ count: Int) throws -> Data {
        var output = Data()
        while output.count < count {
            output.append(try receive(maximum: count - output.count))
        }
        return output
    }

    private func receive(maximum: Int) throws -> Data {
        var buffer = [UInt8](repeating: 0, count: maximum)
        while true {
            let result = Darwin.recv(socket, &buffer, maximum, 0)
            if result > 0 {
                return Data(buffer.prefix(result))
            }
            if result == 0 {
                return Data()
            }
            if errno == EINTR {
                continue
            }
            throw GooseRelayError.invalidSOCKSRequest
        }
    }

    private func sendAll(_ data: Data) throws {
        guard !data.isEmpty else { return }
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.bindMemory(to: UInt8.self).baseAddress else { return }
            writeLock.lock()
            defer { writeLock.unlock() }

            var sent = 0
            while sent < data.count {
                let result = Darwin.send(socket, base.advanced(by: sent), data.count - sent, 0)
                if result > 0 {
                    sent += result
                } else if result == 0 {
                    throw GooseRelayError.invalidSOCKSRequest
                } else if errno != EINTR {
                    throw GooseRelayError.invalidSOCKSRequest
                }
            }
        }
    }
}

private final class GooseSOCKSClient {
    private enum State {
        case method
        case request
        case stream
        case closed
    }

    private let id: UUID
    private let connection: NWConnection
    private let carrier: GooseCarrier
    private let onClose: (UUID) -> Void
    private var state: State = .method
    private var buffer = Data()
    private var relaySession: GooseRelaySession?
    private var writeQueue: [Data] = []
    private var writing = false
    private weak var callbackQueue: DispatchQueue?

    init(id: UUID, connection: NWConnection, carrier: GooseCarrier, onClose: @escaping (UUID) -> Void) {
        self.id = id
        self.connection = connection
        self.carrier = carrier
        self.onClose = onClose
    }

    func start(on queue: DispatchQueue) {
        callbackQueue = queue
        connection.stateUpdateHandler = { [weak self] state in
            if case .failed = state {
                self?.close()
            }
            if case .cancelled = state {
                self?.close()
            }
        }
        connection.start(queue: queue)
        receive()
    }

    func close() {
        guard state != .closed else { return }
        state = .closed
        relaySession?.requestClose()
        connection.cancel()
        onClose(id)
    }

    private func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.buffer.append(data)
                self.processBuffer()
            }
            if isComplete || error != nil {
                self.close()
                return
            }
            if self.state != .closed {
                self.receive()
            }
        }
    }

    private func processBuffer() {
        while state != .closed {
            switch state {
            case .method:
                guard buffer.count >= 2 else { return }
                guard buffer.byte(at: 0) == 0x05 else {
                    close()
                    return
                }
                let methods = Int(buffer.byte(at: 1))
                guard buffer.count >= 2 + methods else { return }
                _ = buffer.consume(2 + methods)
                write(Data([0x05, 0x00]))
                state = .request

            case .request:
                guard let request = parseRequestIfReady() else { return }
                do {
                    let relaySession = try carrier.newSession(target: request)
                    relaySession.onData = { [weak self] data in
                        self?.write(data)
                    }
                    relaySession.onClose = { [weak self] in
                        self?.close()
                    }
                    self.relaySession = relaySession
                    write(Data([0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))
                    state = .stream
                    if !buffer.isEmpty {
                        relaySession.enqueue(buffer)
                        buffer.removeAll(keepingCapacity: true)
                    }
                } catch {
                    write(Data([0x05, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))
                    close()
                }

            case .stream:
                if !buffer.isEmpty {
                    relaySession?.enqueue(buffer)
                    buffer.removeAll(keepingCapacity: true)
                }
                return

            case .closed:
                return
            }
        }
    }

    private func parseRequestIfReady() -> String? {
        guard buffer.count >= 4 else { return nil }
        guard buffer.byte(at: 0) == 0x05, buffer.byte(at: 1) == 0x01 else {
            write(Data([0x05, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))
            close()
            return nil
        }

        let addressType = buffer.byte(at: 3)
        var offset = 4
        let host: String
        switch addressType {
        case 0x01:
            guard buffer.count >= offset + 4 + 2 else { return nil }
            let bytes = buffer.bytes(in: offset, count: 4)
            host = bytes.map(String.init).joined(separator: ".")
            offset += 4
        case 0x03:
            guard buffer.count >= offset + 1 else { return nil }
            let length = Int(buffer.byte(at: offset))
            offset += 1
            guard buffer.count >= offset + length + 2 else { return nil }
            let hostData = buffer.bytes(in: offset, count: length)
            host = String(data: Data(hostData), encoding: .utf8) ?? ""
            offset += length
        case 0x04:
            guard buffer.count >= offset + 16 + 2 else { return nil }
            let bytes = buffer.bytes(in: offset, count: 16)
            host = stride(from: 0, to: 16, by: 2).map { index in
                String(format: "%x", UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1]))
            }.joined(separator: ":")
            offset += 16
        default:
            write(Data([0x05, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))
            close()
            return nil
        }

        guard !host.isEmpty, buffer.count >= offset + 2 else { return nil }
        let port = UInt16(buffer.byte(at: offset)) << 8 | UInt16(buffer.byte(at: offset + 1))
        offset += 2
        _ = buffer.consume(offset)
        return "\(host):\(port)"
    }

    private func write(_ data: Data) {
        guard !data.isEmpty, state != .closed else { return }
        writeQueue.append(data)
        pumpWrites()
    }

    private func pumpWrites() {
        guard !writing, state != .closed, !writeQueue.isEmpty else { return }
        writing = true
        let data = writeQueue.removeFirst()
        connection.send(content: data, completion: .contentProcessed { [weak self] error in
            guard let self else { return }
            self.writing = false
            if error != nil {
                self.close()
                return
            }
            self.pumpWrites()
        })
    }
}

private struct GooseFrame {
    static let flagSYN: UInt8 = 1 << 0
    static let flagFIN: UInt8 = 1 << 1
    static let flagACK: UInt8 = 1 << 2
    static let flagRST: UInt8 = 1 << 3

    let sessionID: Data
    let sequence: UInt64
    let flags: UInt8
    let target: String
    let payload: Data

    func hasFlag(_ flag: UInt8) -> Bool {
        flags & flag != 0
    }

    func marshal() throws -> Data {
        let targetBytes = Data(target.utf8)
        guard sessionID.count == 16, targetBytes.count <= 255 else {
            throw GooseRelayError.invalidFrame
        }

        var out = Data()
        out.reserveCapacity(16 + 8 + 1 + 1 + targetBytes.count + 4 + payload.count)
        out.append(sessionID)
        out.appendUInt64BE(sequence)
        out.appendByte(flags)
        out.appendByte(UInt8(targetBytes.count))
        out.append(targetBytes)
        out.appendUInt32BE(UInt32(payload.count))
        out.append(payload)
        return out
    }

    static func unmarshal(_ data: Data) throws -> GooseFrame {
        guard data.count >= 16 + 8 + 1 + 1 + 4 else {
            throw GooseRelayError.invalidFrame
        }

        var offset = 0
        let sessionID = Data(data.bytes(in: offset, count: 16))
        offset += 16
        let sequence = data.uint64BE(at: offset)
        offset += 8
        let flags = data.byte(at: offset)
        offset += 1
        let targetLength = Int(data.byte(at: offset))
        offset += 1
        guard data.count >= offset + targetLength + 4 else {
            throw GooseRelayError.invalidFrame
        }
        let target = String(data: Data(data.bytes(in: offset, count: targetLength)), encoding: .utf8) ?? ""
        offset += targetLength
        let payloadLength = Int(data.uint32BE(at: offset))
        offset += 4
        guard data.count >= offset + payloadLength else {
            throw GooseRelayError.invalidFrame
        }
        let payload = Data(data.bytes(in: offset, count: payloadLength))
        return GooseFrame(sessionID: sessionID, sequence: sequence, flags: flags, target: target, payload: payload)
    }
}

private final class GooseCrypto {
    private let key: SymmetricKey
    private let clientID: Data

    init(hexKey: String) throws {
        let bytes = try Self.decodeHex(hexKey)
        guard bytes.count == 32 else {
            throw GooseRelayError.badTunnelKey
        }
        key = SymmetricKey(data: bytes)
        clientID = try SecureRandom.data(count: 16)
    }

    func encodeBatch(_ frames: [GooseFrame]) throws -> Data {
        guard frames.count <= UInt16.max else {
            throw GooseRelayError.invalidFrame
        }

        var plain = Data()
        plain.append(clientID)
        plain.appendUInt16BE(UInt16(frames.count))
        for frame in frames {
            let raw = try frame.marshal()
            plain.appendUInt32BE(UInt32(raw.count))
            plain.append(raw)
        }

        let sealed = try AES.GCM.seal(plain, using: key)
        guard let combined = sealed.combined else {
            throw GooseRelayError.invalidFrame
        }
        return Data(combined.base64EncodedString().utf8)
    }

    func decodeBatch(_ body: Data) throws -> [GooseFrame] {
        let text = String(data: body, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !text.isEmpty else { return [] }
        guard let sealedData = Data(base64Encoded: text) else {
            throw GooseRelayError.invalidFrame
        }
        let sealedBox = try AES.GCM.SealedBox(combined: sealedData)
        let plain = try AES.GCM.open(sealedBox, using: key)

        guard plain.count >= 18 else {
            throw GooseRelayError.invalidFrame
        }
        var offset = 16
        let count = Int(plain.uint16BE(at: offset))
        offset += 2

        var frames: [GooseFrame] = []
        frames.reserveCapacity(count)
        for _ in 0..<count {
            guard plain.count >= offset + 4 else {
                throw GooseRelayError.invalidFrame
            }
            let frameLength = Int(plain.uint32BE(at: offset))
            offset += 4
            guard plain.count >= offset + frameLength else {
                throw GooseRelayError.invalidFrame
            }
            frames.append(try GooseFrame.unmarshal(Data(plain.bytes(in: offset, count: frameLength))))
            offset += frameLength
        }
        return frames
    }

    private static func decodeHex(_ value: String) throws -> Data {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count == 64 else {
            throw GooseRelayError.badTunnelKey
        }

        var data = Data()
        data.reserveCapacity(32)
        var index = trimmed.startIndex
        while index < trimmed.endIndex {
            let next = trimmed.index(index, offsetBy: 2)
            guard let byte = UInt8(trimmed[index..<next], radix: 16) else {
                throw GooseRelayError.badTunnelKey
            }
            data.appendByte(byte)
            index = next
        }
        return data
    }
}

private enum SecureRandom {
    static func data(count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(kSecRandomDefault, count, buffer.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw GooseRelayError.randomFailed
        }
        return data
    }
}

private extension ProviderProfile {
    var googleRelayURLs: [String] {
        var values: [String] = []
        addRelayURL(transportURL, into: &values)
        for deployment in scriptDeployments {
            addRelayURL(deployment, into: &values)
        }
        return values
    }

    func addRelayURL(_ raw: String, into values: inout [String]) {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty,
              !value.contains("your-deployment-id"),
              !value.contains("CHANGE_ME")
        else {
            return
        }

        let url: String
        if value.hasPrefix("http://") || value.hasPrefix("https://") {
            url = value
        } else {
            url = "https://script.google.com/macros/s/\(value)/exec"
        }

        if !values.contains(url) {
            values.append(url)
        }
    }
}

extension Data {
    mutating func appendByte(_ value: UInt8) {
        append(contentsOf: [value])
    }

    mutating func appendUInt16BE(_ value: UInt16) {
        append(contentsOf: [UInt8(value >> 8), UInt8(value & 0x00FF)])
    }

    mutating func appendUInt32BE(_ value: UInt32) {
        append(contentsOf: [
            UInt8((value >> 24) & 0x000000FF),
            UInt8((value >> 16) & 0x000000FF),
            UInt8((value >> 8) & 0x000000FF),
            UInt8(value & 0x000000FF),
        ])
    }

    mutating func appendUInt64BE(_ value: UInt64) {
        append(contentsOf: [
            UInt8((value >> 56) & 0x00000000000000FF),
            UInt8((value >> 48) & 0x00000000000000FF),
            UInt8((value >> 40) & 0x00000000000000FF),
            UInt8((value >> 32) & 0x00000000000000FF),
            UInt8((value >> 24) & 0x00000000000000FF),
            UInt8((value >> 16) & 0x00000000000000FF),
            UInt8((value >> 8) & 0x00000000000000FF),
            UInt8(value & 0x00000000000000FF),
        ])
    }

    mutating func replaceByte(at offset: Int, with value: UInt8) {
        self[index(startIndex, offsetBy: offset)] = value
    }

    func byte(at offset: Int) -> UInt8 {
        self[index(startIndex, offsetBy: offset)]
    }

    func bytes(in offset: Int, count: Int) -> [UInt8] {
        Array(self[index(startIndex, offsetBy: offset)..<index(startIndex, offsetBy: offset + count)])
    }

    func uint16BE(at offset: Int) -> UInt16 {
        UInt16(byte(at: offset)) << 8 | UInt16(byte(at: offset + 1))
    }

    func uint32BE(at offset: Int) -> UInt32 {
        UInt32(byte(at: offset)) << 24 |
            UInt32(byte(at: offset + 1)) << 16 |
            UInt32(byte(at: offset + 2)) << 8 |
            UInt32(byte(at: offset + 3))
    }

    func uint64BE(at offset: Int) -> UInt64 {
        UInt64(byte(at: offset)) << 56 |
            UInt64(byte(at: offset + 1)) << 48 |
            UInt64(byte(at: offset + 2)) << 40 |
            UInt64(byte(at: offset + 3)) << 32 |
            UInt64(byte(at: offset + 4)) << 24 |
            UInt64(byte(at: offset + 5)) << 16 |
            UInt64(byte(at: offset + 6)) << 8 |
            UInt64(byte(at: offset + 7))
    }

    mutating func consume(_ count: Int) -> Data {
        let upper = index(startIndex, offsetBy: count)
        let prefixData = Data(self[startIndex..<upper])
        removeSubrange(startIndex..<upper)
        return prefixData
    }
}
