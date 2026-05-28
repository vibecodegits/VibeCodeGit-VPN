import Darwin
import Foundation
import NetworkExtension
import PsiphonTunnel

enum PsiphonFrontingError: Error, LocalizedError {
    case missingConfig
    case startFailed(String)
    case noSOCKSPort
    case badStartResult

    var errorDescription: String? {
        switch self {
        case .missingConfig:
            "Shirokhorshid/Psiphon needs a Psiphon config JSON and server entries before connecting."
        case .startFailed(let message):
            "Psiphon failed to start: \(message)"
        case .noSOCKSPort:
            "Psiphon did not return a local SOCKS port."
        case .badStartResult:
            "Psiphon returned an unreadable start result."
        }
    }
}

final class PsiphonFrontingTunnel {
    private let packetFlow: NEPacketTunnelFlow
    private var socksBridge: PsiphonSOCKSBridgeServer?
    private var packetTunnel: DirectGoosePacketTunnel?
    private var fakeDNS: FakeDNSMapper?
    private var psiphonMetrics = ProviderTunnelMetrics()

    init(packetFlow: NEPacketTunnelFlow) {
        self.packetFlow = packetFlow
    }

    func start(profile: ProviderProfile, dataDir: URL) async throws {
        ProviderEventLog.write("PsiphonFrontingTunnel start")
        let result = try await PsiphonRuntime.start(profile: profile, dataDir: dataDir)
        guard let upstreamPort = result.SOCKSProxyPort, upstreamPort > 0, upstreamPort <= Int(UInt16.max) else {
            PsiphonTunnelStop()
            throw PsiphonFrontingError.noSOCKSPort
        }

        psiphonMetrics.latencyMS = result.ConnectTimeMS ?? 0
        let fakeDNS = FakeDNSMapper()
        let socksBridge = PsiphonSOCKSBridgeServer(upstreamSOCKSPort: UInt16(upstreamPort), fakeDNS: fakeDNS)
        let localPort = try socksBridge.start()
        let packetTunnel = DirectGoosePacketTunnel(packetFlow: packetFlow, fakeDNS: fakeDNS)

        self.fakeDNS = fakeDNS
        self.socksBridge = socksBridge
        self.packetTunnel = packetTunnel

        do {
            try packetTunnel.start(socksPort: localPort)
            ProviderEventLog.write("PsiphonFrontingTunnel started psiphonSOCKS=\(upstreamPort) bridgeSOCKS=\(localPort)")
        } catch {
            await stop()
            throw error
        }
    }

    func stop() async {
        ProviderEventLog.write("PsiphonFrontingTunnel stop")
        packetTunnel?.stop()
        packetTunnel = nil
        socksBridge?.stop()
        socksBridge = nil
        fakeDNS = nil
        PsiphonTunnelStop()
    }

    func metrics() -> ProviderTunnelMetrics {
        var metrics = psiphonMetrics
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

private struct PsiphonStartResult: Decodable {
    let Code: Int
    let ConnectTimeMS: Int?
    let Error: String?
    let HTTPProxyPort: Int?
    let SOCKSProxyPort: Int?
}

private enum PsiphonRuntime {
    static func start(profile: ProviderProfile, dataDir: URL) async throws -> PsiphonStartResult {
        let config = profile.psiphonConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !config.isEmpty else {
            throw PsiphonFrontingError.missingConfig
        }

        let serverEntries = profile.psiphonEmbeddedServerEntries
        guard !serverEntries.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PsiphonFrontingError.missingConfig
        }

        let platform = profile.psiphonClientPlatform
        let networkID = profile.psiphonNetworkID
        let timeout = Int32(max(1, profile.psiphonEstablishTunnelTimeoutSeconds))
        let dataRoot = dataDir.appendingPathComponent("psiphon").path

        return try await Task.detached(priority: .userInitiated) {
            try FileManager.default.createDirectory(atPath: dataRoot, withIntermediateDirectories: true)

            let configCString = strdup(config)
            let serverCString = strdup(serverEntries)
            let dataRootCString = strdup(dataRoot)
            let platformCString = strdup(platform)
            let networkCString = strdup(networkID)
            defer {
                free(configCString)
                free(serverCString)
                free(dataRootCString)
                free(platformCString)
                free(networkCString)
            }

            var timeoutValue = timeout
            var params = Parameters()
            params.sizeofStruct = MemoryLayout<Parameters>.size
            params.dataRootDirectory = dataRootCString
            params.clientPlatform = platformCString
            params.networkID = networkCString

            let data = try withUnsafeMutablePointer(to: &timeoutValue) { timeoutPointer in
                params.establishTunnelTimeoutSeconds = timeoutPointer
                guard let resultPointer = PsiphonTunnelStart(configCString, serverCString, &params),
                      let json = String(validatingUTF8: resultPointer),
                      let data = json.data(using: .utf8)
                else {
                    throw PsiphonFrontingError.badStartResult
                }
                return data
            }

            let result = try JSONDecoder().decode(PsiphonStartResult.self, from: data)
            guard result.Code == 0 else {
                throw PsiphonFrontingError.startFailed(result.Error ?? "unknown error")
            }
            return result
        }.value
    }
}

private final class PsiphonSOCKSBridgeServer {
    private let upstreamSOCKSPort: UInt16
    private let fakeDNS: FakeDNSMapper
    private let queue = DispatchQueue(label: "vcg.psiphon.socks.listener")
    private let lock = NSLock()
    private var listenSocket: Int32 = -1
    private var clients: [UUID: PsiphonSOCKSBridgeClient] = [:]

    init(upstreamSOCKSPort: UInt16, fakeDNS: FakeDNSMapper) {
        self.upstreamSOCKSPort = upstreamSOCKSPort
        self.fakeDNS = fakeDNS
    }

    func start() throws -> UInt16 {
        for port in UInt16(19200)...UInt16(19280) {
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
                ProviderEventLog.write("PsiphonSOCKSBridge listening on 127.0.0.1:\(port) -> 127.0.0.1:\(upstreamSOCKSPort)")
                return port
            } catch {
                Darwin.close(socket)
                continue
            }
        }
        throw GooseRelayError.noSOCKSPort
    }

    func stop() {
        ProviderEventLog.write("PsiphonSOCKSBridge stop")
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
        let client = PsiphonSOCKSBridgeClient(
            id: id,
            localSocket: clientSocket,
            upstreamSOCKSPort: upstreamSOCKSPort,
            fakeDNS: fakeDNS
        ) { [weak self] id in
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

private final class PsiphonSOCKSBridgeClient {
    private let id: UUID
    private let localSocket: Int32
    private let upstreamSOCKSPort: UInt16
    private let fakeDNS: FakeDNSMapper
    private let onClose: (UUID) -> Void
    private let queue: DispatchQueue
    private let stateLock = NSLock()
    private var upstreamSocket: Int32 = -1
    private var closed = false
    private var target = "pending"

    init(
        id: UUID,
        localSocket: Int32,
        upstreamSOCKSPort: UInt16,
        fakeDNS: FakeDNSMapper,
        onClose: @escaping (UUID) -> Void
    ) {
        self.id = id
        self.localSocket = localSocket
        self.upstreamSOCKSPort = upstreamSOCKSPort
        self.fakeDNS = fakeDNS
        self.onClose = onClose
        self.queue = DispatchQueue(label: "vcg.psiphon.socks.client.\(id.uuidString)")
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
        let upstream = upstreamSocket
        stateLock.unlock()

        ProviderEventLog.write("PsiphonSOCKS \(id.shortLogID) close target=\(target)")
        Darwin.shutdown(localSocket, SHUT_RDWR)
        Darwin.close(localSocket)
        if upstream >= 0 {
            Darwin.shutdown(upstream, SHUT_RDWR)
            Darwin.close(upstream)
        }
        onClose(id)
    }

    private func run() {
        defer { close() }
        do {
            configureSocket(localSocket)
            let request = try readClientRequest()
            target = "\(request.host):\(request.port)"
            let upstream = try connectToUpstream()
            stateLock.lock()
            upstreamSocket = upstream
            stateLock.unlock()
            configureSocket(upstream)
            try connectUpstream(socket: upstream, host: request.host, port: request.port)
            try sendAll(Data([0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]), to: localSocket)
            pump(local: localSocket, upstream: upstream)
        } catch {
            ProviderEventLog.write("PsiphonSOCKS \(id.shortLogID) error target=\(target): \(String(describing: error))")
        }
    }

    private func configureSocket(_ socket: Int32) {
        var noSIGPIPE: Int32 = 1
        _ = setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &noSIGPIPE, socklen_t(MemoryLayout<Int32>.size))
    }

    private func readClientRequest() throws -> (host: String, port: UInt16) {
        let methodHeader = try receiveExact(2, from: localSocket)
        guard methodHeader.byte(at: 0) == 0x05 else {
            throw GooseRelayError.invalidSOCKSRequest
        }
        let methodCount = Int(methodHeader.byte(at: 1))
        if methodCount > 0 {
            _ = try receiveExact(methodCount, from: localSocket)
        }
        try sendAll(Data([0x05, 0x00]), to: localSocket)

        let requestHeader = try receiveExact(4, from: localSocket)
        guard requestHeader.byte(at: 0) == 0x05, requestHeader.byte(at: 1) == 0x01 else {
            throw GooseRelayError.invalidSOCKSRequest
        }

        let host: String
        switch requestHeader.byte(at: 3) {
        case 0x01:
            let bytes = try receiveExact(4, from: localSocket)
            host = bytes.map(String.init).joined(separator: ".")
        case 0x03:
            let length = Int(try receiveExact(1, from: localSocket).byte(at: 0))
            let bytes = try receiveExact(length, from: localSocket)
            host = String(data: bytes, encoding: .utf8) ?? ""
        case 0x04:
            let bytes = try receiveExact(16, from: localSocket)
            host = stride(from: 0, to: 16, by: 2).map { index in
                String(format: "%x", UInt16(bytes.byte(at: index)) << 8 | UInt16(bytes.byte(at: index + 1)))
            }.joined(separator: ":")
        default:
            throw GooseRelayError.invalidSOCKSRequest
        }

        let portBytes = try receiveExact(2, from: localSocket)
        let port = UInt16(portBytes.byte(at: 0)) << 8 | UInt16(portBytes.byte(at: 1))
        guard !host.isEmpty else {
            throw GooseRelayError.invalidSOCKSRequest
        }

        let mappedHost = fakeDNS.domain(for: host) ?? host
        if mappedHost != host {
            ProviderEventLog.write("PsiphonSOCKS \(id.shortLogID) FakeDNS \(host) -> \(mappedHost)")
        }
        return (mappedHost, port)
    }

    private func connectToUpstream() throws -> Int32 {
        let socket = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard socket >= 0 else {
            throw GooseRelayError.invalidSOCKSRequest
        }

        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = upstreamSOCKSPort.bigEndian
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                Darwin.connect(socket, sockaddrPointer, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }

        guard result == 0 else {
            Darwin.close(socket)
            throw GooseRelayError.invalidSOCKSRequest
        }
        return socket
    }

    private func connectUpstream(socket: Int32, host: String, port: UInt16) throws {
        try sendAll(Data([0x05, 0x01, 0x00]), to: socket)
        let method = try receiveExact(2, from: socket)
        guard method.count == 2, method.byte(at: 1) == 0x00 else {
            throw GooseRelayError.invalidSOCKSRequest
        }

        var request = Data([0x05, 0x01, 0x00])
        if let ipv4 = Self.ipv4Bytes(host) {
            request.appendByte(0x01)
            request.append(contentsOf: ipv4)
        } else {
            let hostBytes = Array(host.utf8)
            guard hostBytes.count <= UInt8.max else {
                throw GooseRelayError.invalidSOCKSRequest
            }
            request.appendByte(0x03)
            request.appendByte(UInt8(hostBytes.count))
            request.append(contentsOf: hostBytes)
        }
        request.appendUInt16BE(port)
        try sendAll(request, to: socket)
        try readSOCKSConnectReply(from: socket)
    }

    private func pump(local: Int32, upstream: Int32) {
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            self.copy(from: local, to: upstream)
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            self.copy(from: upstream, to: local)
            group.leave()
        }
        group.wait()
    }

    private func copy(from source: Int32, to destination: Int32) {
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = Darwin.recv(source, &buffer, buffer.count, 0)
            if count > 0 {
                do {
                    try sendAll(Data(buffer.prefix(count)), to: destination)
                } catch {
                    return
                }
                continue
            }
            return
        }
    }

    private func receiveExact(_ count: Int, from socket: Int32) throws -> Data {
        var output = Data()
        while output.count < count {
            output.append(try receive(maximum: count - output.count, from: socket))
        }
        return output
    }

    private func receive(maximum: Int, from socket: Int32) throws -> Data {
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

    private func sendAll(_ data: Data, to socket: Int32) throws {
        guard !data.isEmpty else { return }
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.bindMemory(to: UInt8.self).baseAddress else { return }
            var sent = 0
            while sent < data.count {
                let result = Darwin.send(socket, base.advanced(by: sent), data.count - sent, 0)
                if result > 0 {
                    sent += result
                } else if result == 0 || errno != EINTR {
                    throw GooseRelayError.invalidSOCKSRequest
                }
            }
        }
    }

    private func readSOCKSConnectReply(from socket: Int32) throws {
        let header = try receiveExact(4, from: socket)
        guard header.byte(at: 0) == 0x05, header.byte(at: 1) == 0x00 else {
            throw GooseRelayError.invalidSOCKSRequest
        }

        let remaining: Int
        switch header.byte(at: 3) {
        case 0x01:
            remaining = 6
        case 0x03:
            let length = Int(try receiveExact(1, from: socket).byte(at: 0))
            remaining = length + 2
        case 0x04:
            remaining = 18
        default:
            throw GooseRelayError.invalidSOCKSRequest
        }
        if remaining > 0 {
            _ = try receiveExact(remaining, from: socket)
        }
    }

    private static func ipv4Bytes(_ value: String) -> [UInt8]? {
        let parts = value.split(separator: ".")
        guard parts.count == 4 else { return nil }
        let bytes = parts.compactMap { UInt8(String($0)) }
        return bytes.count == 4 ? bytes : nil
    }
}
