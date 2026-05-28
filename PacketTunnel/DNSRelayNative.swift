import Darwin
import Foundation
import NetworkExtension

enum DNSRelayError: Error, LocalizedError {
    case missingCredential(String)
    case missingResolver
    case startFailed(String)
    case badStartResult
    case unsupportedCore(String)

    var errorDescription: String? {
        switch self {
        case .missingCredential(let title):
            "\(title) needs its credential before connecting."
        case .missingResolver:
            "DNS tunnel needs at least one resolver."
        case .startFailed(let message):
            "DNS core failed to start: \(message)"
        case .badStartResult:
            "DNS core returned an unreadable start result."
        case .unsupportedCore(let message):
            message
        }
    }
}

final class DNSRelayTunnel {
    private let packetFlow: NEPacketTunnelFlow
    private var packetTunnel: DirectGoosePacketTunnel?
    private var socksBridge: DNSSOCKSBridgeServer?
    private var fakeDNS: FakeDNSMapper?

    init(packetFlow: NEPacketTunnelFlow) {
        self.packetFlow = packetFlow
    }

    func start(profile: ProviderProfile, dataDir: URL) async throws {
        ProviderEventLog.write("DNSRelayTunnel start protocol=\(profile.dnsProtocol.rawValue)")
        let upstreamPort: UInt16
        switch profile.dnsProtocol {
        case .moavXDNS:
            throw DNSRelayError.unsupportedCore("MoaV XDNS is handled by the Xray DNS path, not DNSRelayTunnel.")
        case .masterDNS:
            guard profile.dnsExternalSOCKSPort > 0,
                  let port = UInt16(exactly: profile.dnsExternalSOCKSPort)
            else {
                throw DNSRelayError.missingCredential("MasterDNS local SOCKS port")
            }
            upstreamPort = port
            ProviderEventLog.write("DNSRelayTunnel using app MasterDNS SOCKS port=\(upstreamPort)")
        case .dnstt:
            throw DNSRelayError.unsupportedCore("DNSTT is visible in the DNS tab but is not linked into this iOS build yet.")
        case .slipstream:
            throw DNSRelayError.unsupportedCore("Slipstream is separated from the other DNS transports, but its native iOS core is not linked in this build. The upstream picoquic build currently links macOS OpenSSL instead of an iOS-safe TLS backend.")
        }

        let fakeDNS = FakeDNSMapper()
        let socksBridge = DNSSOCKSBridgeServer(
            upstreamSOCKSPort: upstreamPort,
            fakeDNS: fakeDNS,
            label: profile.dnsProtocol.rawValue
        )
        let bridgePort = try socksBridge.start()
        let packetTunnel = DirectGoosePacketTunnel(packetFlow: packetFlow, fakeDNS: fakeDNS)

        self.fakeDNS = fakeDNS
        self.socksBridge = socksBridge
        self.packetTunnel = packetTunnel

        do {
            try packetTunnel.start(socksPort: bridgePort)
            ProviderEventLog.write("DNSRelayTunnel started protocol=\(profile.dnsProtocol.rawValue) upstream=\(upstreamPort) bridge=\(bridgePort)")
        } catch {
            await stop()
            throw error
        }
    }

    func stop() async {
        ProviderEventLog.write("DNSRelayTunnel stop")
        packetTunnel?.stop()
        packetTunnel = nil
        socksBridge?.stop()
        socksBridge = nil
        fakeDNS = nil
    }

    func metrics() -> ProviderTunnelMetrics {
        var metrics = ProviderTunnelMetrics()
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

private final class DNSSOCKSBridgeServer {
    private let upstreamSOCKSPort: UInt16
    private let fakeDNS: FakeDNSMapper
    private let label: String
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var listenSocket: Int32 = -1
    private var clients: [UUID: DNSSOCKSBridgeClient] = [:]

    init(upstreamSOCKSPort: UInt16, fakeDNS: FakeDNSMapper, label: String) {
        self.upstreamSOCKSPort = upstreamSOCKSPort
        self.fakeDNS = fakeDNS
        self.label = label
        self.queue = DispatchQueue(label: "vcg.dns.socks.listener.\(label)")
    }

    func start() throws -> UInt16 {
        for port in UInt16(19300)...UInt16(19380) {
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
                ProviderEventLog.write("DNSSOCKSBridge[\(label)] listening on 127.0.0.1:\(port) -> 127.0.0.1:\(upstreamSOCKSPort)")
                return port
            } catch {
                Darwin.close(socket)
                continue
            }
        }
        throw GooseRelayError.noSOCKSPort
    }

    func stop() {
        ProviderEventLog.write("DNSSOCKSBridge[\(label)] stop")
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
        let client = DNSSOCKSBridgeClient(
            id: id,
            localSocket: clientSocket,
            upstreamSOCKSPort: upstreamSOCKSPort,
            fakeDNS: fakeDNS,
            label: label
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

private final class DNSSOCKSBridgeClient {
    private let id: UUID
    private let localSocket: Int32
    private let upstreamSOCKSPort: UInt16
    private let fakeDNS: FakeDNSMapper
    private let label: String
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
        label: String,
        onClose: @escaping (UUID) -> Void
    ) {
        self.id = id
        self.localSocket = localSocket
        self.upstreamSOCKSPort = upstreamSOCKSPort
        self.fakeDNS = fakeDNS
        self.label = label
        self.onClose = onClose
        self.queue = DispatchQueue(label: "vcg.dns.socks.client.\(label).\(id.uuidString)")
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

        ProviderEventLog.write("DNSSOCKSBridge[\(label)] \(id.shortLogID) close target=\(target)")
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
            ProviderEventLog.write("DNSSOCKSBridge[\(label)] \(id.shortLogID) error target=\(target): \(String(describing: error))")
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
            ProviderEventLog.write("DNSSOCKSBridge[\(label)] \(id.shortLogID) FakeDNS \(host) -> \(mappedHost)")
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
            let chunk = try receive(maximum: count - output.count, from: socket)
            guard !chunk.isEmpty else {
                throw GooseRelayError.invalidSOCKSRequest
            }
            output.append(chunk)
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

private func resolverLines(from text: String) -> [String] {
    text.split(whereSeparator: { $0.isNewline || $0 == "," || $0 == " " || $0 == "\t" })
        .map(String.init)
        .filter { !$0.isEmpty }
}

private func resolverWithPort(_ resolver: String) -> String {
    let trimmed = resolver.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return "1.1.1.1:53" }
    if trimmed.hasPrefix("[") {
        return trimmed.contains("]:") ? trimmed : "\(trimmed):53"
    }
    if trimmed.filter({ $0 == ":" }).count == 1 {
        return trimmed
    }
    if trimmed.contains(":") {
        return "[\(trimmed)]:53"
    }
    return "\(trimmed):53"
}

private func availablePort(in range: ClosedRange<UInt16>) throws -> UInt16 {
    for port in range {
        let socket = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard socket >= 0 else { continue }
        var reuse: Int32 = 1
        _ = setsockopt(socket, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                Darwin.bind(socket, sockaddrPointer, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        Darwin.close(socket)
        if result == 0 {
            return port
        }
    }
    throw GooseRelayError.noSOCKSPort
}

private func tomlString(_ value: String) -> String {
    let escaped = value
        .replacingOccurrences(of: "\\", with: "\\\\")
        .replacingOccurrences(of: "\"", with: "\\\"")
    return "\"\(escaped)\""
}

private func withCString<R>(_ values: String..., body: ([UnsafeMutablePointer<CChar>?]) throws -> R) rethrows -> R {
    let pointers = values.map { strdup($0) }
    defer { pointers.forEach { free($0) } }
    return try body(pointers)
}

private func withCString<R>(
    _ first: String,
    _ second: String,
    _ third: String,
    body: (UnsafeMutablePointer<CChar>?, UnsafeMutablePointer<CChar>?, UnsafeMutablePointer<CChar>?) throws -> R
) rethrows -> R {
    try withCString(first, second, third) { pointers in
        try body(pointers[0], pointers[1], pointers[2])
    }
}

private func withCString<R>(
    _ first: String,
    _ second: String,
    _ third: String,
    _ fourth: String,
    _ fifth: String,
    _ sixth: String,
    body: (
        UnsafeMutablePointer<CChar>?,
        UnsafeMutablePointer<CChar>?,
        UnsafeMutablePointer<CChar>?,
        UnsafeMutablePointer<CChar>?,
        UnsafeMutablePointer<CChar>?,
        UnsafeMutablePointer<CChar>?
    ) throws -> R
) rethrows -> R {
    try withCString(first, second, third, fourth, fifth, sixth) { pointers in
        try body(pointers[0], pointers[1], pointers[2], pointers[3], pointers[4], pointers[5])
    }
}
