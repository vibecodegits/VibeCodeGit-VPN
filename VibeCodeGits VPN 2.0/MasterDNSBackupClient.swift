import Darwin
import Foundation
import MasterDNS

struct MasterDNSBackupResult: Equatable {
    let ok: Bool
    let detail: String
    let latencyMS: Int?
    let localSOCKSPort: UInt16?
}

actor MasterDNSBackupClient {
    static let shared = MasterDNSBackupClient()
    private static let backupDomain = "m.example.com"
    private static let backupKey = "CHANGE_ME_MASTERDNS_KEY"
    private static let backupResolvers = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "76.76.2.0"]

    private struct RunningConfig: Equatable {
        let domain: String
        let key: String
        let resolvers: [String]
        let strategy: Int
    }

    private struct RunningClient {
        let config: RunningConfig
        let port: UInt16
    }

    private struct NativeStartResult: Decodable {
        let code: Int
        let error: String?
        let listenPort: Int?
    }

    private var running: RunningClient?

    func check() async -> MasterDNSBackupResult {
        let startedAt = Date()
        let config = Self.defaultConfig

        do {
            let port = try startIfNeeded(config: config)
            do {
                let firstLine = try AppSOCKSHTTPProbe.fetch(port: port)
                return MasterDNSBackupResult(
                    ok: true,
                    detail: "\(firstLine) through MasterDNS.",
                    latencyMS: elapsedMS(from: startedAt),
                    localSOCKSPort: port
                )
            } catch {
                stop()
                throw error
            }
        } catch {
            stop()
            return MasterDNSBackupResult(
                ok: false,
                detail: error.localizedDescription,
                latencyMS: elapsedMS(from: startedAt),
                localSOCKSPort: nil
            )
        }
    }

    func prepareTunnelSOCKSPort() async throws -> UInt16 {
        try startIfNeeded(config: Self.defaultConfig)
    }

    func stop() {
        MasterDNSStop()
        running = nil
    }

    private func startIfNeeded(config: RunningConfig) throws -> UInt16 {
        if let running, running.config == config {
            return running.port
        }

        stop()
        guard !config.domain.isEmpty, !config.key.isEmpty, !config.resolvers.isEmpty else {
            throw MasterDNSBackupError.missingConfiguration
        }

        let directory = try backupDirectory()
        let listenPort = try availablePort(in: UInt16(19600)...UInt16(19680))
        let configURL = directory.appendingPathComponent("backup_masterdns.toml")
        let resolversURL = directory.appendingPathComponent("backup_resolvers.txt")
        let logURL = directory.appendingPathComponent("backup_masterdns.log")

        try config.resolvers.joined(separator: "\n").appending("\n").write(to: resolversURL, atomically: true, encoding: .utf8)
        try masterDNSConfig(config: config, listenPort: listenPort).write(to: configURL, atomically: true, encoding: .utf8)

        let result = try withMutableCStrings(configURL.path, resolversURL.path, logURL.path) { configPath, resolversPath, logPath in
            guard let pointer = MasterDNSStart(configPath, resolversPath, logPath) else {
                throw MasterDNSBackupError.badStartResult
            }
            defer { MasterDNSFree(pointer) }
            guard let json = String(validatingUTF8: pointer),
                  let data = json.data(using: .utf8)
            else {
                throw MasterDNSBackupError.badStartResult
            }
            return try JSONDecoder().decode(NativeStartResult.self, from: data)
        }

        guard result.code == 0 else {
            throw MasterDNSBackupError.startFailed(result.error ?? "MasterDNS returned code \(result.code)")
        }
        guard let port = result.listenPort, port > 0, port <= Int(UInt16.max) else {
            throw MasterDNSBackupError.badStartResult
        }

        running = RunningClient(config: config, port: UInt16(port))
        return UInt16(port)
    }

    private static var defaultConfig: RunningConfig {
        RunningConfig(
            domain: backupDomain,
            key: backupKey,
            resolvers: backupResolvers,
            strategy: 3
        )
    }

    private func backupDirectory() throws -> URL {
        let base = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let directory = base.appendingPathComponent("masterdns-backup", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    private func masterDNSConfig(config: RunningConfig, listenPort: UInt16) -> String {
        let domain = tomlString(config.domain)
        let key = tomlString(config.key)
        let strategy = max(1, min(config.strategy, 8))
        return """
        PROTOCOL_TYPE = "SOCKS5"
        DOMAINS = [\(domain)]
        DATA_ENCRYPTION_METHOD = 1
        ENCRYPTION_KEY = \(key)
        LISTEN_IP = "127.0.0.1"
        LISTEN_PORT = \(listenPort)
        SOCKS5_AUTH = false
        LOCAL_DNS_ENABLED = false
        RESOLVER_BALANCING_STRATEGY = \(strategy)
        PACKET_DUPLICATION_COUNT = 3
        SETUP_PACKET_DUPLICATION_COUNT = 4
        RECHECK_INACTIVE_SERVERS_ENABLED = true
        AUTO_DISABLE_TIMEOUT_SERVERS = true
        BASE_ENCODE_DATA = false
        UPLOAD_COMPRESSION_TYPE = 0
        DOWNLOAD_COMPRESSION_TYPE = 0
        COMPRESSION_MIN_SIZE = 120
        MIN_UPLOAD_MTU = 38
        MIN_DOWNLOAD_MTU = 200
        MAX_UPLOAD_MTU = 150
        MAX_DOWNLOAD_MTU = 4000
        MTU_TEST_RETRIES = 2
        MTU_TEST_TIMEOUT = 2.0
        MTU_TEST_PARALLELISM = 5
        RX_TX_WORKERS = 1
        TUNNEL_PROCESS_WORKERS = 2
        RX_CHANNEL_SIZE = 512
        LOG_LEVEL = "INFO"

        """
    }

    private func tomlString(_ value: String) -> String {
        let escaped = value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    private func elapsedMS(from date: Date) -> Int {
        Int(Date().timeIntervalSince(date) * 1_000)
    }

    private func availablePort(in range: ClosedRange<UInt16>) throws -> UInt16 {
        for port in range {
            let socket = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            guard socket >= 0 else { continue }
            defer { Darwin.close(socket) }

            var reuse: Int32 = 1
            _ = setsockopt(socket, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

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
            if bindResult == 0 {
                return port
            }
        }
        throw MasterDNSBackupError.noPort
    }

    private func withMutableCStrings<R>(
        _ first: String,
        _ second: String,
        _ third: String,
        body: (UnsafeMutablePointer<CChar>?, UnsafeMutablePointer<CChar>?, UnsafeMutablePointer<CChar>?) throws -> R
    ) rethrows -> R {
        let firstPointer = strdup(first)
        let secondPointer = strdup(second)
        let thirdPointer = strdup(third)
        defer {
            free(firstPointer)
            free(secondPointer)
            free(thirdPointer)
        }
        return try body(firstPointer, secondPointer, thirdPointer)
    }
}

private enum MasterDNSBackupError: Error, LocalizedError {
    case missingConfiguration
    case badStartResult
    case startFailed(String)
    case noPort
    case timeout(String)
    case closed(String)
    case invalidResponse(String)

    var errorDescription: String? {
        switch self {
        case .missingConfiguration:
            return "MasterDNS backup needs its domain, key, and resolver list."
        case .badStartResult:
            return "MasterDNS returned an unreadable start result."
        case .startFailed(let message):
            return "MasterDNS failed to start: \(message)"
        case .noPort:
            return "Could not reserve a local MasterDNS backup port."
        case .timeout(let step):
            return "\(step) timed out."
        case .closed(let step):
            return "\(step) closed before returning data."
        case .invalidResponse(let detail):
            return detail
        }
    }
}

private enum AppSOCKSHTTPProbe {
    nonisolated static func fetch(port: UInt16) throws -> String {
        let deadline = Date().addingTimeInterval(90)
        var lastError: Error?
        repeat {
            do {
                return try fetchOnce(port: port)
            } catch {
                lastError = error
                usleep(1_000_000)
            }
        } while Date() < deadline

        throw lastError ?? MasterDNSBackupError.timeout("HTTP response through MasterDNS")
    }

    nonisolated private static func fetchOnce(port: UInt16) throws -> String {
        let socket = try connect(port: port)
        defer { Darwin.close(socket) }

        try send(Data([0x05, 0x01, 0x00]), over: socket, step: "SOCKS method negotiation")
        let method = try receiveAtLeast(2, over: socket, step: "SOCKS method response")
        guard Array(method.prefix(2)) == [0x05, 0x00] else {
            throw MasterDNSBackupError.invalidResponse("SOCKS method response was not no-auth.")
        }

        let host = "www.cloudflare.com"
        let hostBytes = Data(host.utf8)
        guard hostBytes.count <= Int(UInt8.max) else {
            throw MasterDNSBackupError.invalidResponse("SOCKS target hostname is too long.")
        }

        var request = Data([0x05, 0x01, 0x00, 0x03, UInt8(hostBytes.count)])
        request.append(hostBytes)
        request.appendUInt16BE(80)
        try send(request, over: socket, step: "SOCKS connect request")
        try readSOCKSConnectReply(from: socket)

        let httpRequest = Data("GET /cdn-cgi/trace HTTP/1.1\r\nHost: \(host)\r\nConnection: close\r\n\r\n".utf8)
        try send(httpRequest, over: socket, step: "SOCKS HTTP request")
        let response = try receiveHTTPResponse(over: socket)
        let text = String(data: response, encoding: .utf8) ?? ""
        return text.split(separator: "\r\n", maxSplits: 1).first.map(String.init) ?? "HTTP response"
    }

    nonisolated private static func connect(port: UInt16) throws -> Int32 {
        let deadline = Date().addingTimeInterval(8)
        var lastError: Int32 = 0

        repeat {
            let socket = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            guard socket >= 0 else {
                throw posixError("Local MasterDNS socket", errno)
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
                    throw posixError("Local MasterDNS connection", lastError)
                }
            } catch {
                Darwin.close(socket)
                throw error
            }

            usleep(100_000)
        } while Date() < deadline

        if lastError != 0 {
            throw posixError("Local MasterDNS connection", lastError)
        }
        throw MasterDNSBackupError.timeout("Local MasterDNS connection")
    }

    nonisolated private static func configure(_ socket: Int32) throws {
        var noSIGPIPE: Int32 = 1
        _ = setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &noSIGPIPE, socklen_t(MemoryLayout<Int32>.size))

        var timeout = timeval(tv_sec: 18, tv_usec: 0)
        guard setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0 else {
            throw posixError("MasterDNS receive timeout setup", errno)
        }
        guard setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0 else {
            throw posixError("MasterDNS send timeout setup", errno)
        }
    }

    nonisolated private static func send(_ data: Data, over socket: Int32, step: String) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.bindMemory(to: UInt8.self).baseAddress else { return }
            var sent = 0
            while sent < data.count {
                let result = Darwin.send(socket, base.advanced(by: sent), data.count - sent, 0)
                if result > 0 {
                    sent += result
                } else if result == 0 {
                    throw MasterDNSBackupError.closed(step)
                } else if errno != EINTR {
                    throw posixError(step, errno)
                }
            }
        }
    }

    nonisolated private static func receiveAtLeast(_ count: Int, over socket: Int32, step: String) throws -> Data {
        var output = Data()
        while output.count < count {
            let chunk = try receive(maximum: max(1, count - output.count), over: socket, step: step)
            output.append(chunk)
        }
        return output
    }

    nonisolated private static func receive(maximum: Int, over socket: Int32, step: String) throws -> Data {
        var buffer = [UInt8](repeating: 0, count: maximum)
        while true {
            let result = Darwin.recv(socket, &buffer, maximum, 0)
            if result > 0 {
                return Data(buffer.prefix(result))
            }
            if result == 0 {
                throw MasterDNSBackupError.closed(step)
            }
            if errno == EINTR {
                continue
            }
            if errno == EAGAIN || errno == EWOULDBLOCK {
                throw MasterDNSBackupError.timeout(step)
            }
            throw posixError(step, errno)
        }
    }

    nonisolated private static func readSOCKSConnectReply(from socket: Int32) throws {
        let header = try receiveAtLeast(4, over: socket, step: "SOCKS connect response")
        guard header.byte(at: 0) == 0x05 else {
            throw MasterDNSBackupError.invalidResponse("SOCKS connect response had the wrong version.")
        }
        guard header.byte(at: 1) == 0x00 else {
            throw MasterDNSBackupError.invalidResponse("SOCKS connect failed with code \(header.byte(at: 1)).")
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
            throw MasterDNSBackupError.invalidResponse("SOCKS connect response had an unknown address type.")
        }

        if remaining > 0 {
            _ = try receiveAtLeast(remaining, over: socket, step: "SOCKS connect response address")
        }
    }

    nonisolated private static func receiveHTTPResponse(over socket: Int32) throws -> Data {
        let startedAt = Date()
        var response = Data()
        while Date().timeIntervalSince(startedAt) < 18 {
            let chunk = try receive(maximum: 64 * 1024, over: socket, step: "HTTP response through MasterDNS")
            response.append(chunk)
            if let text = String(data: response, encoding: .utf8), text.contains("HTTP/") {
                return response
            }
        }
        throw MasterDNSBackupError.timeout("HTTP response through MasterDNS")
    }

    nonisolated private static func posixError(_ step: String, _ code: Int32) -> MasterDNSBackupError {
        let message = String(cString: strerror(code))
        return .invalidResponse("\(step) failed: \(message).")
    }
}

private extension Data {
    nonisolated mutating func appendUInt16BE(_ value: UInt16) {
        append(UInt8((value >> 8) & 0xff))
        append(UInt8(value & 0xff))
    }

    nonisolated func byte(at offset: Int) -> UInt8 {
        guard indices.contains(offset) else { return 0 }
        return self[offset]
    }
}
