import Foundation
import RelayCore

enum RelayCoreBridgeError: Error, LocalizedError {
    case createFailed(String)
    case operationFailed(String)

    var errorDescription: String? {
        switch self {
        case .createFailed(let message):
            return "Relay core failed to start: \(message)"
        case .operationFailed(let message):
            return message
        }
    }
}

final class RelayCoreBridge {
    private var handle: UnsafeMutablePointer<RelayCore>?

    init(profile: RelayProfile) throws {
        var error = RelayBuffer(ptr: nil, len: 0)
        let created = profile.jsonString.withCString { ptr in
            relay_core_new(ptr, &error)
        }
        guard let created else {
            let message = RelayCoreBridge.string(from: error)
            throw RelayCoreBridgeError.createFailed(message)
        }
        handle = created
    }

    deinit {
        if let handle {
            relay_core_free(handle)
        }
    }

    func sealPacket(_ packet: Data) throws -> Data {
        try withHandle { handle in
            packet.withUnsafeBytes { rawBuffer in
                let ptr = rawBuffer.bindMemory(to: UInt8.self).baseAddress
                let buffer = relay_core_seal_packet(handle, ptr, UInt(packet.count))
                return RelayCoreBridge.data(from: buffer)
            }
        }
    }

    func openPacket(_ envelope: Data) throws -> Data {
        try withHandle { handle in
            envelope.withUnsafeBytes { rawBuffer in
                let ptr = rawBuffer.bindMemory(to: UInt8.self).baseAddress
                let buffer = relay_core_open_packet(handle, ptr, UInt(envelope.count))
                return RelayCoreBridge.data(from: buffer)
            }
        }
    }

    func statsJSON() -> String {
        guard let handle else { return "{}" }
        let buffer = relay_core_stats_json(handle)
        return Self.string(from: buffer)
    }

    private func withHandle<T>(_ body: (UnsafeMutablePointer<RelayCore>) throws -> T) throws -> T {
        guard let handle else {
            throw RelayCoreBridgeError.operationFailed("Relay core is not running")
        }
        return try body(handle)
    }

    private static func data(from buffer: RelayBuffer) -> Data {
        guard let ptr = buffer.ptr, buffer.len > 0 else { return Data() }
        let data = Data(bytes: ptr, count: Int(buffer.len))
        relay_core_buffer_free(buffer)
        return data
    }

    private static func string(from buffer: RelayBuffer) -> String {
        let data = data(from: buffer)
        return String(data: data, encoding: .utf8) ?? "unknown error"
    }
}
