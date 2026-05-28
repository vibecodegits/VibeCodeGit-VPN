import Foundation

struct RelayTransport {
    let profile: RelayProfile
    let session: URLSession

    init(profile: RelayProfile) {
        self.profile = profile
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 30
        configuration.timeoutIntervalForResource = 35
        self.session = URLSession(configuration: configuration)
    }

    func sendSealedPacket(_ sealedPacket: Data) async throws -> Data? {
        guard let url = URL(string: profile.transportURL) else {
            throw URLError(.badURL)
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "content-type")
        request.httpBody = try JSONSerialization.data(withJSONObject: [
            "k": profile.relayAuth,
            "p": String(data: sealedPacket, encoding: .utf8) ?? ""
        ])

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw URLError(.badServerResponse)
        }
        guard (200..<300).contains(http.statusCode) else {
            throw URLError(.badServerResponse)
        }

        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let packet = object["p"] as? String
        else {
            return nil
        }
        return packet.data(using: .utf8)
    }
}
