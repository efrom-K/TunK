import Foundation
import Network

/// A VLESS profile for an authorized, certificate-verified TCP/TLS server.
/// This type only imports a profile; it does not create a VPN connection.
public struct VLESSProfile: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    public enum ImportError: String, Error, LocalizedError, Sendable {
        case malformed = "Invalid VLESS link."
        case credentials = "A single valid UUID is required."
        case address = "A valid server host and port are required."
        case repeatedOption = "The link contains a repeated option."
        case unsupported = "Only standard VLESS over TCP with verified TLS is supported."
        case unsupportedSecurity = "Unsupported security mode. Only standard certificate-verified TLS is supported."
        public var errorDescription: String? { rawValue }
    }

    public let server: String
    public let port: UInt16
    public let credential: UUID
    public let tlsServerName: String
    public let name: String?
    public let alpn: [String]

    public var description: String { "VLESSProfile(verified TLS; profile details redacted)" }
    public var debugDescription: String { description }

    public init(link: String) throws {
        let trimmed = link.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= 8192,
              trimmed.rangeOfCharacter(from: .whitespacesAndNewlines.union(.controlCharacters)) == nil,
              !trimmed.contains("\\"),
              trimmed.range(of: "%(?![0-9a-fA-F]{2})", options: .regularExpression) == nil,
              let parts = URLComponents(string: trimmed), parts.scheme?.lowercased() == "vless",
              parts.path.isEmpty || parts.path == "/" else {
            throw ImportError.malformed
        }
        // URLComponents can normalize a trailing colon into an absent port.
        guard let separator = trimmed.range(of: "://") else { throw ImportError.malformed }
        let authority = trimmed[separator.upperBound...].prefix { !"/?#".contains($0) }
        let authorityParts = authority.split(separator: "@", omittingEmptySubsequences: false)
        guard authorityParts.count == 2, !authorityParts[1].hasSuffix(":") else {
            throw ImportError.address
        }
        guard !authorityParts[0].contains(":"), parts.password == nil,
              let user = parts.user, parts.percentEncodedUser == user,
              let uuid = UUID(uuidString: user) else {
            throw ImportError.credentials
        }
        guard let host = parts.host,
              let port = UInt16(exactly: parts.port ?? 443), port > 0 else {
            throw ImportError.address
        }

        let address: String = host.hasPrefix("[") && host.hasSuffix("]")
            ? String(host.dropFirst().dropLast()) : host
        guard Self.validHost(address) else { throw ImportError.address }

        var options: [String: String] = [:]
        let accepted: Set<String> = ["security", "type", "encryption", "sni", "alpn",
                                     "flow", "headerType", "allowInsecure"]
        for item in parts.queryItems ?? [] {
            guard options[item.name] == nil else { throw ImportError.repeatedOption }
            guard !item.name.isEmpty, let value = item.value else { throw ImportError.malformed }
            options[item.name] = value
        }
        guard options["security"] == "tls" else { throw ImportError.unsupportedSecurity }
        guard options.keys.allSatisfy({ accepted.contains($0) }),
              ["tcp", "raw"].contains(options["type"] ?? "tcp"),
              (options["encryption"] ?? "none") == "none",
              (options["flow"] ?? "").isEmpty,
              (options["headerType"] ?? "none") == "none",
              ["false", "0"].contains(options["allowInsecure"] ?? "false") else {
            throw ImportError.unsupported
        }
        let protocols = options["alpn"]?.split(separator: ",", omittingEmptySubsequences: false)
            .map(String.init) ?? []
        guard protocols.allSatisfy({ ["h2", "http/1.1"].contains($0) }) else {
            throw ImportError.unsupported
        }
        let serverName = options["sni"] ?? address
        guard Self.validHost(serverName), serverName.lowercased() != "frommitm" else { throw ImportError.address }

        self.server = address
        self.port = port
        self.credential = uuid
        self.tlsServerName = serverName
        self.alpn = protocols
        self.name = parts.fragment?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
    }

    private static func validHost(_ value: String) -> Bool {
        if IPv4Address(value) != nil || IPv6Address(value) != nil { return true }
        guard !value.isEmpty, value.utf8.count <= 253 else { return false }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        return labels.allSatisfy { part in
            !part.isEmpty && part.utf8.count <= 63 && part.first != "-" && part.last != "-" &&
            part.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) ||
                (97...122).contains($0) || $0 == 45 }
        }
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
