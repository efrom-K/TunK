import Foundation

/// Offline-only summary: deliberately excludes the link, UUID and endpoint.
/// The result must never be treated as evidence of connectivity.
public struct ProfilePreview: Sendable, Equatable {
    public let message: String
    public let isValid: Bool

    public static let idle = Self(message: "No profile checked.", isValid: false)

    public static func check(_ input: String) -> Self {
        do {
            _ = try VLESSProfile(link: input)
            return Self(message: "Profile format accepted. No connection tested.", isValid: true)
        } catch let error as VLESSProfile.ImportError {
            return Self(message: error.rawValue, isValid: false)
        } catch {
            return Self(message: "Invalid profile.", isValid: false)
        }
    }
}
