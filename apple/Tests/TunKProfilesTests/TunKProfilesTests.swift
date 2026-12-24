import Testing
@testable import TunKProfiles

struct TunKProfilesTests {
    let user = "11111111-2222-4333-8444-555555555555"

    @Test func testStandardTLSAndDisplayName() throws {
        let profile = try VLESSProfile(link: "vless://\(user)@vpn.example:443?security=tls&type=tcp&encryption=none#Test%20profile")
        #expect(profile.server == "vpn.example")
        #expect(profile.port == 443)
        #expect(profile.name == "Test profile")
        #expect(profile.tlsServerName == "vpn.example")
        #expect(profile.credential.uuidString.lowercased() == user)
    }

    @Test func testDefaultsAndExplicitSafeOptions() throws {
        let profile = try VLESSProfile(link: "vless://\(user)@vpn.example?security=tls&type=raw&flow=&headerType=none&allowInsecure=0&alpn=h2,http/1.1")
        #expect(profile.port == 443)
        #expect(profile.alpn == ["h2", "http/1.1"])
    }

    @Test func testIPv6WithServerName() throws {
        let profile = try VLESSProfile(link: "vless://\(user)@[2001:db8::1]:443?security=tls&sni=vpn.example")
        #expect(profile.server == "2001:db8::1")
        #expect(profile.tlsServerName == "vpn.example")
    }

    @Test func testRejectsUnsupportedOptionsWithoutDowngrade() {
        for options in ["security=none", "security=tls&type=ws", "security=tls&allowInsecure=1",
                        "security=tls&security=none", "security=tls&type=", "security=tls&encryption=unknown"] {
            #expect(throws: VLESSProfile.ImportError.self) { _ = try VLESSProfile(link: "vless://\(user)@vpn.example:443?\(options)") }
        }
    }

    @Test func testRejectsInvalidCredentialsHostAndPort() {
        for link in [
            "vless://not-a-uuid@vpn.example:443?security=tls",
            "vless://\(user):password@vpn.example:443?security=tls",
            "vless://\(user)@vpn.example:?security=tls",
            "vless://\(user):@vpn.example?security=tls",
            "vless://%31\(user.dropFirst())@vpn.example?security=tls",
            "vless://\(user)@vpn.example:0?security=tls",
            "vless://\(user)@vpn.example:65536?security=tls",
            "vless://\(user)@-invalid.example:443?security=tls",
        ] {
            #expect(throws: VLESSProfile.ImportError.self) { _ = try VLESSProfile(link: link) }
        }
    }

    @Test func testDescriptionsDoNotRevealProfiles() throws {
        let profile = try VLESSProfile(link: "vless://\(user)@private.example:443?security=tls#private-label")
        for text in [String(describing: profile), String(reflecting: profile)] {
            #expect(!text.contains(user))
            #expect(!text.contains("private.example"))
            #expect(!text.contains("private-label"))
        }
    }
}

struct ProfilePreviewTests {
    @Test func testValidPreviewIsNotConnectivityClaim() {
        let uuid = "11111111-2222-4333-8444-555555555555"
        let preview = ProfilePreview.check("vless://\(uuid)@secret.example:443?security=tls#secret-name")
        #expect(preview.isValid)
        #expect(preview.message.contains("No connection tested"))
        #expect(!preview.message.contains(uuid))
        #expect(!preview.message.contains("secret"))
    }

    @Test func testInvalidPreviewNeverEchoesInput() {
        let preview = ProfilePreview.check("private-secret")
        #expect(!preview.isValid)
        #expect(!preview.message.contains("private-secret"))
    }

    @Test func testClearStateDoesNotClaimSuccess() {
        #expect(!ProfilePreview.idle.isValid)
        #expect(ProfilePreview.idle.message == "No profile checked.")
    }

    @Test func testUnsafeOptionsAreRejected() {
        let uuid = "11111111-2222-4333-8444-555555555555"
        let preview = ProfilePreview.check("vless://\(uuid)@example.invalid?security=tls&allowInsecure=true")
        #expect(!preview.isValid)
    }
}
