import SwiftUI
import TunKProfiles

/// Local import preview only. Does not launch a process or configure a VPN.
public struct ProfileReviewView: View {
    @StateObject private var model = ReviewModel()

    public init() {}

    public var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            Label("TunK", systemImage: "lock.shield")
                .font(.largeTitle.bold())
            Text("Profile review")
                .font(.title2.weight(.semibold))
            Text("Check a profile locally before using it. This preview does not connect to a server or change network settings.")
                .foregroundStyle(.secondary)
            SecureField("Paste your profile", text: $model.input)
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
                .accessibilityLabel("Private profile link")
            HStack {
                Button("Check format") {
                    model.check()
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                Button("Clear") {
                    model.clear()
                }
                .buttonStyle(.bordered)
            }
            Label(model.preview.message, systemImage: model.preview.isValid ? "checkmark.circle" : "info.circle")
                .foregroundStyle(model.preview.isValid ? Color.green : Color.secondary)
                .accessibilityElement(children: .combine)
            Spacer(minLength: 0)
        }
        .padding(24)
    }
}

@MainActor
private final class ReviewModel: ObservableObject {
    @Published var input = "" {
        didSet { if !input.isEmpty { preview = .idle } }
    }
    @Published private(set) var preview = ProfilePreview.idle

    func check() {
        preview = .check(input)
        input = ""
    }

    func clear() {
        input = ""
        preview = .idle
    }
}
