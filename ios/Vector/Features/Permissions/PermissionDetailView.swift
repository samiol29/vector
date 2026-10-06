import SwiftUI
import VectorKit

/// The decision surface. Deny sits on the left, Allow on the right and is never the default-focused control. Allow needs Face ID:
/// the approval key signs only after biometrics succeed, and a cancelled or failed Face ID sends nothing.
struct PermissionDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(AppStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    let permissionID: String

    @State private var permission: Permission?
    @State private var busy = false
    @State private var message: Message?
    @State private var confirming: DecisionKind?
    @State private var needsRekey = false

    struct Message: Identifiable { let id = UUID(); let text: String; let isError: Bool }

    var body: some View {
        ScrollView {
            if let p = permission ?? store.pending.first(where: { $0.id == permissionID }) {
                VStack(alignment: .leading, spacing: 16) {
                    header(p)
                    inputCard(p)
                    if p.state != .pending {
                        resolvedBanner(p)
                    } else {
                        actions(p)
                    }
                    if let m = message {
                        Text(m.text).font(.callout).foregroundStyle(m.isError ? .red : .green).padding().frame(
                            maxWidth: .infinity,
                            alignment: .leading
                        )
                        .background((m.isError ? Color.red : Color.green).opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
                        .accessibilityAddTraits(.updatesFrequently)
                    }
                    if needsRekey {
                        RekeyHint()
                    }
                }.padding()
            } else {
                ContentUnavailableView(
                    "Request gone",
                    systemImage: "clock.badge.xmark",
                    description: Text("It was answered, expired or released to the Mac's own prompt.")
                )
            }
        }
        .navigationTitle("Permission")
        .navigationBarTitleDisplayMode(.inline)
        .task { await load() }
        .confirmationDialog(
            "Allow with Face ID?",
            isPresented: Binding(get: { confirming != nil }, set: {
                if !$0 {
                    confirming = nil
                }
            }),
            titleVisibility: .visible,
            presenting: confirming
        ) { kind in
            Button(Self.allowLabel(kind)) { Task { await decide(kind) } }
            Button("Cancel", role: .cancel) {}
        } message: { _ in Text("Face ID will confirm that you are approving this exact request.") }
    }

    private func header(_ p: Permission) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(p.projectName ?? "Claude Code").font(.title2.bold())
            HStack(spacing: 8) {
                if let b = p.branch {
                    Label(b, systemImage: "arrow.triangle.branch")
                }
                if let t = p.sessionTitle {
                    Text(t).lineLimit(1)
                }
            }.font(.subheadline).foregroundStyle(.secondary)
            if let m = p.modeAtRequest {
                Text("Mode: \(m.rawValue)").font(.caption).foregroundStyle(.secondary)
            }
            if p.state == .pending {
                CountdownText(until: p.expiresAt.date)
            }
        }
    }

    private func inputCard(_ p: Permission) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(p.toolName).font(.headline)
            Text(InputFormat.render(p.inputSummary)).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            if !p.riskFlags.isEmpty {
                ForEach(p.riskFlags, id: \.self) { Label($0, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red).font(.callout) }
            }
        }
        .padding().background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 12))
    }

    private func resolvedBanner(_ p: Permission) -> some View {
        Label(Self.stateText(p), systemImage: "info.circle").font(.callout).padding().frame(maxWidth: .infinity, alignment: .leading)
            .background(.blue.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
    }

    private func actions(_ p: Permission) -> some View {
        VStack(spacing: 14) {
            HStack(spacing: 24) {
                Button { Task { await decide(.deny) } } label: { Label("Deny", systemImage: "hand.raised").frame(maxWidth: .infinity, minHeight: 44) }
                    .buttonStyle(.bordered).tint(.red).disabled(busy || !p.offered.contains(.deny))
                Button { confirming = .allowOnce } label: { Label("Allow once", systemImage: "faceid").frame(maxWidth: .infinity, minHeight: 44) }
                    .buttonStyle(.borderedProminent).disabled(busy || !p.offered.contains(.allowOnce) || !store.canApprove)
            }
            if p.offered.contains(.denyInterrupt) {
                Button { Task { await decide(.denyInterrupt) } } label: { Label("Deny and stop Claude", systemImage: "stop.circle").frame(
                    maxWidth: .infinity,
                    minHeight: 44
                ) }
                .buttonStyle(.bordered).tint(.red).disabled(busy)
            }
            if p.offered.contains(.allowSessionRule) {
                Button { confirming = .allowSessionRule } label: { Label("Allow for this session (rule)", systemImage: "faceid").frame(
                    maxWidth: .infinity,
                    minHeight: 44
                ) }
                .buttonStyle(.bordered).disabled(busy || !store.canApprove)
            }
            if p.offered.contains(.allowAcceptEdits) {
                Button { confirming = .allowAcceptEdits } label: { Label("Allow and accept edits", systemImage: "faceid").frame(
                    maxWidth: .infinity,
                    minHeight: 44
                ) }
                .buttonStyle(.bordered).disabled(busy || !store.canApprove)
            }
            if busy {
                ProgressView().accessibilityLabel("Sending decision")
            }
        }
    }

    private func load() async {
        guard let api = try? await model.auth.client() else { return }
        if let d: PermissionDetail = try? await api.call("GET", "/permissions/\(permissionID)") {
            permission = d.permission
        }
    }

    private func decide(_ kind: DecisionKind) async {
        guard let p = permission ?? store.pending.first(where: { $0.id == permissionID }) else { return }
        busy = true; message = nil
        defer { busy = false }
        do {
            switch try await model.decisions.decide(p, kind: kind) {
            case let .delivered(updated):
                permission = updated
                message = .init(
                    text: kind == .deny || kind == .denyInterrupt ? "Denied. Sent to Claude Code." :
                        "Approved. Sent to Claude Code. Claude may already have answered at the Mac.",
                    isError: false
                )
            case let .lostRace(cur):
                permission = cur ?? permission
                message = .init(text: "Too late: this request was already answered" + (cur.map { " (\(Self.stateText($0)))" } ?? "."), isError: true)
            case let .expired(cur):
                permission = cur ?? permission
                message = .init(text: "This request expired or was released to the Mac's own prompt.", isError: true)
            case .needsRekey:
                needsRekey = true
                message = .init(text: "The approval key on this iPhone is no longer accepted. Re-key it from Settings.", isError: true)
            case .clockSkew: message = .init(
                    text: "This iPhone's clock differs from your Mac's by more than two minutes. Turn on automatic date & time.",
                    isError: true
                )
            case .inputChanged: message = .init(text: "The request changed after you opened it. Review it again.", isError: true); await load()
            case let .rejected(m): message = .init(text: m, isError: true)
            }
        } catch SigningError.cancelled {
            message = .init(text: "Face ID was cancelled. Nothing was sent. The request is still waiting.", isError: true)
        } catch SigningError.biometryFailed {
            message = .init(text: "Face ID did not recognise you. Nothing was sent. Try again.", isError: true)
        } catch SigningError.biometryUnavailable {
            message = .init(text: "Face ID is unavailable (not enrolled, locked out, or no passcode). Approving needs it; Deny still works.", isError: true)
        } catch SigningError.keyInvalidated {
            needsRekey = true
            message = .init(text: "Face ID changed on this iPhone, so the approval key stopped working. Re-key it from Settings.", isError: true)
        } catch let e as APIError {
            message = .init(text: AppModel.describe(e) + " Nothing was decided; try again.", isError: true)
        } catch {
            message = .init(text: "Could not send the decision: \(error.localizedDescription)", isError: true)
        }
        await store.refreshNow()
    }

    static func allowLabel(_ k: DecisionKind) -> String {
        switch k {
        case .allowSessionRule: "Allow for this session"
        case .allowAcceptEdits: "Allow and accept edits"
        default: "Allow once"
        }
    }

    static func stateText(_ p: Permission) -> String {
        switch p.state {
        case .pending: "Waiting for your decision."
        case .delivered: p.decision.map { "Answered: \($0.kind.rawValue.replacingOccurrences(of: "_", with: " "))." } ?? "Answered."
        case .released: "Released to the Mac's own prompt" + (p.releaseReason.map { " (\($0.rawValue.replacingOccurrences(of: "_", with: " ")))." } ?? ".")
        case .abandoned: "Abandoned: the Claude session ended or the daemon restarted."
        case let .unrecognized(s): s
        }
    }
}

struct RekeyHint: View {
    var body: some View {
        Text("On your Mac run `vector rekey <device-id>` (the id is in `vector status`), then enter the code in Settings → Approval key.")
            .font(.footnote).foregroundStyle(.secondary)
    }
}
