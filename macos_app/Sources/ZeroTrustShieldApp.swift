import AppKit
import SwiftUI

struct ShieldFinding: Codable, Identifiable {
    var id: String { "\(technique)-\(malicious_code)" }
    let severity: String
    let technique: String
    let malicious_code: String
    let target_data: [String]?
    let exfil_channel: String?
    let explanation_vi: String?
}

struct ShieldReportBody: Codable {
    let findings: [ShieldFinding]?
}

struct ShieldScanItem: Codable, Identifiable {
    var id: String { scan_id }
    let scan_id: String
    let sha256: String
    let filename: String
    let source: String
    let verdict: String
    let risk_score: Int
    let status: String
    let report: ShieldReportBody?
}

struct ShieldQuarantineList: Codable {
    let items: [ShieldScanItem]
}

struct ShieldWatcherState: Codable {
    let enabled: Bool
    let watch_dirs: [String]?
}

struct ShieldCounts: Codable {
    let total_scans: Int
    let locked: Int
}

struct ShieldEngineInfo: Codable {
    let installed: Bool?
    let db_ready: Bool?
    let version: String?
}

struct ShieldEngines: Codable {
    let clamav: ShieldEngineInfo?
    let yara: ShieldEngineInfo?
}

struct ShieldStatus: Codable {
    let status: String
    let mode: String?
    let realtime_watcher: ShieldWatcherState?
    let engines: ShieldEngines?
    let counts: ShieldCounts?
}

@MainActor
final class ShieldViewModel: ObservableObject {
    @Published var daemonURL: String = "http://127.0.0.1:4175"
    @Published var status: ShieldStatus?
    @Published var items: [ShieldScanItem] = []
    @Published var selectedItem: ShieldScanItem?
    @Published var isScanning: Bool = false
    @Published var bannerMessage: String?

    var lockedCount: Int { status?.counts?.locked ?? 0 }
    var isConnected: Bool { status?.status == "ok" }

    func refresh() async {
        guard let stURL = URL(string: "\(daemonURL)/v1/shield/status"),
              let qURL = URL(string: "\(daemonURL)/v1/shield/quarantine?limit=30") else { return }
        if let (data, resp) = try? await URLSession.shared.data(from: stURL),
           (resp as? HTTPURLResponse)?.statusCode == 200,
           let decoded = try? JSONDecoder().decode(ShieldStatus.self, from: data) {
            status = decoded
        } else {
            status = nil
        }
        if let (data, resp) = try? await URLSession.shared.data(from: qURL),
           (resp as? HTTPURLResponse)?.statusCode == 200,
           let decoded = try? JSONDecoder().decode(ShieldQuarantineList.self, from: data) {
            items = decoded.items
        }
    }

    func toggleWatcher(enabled: Bool) async {
        guard let url = URL(string: "\(daemonURL)/v1/shield/watcher") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["enabled": enabled])
        _ = try? await URLSession.shared.data(for: req)
        await refresh()
    }

    func scanSelectedFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let fileURL = panel.url {
            Task { await scanPath(fileURL.path) }
        }
    }

    func scanPath(_ path: String) async {
        guard let url = URL(string: "\(daemonURL)/v1/shield/scan-path") else { return }
        isScanning = true
        defer { isScanning = false }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["path": path, "source": "macos_app_manual", "quarantine_move": false])
        if let (data, resp) = try? await URLSession.shared.data(for: req),
           (resp as? HTTPURLResponse)?.statusCode == 200,
           let item = try? JSONDecoder().decode(ShieldScanItem.self, from: data) {
            selectedItem = item
            bannerMessage = "\(item.filename): \(item.verdict) (\(item.risk_score)/100)"
            await refresh()
        } else {
            bannerMessage = "Không kết nối được Zero-Trust Shield Daemon (127.0.0.1:4175)."
        }
    }

    func deleteItem(_ id: String) async {
        guard let url = URL(string: "\(daemonURL)/v1/shield/quarantine/\(id)") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "DELETE"
        _ = try? await URLSession.shared.data(for: req)
        if selectedItem?.scan_id == id { selectedItem = nil }
        await refresh()
    }
}

struct ShieldMenuContent: View {
    @ObservedObject var vm: ShieldViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Image(systemName: vm.lockedCount > 0 ? "exclamationmark.shield.fill" : "checkmark.shield.fill")
                    .foregroundStyle(vm.lockedCount > 0 ? .red : .green)
                    .font(.title3)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Zero-Trust Shield")
                        .font(.headline)
                    Text(vm.isConnected ? "ClamAV + YARA + DocGuard · Active" : "Daemon Offline (:4175)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Refresh") { Task { await vm.refresh() } }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }

            Divider()

            HStack {
                Toggle("Bảo vệ Real-Time (Downloads/Desktop)", isOn: Binding(
                    get: { vm.status?.realtime_watcher?.enabled ?? false },
                    set: { val in Task { await vm.toggleWatcher(enabled: val) } }
                ))
                .toggleStyle(.switch)
                .font(.caption)
            }

            HStack(spacing: 8) {
                Button(vm.isScanning ? "Đang quét..." : "Quét tệp ngay...") {
                    vm.scanSelectedFile()
                }
                .buttonStyle(.borderedProminent)
                .disabled(vm.isScanning)

                Button("Mở AI Workroom") {
                    if let url = URL(string: "http://127.0.0.1:4173/") {
                        NSWorkspace.shared.open(url)
                    }
                }
                .buttonStyle(.bordered)
            }

            if let msg = vm.bannerMessage {
                Text(msg)
                    .font(.caption.monospaced())
                    .padding(6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.secondary.opacity(0.15), in: RoundedRectangle(cornerRadius: 6))
            }

            if let sel = vm.selectedItem, let findings = sel.report?.findings, !findings.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("⚠️ \(sel.filename) — \(sel.verdict) (\(sel.risk_score)/100)")
                        .font(.caption.bold())
                        .foregroundStyle(.red)
                    ForEach(findings.prefix(4)) { f in
                        Text("• \(f.technique) → \((f.target_data ?? []).joined(separator: ", "))")
                            .font(.caption2)
                            .lineLimit(2)
                    }
                }
                .padding(8)
                .background(Color.red.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            }

            Divider()

            Text("Lịch sử quét & Quarantine (\(vm.lockedCount) đang khoá)")
                .font(.caption.bold())
                .foregroundStyle(.secondary)

            ScrollView {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(vm.items.prefix(8)) { item in
                        HStack {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.filename)
                                    .font(.caption.bold())
                                    .lineLimit(1)
                                Text("\(item.verdict) (\(item.risk_score)) · \(item.status)")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(item.verdict == "CLEAN" ? .green : .red)
                            }
                            Spacer()
                            Button("Xem") { vm.selectedItem = item }
                                .controlSize(.mini)
                            if item.status == "locked" {
                                Button("Xoá") { Task { await vm.deleteItem(item.scan_id) } }
                                    .controlSize(.mini)
                                    .tint(.red)
                            }
                        }
                        .padding(6)
                        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                    }
                }
            }
            .frame(maxHeight: 190)

            Divider()

            HStack {
                Text("Mode: \((vm.status?.mode ?? "personal").uppercased())")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Thoát") { NSApplication.shared.terminate(nil) }
                    .controlSize(.small)
            }
        }
        .padding(14)
        .frame(width: 390)
        .task { await vm.refresh() }
    }
}

@main
struct ZeroTrustShieldApp: App {
    @StateObject private var vm = ShieldViewModel()

    var body: some Scene {
        MenuBarExtra {
            ShieldMenuContent(vm: vm)
        } label: {
            Image(systemName: vm.lockedCount > 0 ? "exclamationmark.shield.fill" : "checkmark.shield.fill")
        }
        .menuBarExtraStyle(.window)
    }
}
