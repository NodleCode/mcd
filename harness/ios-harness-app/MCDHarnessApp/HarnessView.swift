import MCD
import SwiftUI

struct HarnessView: View {
    @EnvironmentObject var model: HarnessModel
    @State private var configText = ""
    @State private var codeText = ""
    @State private var number = ""
    @State private var region = "US"
    @State private var confirmDelete = false
    @State private var confirmReroot = false
    @State private var confirmRevoke = false

    var optedIn: Bool {
        guard let e = model.state?.enrollment else { return false }
        if case .notOptedIn = e { return false }
        return true
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Status") {
                    if model.state?.testTimingActive == true {
                        Text("TEST TIMING: steps every 30 s (Debug build, reserved test number)").foregroundStyle(.red)
                    }
                    Text(model.status)
                    if let e = model.state?.enrollment { LabeledContent("Enrollment", value: "\(e)") }
                    ForEach(model.state?.attention ?? [], id: \.self) { a in
                        Text("Needs: \(a.rawValue)").foregroundStyle(.orange)
                    }
                }
                Section("Configuration") {
                    LabeledContent("Mode", value: model.mode)
                    if let a = model.walletAddress { LabeledContent("SIWE wallet", value: a).font(.caption.monospaced()) }
                    TextEditor(text: $configText).frame(minHeight: 80).font(.caption.monospaced())
                    Button("Fill production template") { configText = HarnessModel.productionTemplate() }
                    Button("Import configuration JSON") { Task { await model.importConfig(configText); configText = "" } }
                }
                if !optedIn {
                    Section("Opt in") {
                        TextField("Own number", text: $number).keyboardType(.phonePad)
                        TextField("Default region", text: $region)
                        Button("Opt in") { Task { await model.optIn(number: number, region: region) } }
                    }
                }
                Section("Discovery") {
                    Button("Import contacts") { Task { await model.importContacts(region: region) } }
                    Button("Run today's round") { Task { await model.runRound() } }
                    Button(model.roundLoopRunning ? "Stop the 30 s round loop" : "Test timing: run a round every 30 s") {
                        model.toggleRoundLoop()
                    }
                    LabeledContent("Pending evaluation", value: "\(model.state?.discovery.pending ?? 0)")
                    LabeledContent("Quota left today",
                                   value: model.state?.discovery.quotaRemainingToday.map(String.init) ?? "unknown")
                    LabeledContent("Tokens", value: "\(model.state?.discovery.tokensRemaining ?? 0)")
                    LabeledContent("On Nodle", value: "\(model.count { if case .onNodle = $0 { true } else { false } })")
                    LabeledContent("Not on Nodle", value: "\(model.count { $0 == .notOnNodle })")
                    LabeledContent("Unavailable", value: "\(model.count { $0 == .unavailable })")
                    if model.state?.discovery.phoneMetadataMismatch == true { Text("Phone metadata mismatch (reported)") }
                }
                Section("Introductions") {
                    LabeledContent("Introducing", value: "\(model.count { if case .introducing = $0 { true } else { false } })")
                    LabeledContent("Connected", value: "\(model.count { if case .connected = $0 { true } else { false } })")
                    LabeledContent("Left the store", value: "\(model.count { if case .connected(_, true) = $0 { true } else { false } })")
                    LabeledContent("No answer", value: "\(model.count { $0 == .noAnswer })")
                    LabeledContent("Failed opens", value: "\(model.signals.failedOpens)")
                    LabeledContent("View mismatches", value: "\(model.signals.viewMismatches)")
                    if let r = model.lastRound {
                        Text("Last round: \(r.steps) steps, \(r.left) left, \(r.deferredForTokens) waiting for tokens").font(.caption)
                    }
                }
                Section("Settings") {
                    Picker("Storage protection", selection: Binding(
                        get: { model.state?.storageProtection ?? .background },
                        set: { p in Task { await model.setProtection(p) } })) {
                        Text("Background discovery").tag(StorageProtection.background)
                        Text("Sealed while locked").tag(StorageProtection.locked)
                    }
                }
                Section("Recovery") {
                    if model.state?.attention.contains(.confirmReroot) == true {
                        Button("Take this number over (re-root)", role: .destructive) { confirmReroot = true }
                    }
                    Button("Verify phone again") { Task { await model.verifyPhoneAgain() } }
                    Button("Evict other wallets for this number", role: .destructive) { confirmRevoke = true }
                    Button("Reset local data", role: .destructive) { Task { await model.reset() } }
                }
                if optedIn {
                    Section("Leave") {
                        Button("Delete my data", role: .destructive) { confirmDelete = true }
                    }
                }
                Section("Device self-test") {
                    Button("Run Keychain, Secure Enclave and sealed storage checks") { Task { await model.runSelfTest() } }
                    ForEach(model.selfTest, id: \.self) { Text($0).font(.caption) }
                }
            }
            .disabled(model.busy)
            .navigationTitle("MCD Harness")
            .confirmationDialog("Delete your discovery data?", isPresented: $confirmDelete, titleVisibility: .visible) {
                Button("Delete", role: .destructive) { Task { await model.deleteMyData() } }
            } message: {
                Text("Your deposits are withdrawn, the directory drops your enrollment, and the next build leaves your "
                     + "number out. This takes a fresh phone sign-in, and trust-relay allows one deletion a day.")
            }
            .confirmationDialog("Take this number over?", isPresented: $confirmReroot, titleVisibility: .visible) {
                Button("Re-root", role: .destructive) { Task { await model.confirmReroot() } }
            } message: {
                Text("Another install enrolled this number. Re-rooting stops discovery there. One a day per number.")
            }
            .confirmationDialog("Evict other wallets?", isPresented: $confirmRevoke, titleVisibility: .visible) {
                Button("Evict", role: .destructive) { Task { await model.revokeOtherDevices() } }
            } message: {
                Text("Every other wallet verified with this number loses its verification.")
            }
        }
        // On the stack, outside the disabled form: a sheet inherits its presenter's environment, and
        // the code is entered while an action holds the form disabled.
        .sheet(isPresented: Binding(get: { model.awaitingCode }, set: { if !$0 { model.cancelCode() } })) {
            NavigationStack {
                Form {
                    Text("Enter the SMS code Firebase sent to your number.")
                    TextField("Code", text: $codeText).keyboardType(.numberPad).textContentType(.oneTimeCode)
                    Button("Verify") { model.submitCode(codeText); codeText = "" }
                    Button("Cancel", role: .cancel) { model.cancelCode(); codeText = "" }
                }
                .navigationTitle("Phone sign-in")
            }
        }
    }
}
