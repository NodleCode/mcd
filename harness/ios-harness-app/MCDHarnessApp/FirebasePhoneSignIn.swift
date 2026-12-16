import FirebaseAuth
import FirebaseCore
import Foundation
import MCD

/// Firebase phone sign-in as the facade's `PhoneVerifier`. trust-relay takes each ID token for one
/// operation, within 300 s of its sign-in: while the last sign-in is that fresh, a forced token
/// refresh answers without another SMS, so onboarding normally needs one code.
final class FirebasePhoneSignIn: PhoneVerifier, @unchecked Sendable {
    let phoneNumber: @Sendable () async -> String?
    let askForCode: @Sendable () async throws -> String
    private let lock = NSLock()
    private var lastSignIn: Date?

    init(phoneNumber: @escaping @Sendable () async -> String?, askForCode: @escaping @Sendable () async throws -> String) {
        self.phoneNumber = phoneNumber
        self.askForCode = askForCode
    }

    /// Configures Firebase if the app bundles a GoogleService-Info.plist. Without it, live mode is off.
    static func configure() -> Bool {
        guard Bundle.main.path(forResource: "GoogleService-Info", ofType: "plist") != nil else { return false }
        if FirebaseApp.app() == nil { FirebaseApp.configure() }
        #if DEBUG
        // Firebase test numbers only: skips APNs and reCAPTCHA app verification. A real number
        // still needs them (runbook).
        if ProcessInfo.processInfo.environment["MCD_FIREBASE_TEST_NUMBERS"] == "1" {
            Auth.auth().settings?.isAppVerificationDisabledForTesting = true
        }
        #endif
        return true
    }

    private func recent() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return lastSignIn.map { Date().timeIntervalSince($0) < 240 } ?? false
    }

    private func signedIn() {
        lock.lock()
        defer { lock.unlock() }
        lastSignIn = Date()
    }

    func freshCredential(purpose: PhonePurpose) async throws -> PhoneCredential {
        // The number to verify: the one being opted in, else, after a relaunch, the number of the
        // Firebase user this app signed in last, which Firebase persists.
        let persisted = Auth.auth().currentUser?.phoneNumber
        guard let number = await phoneNumber() ?? persisted else { throw MCDError.phoneVerificationCancelled }
        // A sign-in under 240 s old is reused only for the same number: after a delete and an
        // opt-in with another number, it would otherwise enroll the old number again.
        if recent(), let user = Auth.auth().currentUser, let e164 = user.phoneNumber, e164 == number {
            return PhoneCredential(idToken: try await user.getIDTokenResult(forcingRefresh: true).token, e164: e164)
        }
        let verificationID = try await PhoneAuthProvider.provider().verifyPhoneNumber(number, uiDelegate: nil)
        let code = try await askForCode()
        let credential = PhoneAuthProvider.provider().credential(withVerificationID: verificationID, verificationCode: code)
        let result = try await Auth.auth().signIn(with: credential)
        signedIn()
        guard let e164 = result.user.phoneNumber else { throw MCDError.invalidNumber }
        return PhoneCredential(idToken: try await result.user.getIDToken(forcingRefresh: true), e164: e164)
    }
}
