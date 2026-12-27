#if os(Windows) && LOOM_PLATFORM_SERVICES
import CLoomHost
import Foundation
import HostInput
import PlatformServices
import PlatformWindows

final class HostPasskeys: WindowsPasskeyHost {
    private enum Answer {
        case created(Result<WindowsRegistration, WindowsPasskeyFailure>)
        case asserted(WindowsAssertion?)
    }

    private static let answers = HostReplies<Answer>()

    private let window: () -> UInt64

    init(window: @escaping () -> UInt64 = { 0 }) {
        self.window = window
    }

    var isSupported: Bool { loom_passkey_supported() }

    func getAssertion(_ query: WindowsAssertionQuery, for window: PlatformWindow, reply: @escaping (WindowsAssertion?) -> Void) -> PlatformObservation {
        let id = Self.answers.add { answer in
            if case let .asserted(assertion) = answer { reply(assertion) }
        }
        let client = [UInt8](query.clientDataJSON)
        let options = LoomPasskeyGetOptions(user_verification: query.userVerification, timeout: query.timeoutMilliseconds)
        let isStarted = loom_passkey_get(id, self.window(), query.relyingParty, client, client.count, query.hashAlgorithm, options) { id, status, credential, authenticator, signature, user in
            let assertion = HostPasskeys.assertion(id, status, credential, authenticator, signature, user)
            WindowsPlatform.onMain { HostPasskeys.answers.answer(id, .asserted(assertion)) }
        }
        if !isStarted { WindowsPlatform.onMain { HostPasskeys.answers.answer(id, .asserted(nil)) } }
        return PlatformBlockObservation { loom_passkey_stop(id) }
    }

    func makeCredential(_ query: WindowsRegistrationQuery, for window: PlatformWindow,
                        reply: @escaping (Result<WindowsRegistration, WindowsPasskeyFailure>) -> Void) -> PlatformObservation {
        let id = Self.answers.add { answer in
            if case let .created(result) = answer { reply(result) }
        }
        let user = [UInt8](query.userID)
        let options = LoomPasskeyOptions(user_verification: query.userVerification, attestation: query.attestation, timeout: query.timeoutMilliseconds, resident_key: query.requiresResidentKey)
        let isStarted = loom_passkey_make(id, self.window(), query.relyingParty, user, user.count, query.userName, String(decoding: query.clientDataJSON, as: UTF8.self),
                                          query.hashAlgorithm, query.algorithms, query.algorithms.count, options) { id, status, credential, attestation in
            let result = HostPasskeys.result(id, status, credential, attestation)
            WindowsPlatform.onMain { HostPasskeys.answers.answer(id, .created(result)) }
        }
        if !isStarted { WindowsPlatform.onMain { HostPasskeys.answers.answer(id, .created(.failure(.notImplemented))) } }
        return PlatformBlockObservation { loom_passkey_stop(id) }
    }

    private static func result(_ id: UInt32, _ status: Int32, _ credential: Int, _ attestation: Int) -> Result<WindowsRegistration, WindowsPasskeyFailure> {
        var bytes = [UInt8](repeating: 0, count: credential + attestation)
        guard status == 0, loom_passkey_copy(id, &bytes, bytes.count) else { return .failure(WindowsPasskeyFailure(status: status)) }
        return .success(WindowsRegistration(credentialID: Data(bytes.prefix(credential)), attestation: Data(bytes.dropFirst(credential))))
    }

    private static func assertion(_ id: UInt32, _ status: Int32, _ credential: Int, _ authenticator: Int, _ signature: Int, _ user: Int) -> WindowsAssertion? {
        var bytes = [UInt8](repeating: 0, count: credential + authenticator + signature + user)
        guard status == 0, loom_passkey_copy(id, &bytes, bytes.count) else { return nil }
        let (second, third) = (credential + authenticator, credential + authenticator + signature)
        return WindowsAssertion(credentialID: Data(bytes[0 ..< credential]), authenticatorData: Data(bytes[credential ..< second]),
                                signature: Data(bytes[second ..< third]), userID: Data(bytes[third ..< bytes.count]))
    }
}
#endif