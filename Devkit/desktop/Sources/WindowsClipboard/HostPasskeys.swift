#if os(Windows) && LOOM_PLATFORM_SERVICES
import CLoomHost
import Foundation
import HostInput
import PlatformServices
import PlatformWindows

final class HostPasskeys: WindowsPasskeyHost {
    private static let answers = HostReplies<(status: Int32, bytes: [UInt8], sizes: [Int])>()

    private let window: () -> UInt64

    init(window: @escaping () -> UInt64 = { 0 }) {
        self.window = window
    }

    var isSupported: Bool { loom_passkey_supported() }

    func getAssertion(_ query: WindowsAssertionQuery, for window: PlatformWindow, reply: @escaping (WindowsAssertion?) -> Void) -> PlatformObservation {
        let id = Self.answers.add { reply(Self.assertion($0.status, $0.bytes, $0.sizes)) }
        let client = [UInt8](query.clientDataJSON)
        let options = LoomPasskeyGetOptions(user_verification: query.userVerification, timeout: query.timeoutMilliseconds)
        let isStarted = loom_passkey_get(id, self.window(), query.relyingParty, client, client.count, query.hashAlgorithm, options) { id, status, credential, authenticator, signature, user in
            HostPasskeys.answer(id, status, [credential, authenticator, signature, user])
        }
        if !isStarted { WindowsPlatform.onMain { HostPasskeys.answers.answer(id, (status: WindowsPasskeyFailure.notImplemented.status, bytes: [], sizes: [])) } }
        return PlatformBlockObservation { loom_passkey_stop(id) }
    }

    func makeCredential(_ query: WindowsRegistrationQuery, for window: PlatformWindow,
                        reply: @escaping (Result<WindowsRegistration, WindowsPasskeyFailure>) -> Void) -> PlatformObservation {
        let id = Self.answers.add { reply(Self.result($0.status, $0.bytes, $0.sizes)) }
        let user = [UInt8](query.userID)
        let options = LoomPasskeyOptions(user_verification: query.userVerification, attestation: query.attestation, timeout: query.timeoutMilliseconds, resident_key: query.requiresResidentKey)
        let isStarted = loom_passkey_make(id, self.window(), query.relyingParty, user, user.count, query.userName, String(decoding: query.clientDataJSON, as: UTF8.self),
                                          query.hashAlgorithm, query.algorithms, query.algorithms.count, options) { id, status, credential, attestation in
            HostPasskeys.answer(id, status, [credential, attestation])
        }
        if !isStarted { WindowsPlatform.onMain { HostPasskeys.answers.answer(id, (status: WindowsPasskeyFailure.notImplemented.status, bytes: [], sizes: [])) } }
        return PlatformBlockObservation { loom_passkey_stop(id) }
    }

    private static func answer(_ id: UInt32, _ status: Int32, _ sizes: [Int]) {
        var bytes = [UInt8](repeating: 0, count: sizes.reduce(0, +))
        guard status == 0, loom_passkey_copy(id, &bytes, bytes.count) else { return WindowsPlatform.onMain { Self.answers.answer(id, (status: status, bytes: [], sizes: [])) } }
        WindowsPlatform.onMain { Self.answers.answer(id, (status: status, bytes: bytes, sizes: sizes)) }
    }

    private static func result(_ status: Int32, _ bytes: [UInt8], _ sizes: [Int]) -> Result<WindowsRegistration, WindowsPasskeyFailure> {
        guard status == 0, !bytes.isEmpty else { return .failure(WindowsPasskeyFailure(status: status)) }
        return .success(WindowsRegistration(credentialID: Data(bytes.prefix(sizes[0])), attestation: Data(bytes.dropFirst(sizes[0]))))
    }

    private static func assertion(_ status: Int32, _ bytes: [UInt8], _ sizes: [Int]) -> WindowsAssertion? {
        guard status == 0, !bytes.isEmpty else { return nil }
        let (second, third) = (sizes[0] + sizes[1], sizes[0] + sizes[1] + sizes[2])
        return WindowsAssertion(credentialID: Data(bytes[0 ..< sizes[0]]), authenticatorData: Data(bytes[sizes[0] ..< second]),
                                signature: Data(bytes[second ..< third]), userID: Data(bytes[third ..< bytes.count]))
    }
}
#endif
