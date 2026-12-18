// The local test build uses one fresh LAContext and one Secure Enclave
// operation per process. No vault key, password or PIN enters this helper.
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

private let maxHandle = 4096
private let publicSize = 65
private let context = LAContext()
private let domain = Data("inc.anon.signer.dev.touch-id.v1".utf8)

private func pipe(_ fd: Int32) -> Bool {
    var info = stat()
    return fstat(fd, &info) == 0 && (info.st_mode & S_IFMT) == S_IFIFO
}

private func requireTouchID() {
    guard SecureEnclave.isAvailable else { exit(10) }
    var error: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error),
          context.biometryType == .touchID else {
        if let problem = error as? LAError {
            switch problem.code {
            case .biometryNotEnrolled: exit(15)
            case .biometryLockout: exit(16)
            default: break
            }
        }
        exit(11)
    }
}

private func perform() throws {
    context.touchIDAuthenticationAllowableReuseDuration = 0
    context.localizedFallbackTitle = "Use Mac password"
    defer { context.invalidate() }

    if CommandLine.arguments == [CommandLine.arguments[0], "--check"] {
        requireTouchID()
        return
    }

    guard CommandLine.arguments.count == 1, pipe(STDIN_FILENO), pipe(STDOUT_FILENO) else { exit(14) }
    // Input: 32-byte vault digest, then (on unlock) the public peer and
    // opaque, hardware-bound key representation. Read until pipe close.
    let limit = 32 + publicSize + maxHandle
    var request = Data()
    while let part = try FileHandle.standardInput.read(upToCount: limit + 1 - request.count), !part.isEmpty {
        request.append(part)
        guard request.count <= limit else { exit(12) }
    }
    guard request.count >= 32 else { exit(12) }
    let digest = Data(request.prefix(32))
    let enrolling = request.count == 32
    let metadata: Data
    if enrolling {
        context.localizedReason = "Enable Touch ID for this vault in Anon Desktop Signer"
        requireTouchID()
        var failure: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &failure
        ) else { exit(10) }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access, authenticationContext: context)
        guard (1...maxHandle).contains(key.dataRepresentation.count) else { exit(12) }
        let peer = P256.KeyAgreement.PrivateKey().publicKey.x963Representation
        metadata = peer + key.dataRepresentation
    } else {
        guard SecureEnclave.isAvailable else { exit(10) }
        context.localizedReason = "Unlock this vault in Anon Desktop Signer"
        metadata = Data(request.dropFirst(32))
    }

    // Require a real, protected operation on the reloaded key even during
    // enrollment. A boolean authentication result never releases a vault.
    guard metadata.count > publicSize else { exit(12) }
    let peer = try P256.KeyAgreement.PublicKey(x963Representation: metadata.prefix(publicSize))
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: Data(metadata.dropFirst(publicSize)), authenticationContext: context
    )
    let shared = try key.sharedSecretFromKeyAgreement(with: peer)
    let wrappingKey = shared.hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: digest, sharedInfo: domain + metadata, outputByteCount: 32
    )
    var bytes = wrappingKey.withUnsafeBytes { Data($0) }
    defer { bytes.resetBytes(in: bytes.startIndex..<bytes.endIndex) }
    try FileHandle.standardOutput.write(contentsOf: bytes)
    if enrolling { try FileHandle.standardOutput.write(contentsOf: metadata) }
}

alarm(90)
do {
    try perform()
} catch {
    // Don't log native errors, records or key bytes.
    if let problem = error as? LAError, problem.code == .userCancel { exit(17) }
    if (error as NSError).code == Int(errSecUserCanceled) { exit(17) }
    exit(13)
}
