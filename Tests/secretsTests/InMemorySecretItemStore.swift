import CryptoKit
import Foundation
@testable import secrets

/// The Keychain replaced at the item boundary: values are sealed and opened
/// through the real VaultSeal format, with a software P-256 key standing in
/// for the Secure Enclave one. `raw` is the stored (sealed) string, as the
/// Keychain would hold it, so a test can plant a damaged item.
final class InMemorySecretItemStore: SecretItemStore {
    let vaultKey = P256.KeyAgreement.PrivateKey()
    var raw: [String: String] = [:]
    var comments: [String: String] = [:]
    /// Simulates storage that loses the write (a value that will not read back).
    var damageWrites = false

    private func id(_ namespace: String, _ key: String) -> String { namespace + "/" + key }
    private func service(_ namespace: String) -> String { KeychainStore.service(for: namespace) }

    func get(namespace: String, key: String) throws -> String {
        guard let stored = raw[id(namespace, key)] else { throw KeychainError.notFound }
        return try VaultSeal.open(stored, service: service(namespace), account: key, with: vaultKey)
    }

    func set(namespace: String, key: String, value: String) throws {
        let sealed = try VaultSeal.seal(value, service: service(namespace), account: key, with: vaultKey)
        raw[id(namespace, key)] = damageWrites ? String(sealed.dropLast(8)) + "AAAAAAAA" : sealed
    }

    func delete(namespace: String, key: String) throws { raw[id(namespace, key)] = nil }

    func setComment(namespace: String, key: String, comment: String) throws { comments[id(namespace, key)] = comment }

    func keys(namespace: String) throws -> [String] {
        raw.keys.filter { $0.hasPrefix(namespace + "/") }.map { String($0.dropFirst(namespace.count + 1)) }.sorted()
    }
}
