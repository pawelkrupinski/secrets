import CryptoKit
import Foundation
import Security

/// Encrypts every stored value with a key that never leaves this Mac's Secure
/// Enclave, so the Keychain items hold only ciphertext.
///
/// What it closes: anything that reads the Keychain WITHOUT going through the
/// daemon -- `security find-generic-password -w` by another same-user process
/// (the README's accepted gap until now), a copied login keychain, a backup,
/// a stolen disk -- gets bytes it cannot decrypt anywhere, and on this Mac
/// only by driving the enclave the way the daemon does.
/// What it does not close: a process the daemon has unlocked for still
/// receives plaintext, as it must; an API key is useless unless it is sent.
///
/// THE COST: values are bound to this Mac. If the enclave key is lost (the
/// Mac is wiped or replaced, or the `__vault` item is deleted) every sealed
/// value is gone. Recovery is the vault export on the backup disk, which goes
/// through the daemon and so still writes plaintext into its encrypted image.
///
/// Format: "se1:" + base64(ephemeral P-256 public key (65) || AES-GCM combined
/// (nonce 12 + ciphertext + tag 16)). Key: HKDF-SHA256 over ECDH(ephemeral,
/// enclave key). Associated data: service + NUL + account, so a sealed value
/// copied onto another item fails to open instead of being served as that
/// item. A value without the prefix is a legacy plaintext value: read as-is,
/// sealed on its next write or by `secrets seal-all`.
/// What sealing needs from the vault key: its public half and ECDH. The
/// Secure Enclave key and a software key both have exactly these members.
protocol VaultKeyAgreement {
    var publicKey: P256.KeyAgreement.PublicKey { get }
    func sharedSecretFromKeyAgreement(with publicKeyShare: P256.KeyAgreement.PublicKey) throws -> SharedSecret
}

extension SecureEnclave.P256.KeyAgreement.PrivateKey: VaultKeyAgreement {}
extension P256.KeyAgreement.PrivateKey: VaultKeyAgreement {}

enum VaultSeal {
    static let prefix = "se1:"
    private static var keyService: String { KeychainStore.servicePrefix + "__vault" }
    private static let keyAccount = "SE_KEY_AGREEMENT"
    private static let lock = NSLock()
    private static var cachedKey: SecureEnclave.P256.KeyAgreement.PrivateKey?

    enum SealError: Error, CustomStringConvertible {
        case noSecureEnclave, keychain(OSStatus), undecodable, keyUnreadable

        var description: String {
            switch self {
            case .noSecureEnclave: return "this Mac has no Secure Enclave"
            case .keychain(let status): return "vault key keychain error \(status)"
            case .undecodable: return "sealed value does not open (wrong item, damaged, or another Mac's key)"
            case .keyUnreadable: return "the vault's enclave key exists but cannot be read -- refusing to create a new one"
            }
        }
    }

    static func isSealed(_ stored: String) -> Bool { stored.hasPrefix(prefix) }

    static func seal(_ plaintext: String, service: String, account: String) throws -> String {
        try seal(plaintext, service: service, account: account, with: try vaultKey())
    }

    static func open(_ stored: String, service: String, account: String) throws -> String {
        guard isSealed(stored) else { return stored }
        return try open(stored, service: service, account: account, with: try vaultKey())
    }

    /// The format, over any P-256 key-agreement key: the enclave key in the
    /// daemon, a software key in the tests.
    static func seal(_ plaintext: String, service: String, account: String, with vaultKey: some VaultKeyAgreement) throws -> String {
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let symmetric = try derive(try ephemeral.sharedSecretFromKeyAgreement(with: vaultKey.publicKey),
                                   ephemeralPublic: ephemeral.publicKey)
        let box = try AES.GCM.seal(Data(plaintext.utf8), using: symmetric, authenticating: aad(service, account))
        guard let combined = box.combined else { throw SealError.undecodable }
        return prefix + (ephemeral.publicKey.x963Representation + combined).base64EncodedString()
    }

    /// The shortest valid blob is an EMPTY plaintext: 65 + 12 nonce + 16 tag.
    /// `>` here once refused exactly that length, so an empty value `set` had
    /// sealed reported "does not open (damaged…)" instead of being empty.
    static func open(_ stored: String, service: String, account: String, with vaultKey: some VaultKeyAgreement) throws -> String {
        guard isSealed(stored) else { return stored }
        guard let blob = Data(base64Encoded: String(stored.dropFirst(prefix.count))), blob.count >= 65 + 28,
              let ephemeralPublic = try? P256.KeyAgreement.PublicKey(x963Representation: blob.prefix(65)) else {
            throw SealError.undecodable
        }
        let shared = try vaultKey.sharedSecretFromKeyAgreement(with: ephemeralPublic)
        let symmetric = try derive(shared, ephemeralPublic: ephemeralPublic)
        guard let box = try? AES.GCM.SealedBox(combined: blob.dropFirst(65)),
              let plain = try? AES.GCM.open(box, using: symmetric, authenticating: aad(service, account)),
              let text = String(data: plain, encoding: .utf8) else {
            throw SealError.undecodable
        }
        return text
    }

    private static func derive(_ shared: SharedSecret, ephemeralPublic: P256.KeyAgreement.PublicKey) throws -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: ephemeralPublic.x963Representation,
                                       sharedInfo: Data("dev.pawel.secrets se1".utf8), outputByteCount: 32)
    }

    private static func aad(_ service: String, _ account: String) -> Data {
        Data((service + "\u{0}" + account).utf8)
    }

    /// The enclave key, created once. Created ONLY when the Keychain says the
    /// item does not exist: any other failure to read it (locked keychain, an
    /// ACL prompt dismissed) must not mint a second key, which would make
    /// every value sealed under the first one unreadable.
    private static func vaultKey() throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
        lock.lock(); defer { lock.unlock() }
        if let cachedKey { return cachedKey }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keyService,
            kSecAttrAccount as String: keyAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess {
            guard let data = result as? Data,
                  let key = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: data) else {
                throw SealError.keyUnreadable
            }
            cachedKey = key
            return key
        }
        guard status == errSecItemNotFound else { throw SealError.keychain(status) }
        guard SecureEnclave.isAvailable else { throw SealError.noSecureEnclave }

        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey()
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keyService,
            kSecAttrAccount as String: keyAccount,
            kSecValueData as String: key.dataRepresentation,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrLabel as String: "secrets vault: Secure Enclave key blob (useless on any other Mac; deleting it loses every value)"
        ]
        let addStatus = SecItemAdd(add as CFDictionary, nil)
        guard addStatus == errSecSuccess else { throw SealError.keychain(addStatus) }
        log("vault: created the Secure Enclave key that seals every value")
        cachedKey = key
        return key
    }
}
