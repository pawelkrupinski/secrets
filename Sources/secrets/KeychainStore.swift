import Foundation
import Security

enum KeychainError: Error, CustomStringConvertible {
    case unhandled(OSStatus)
    case notFound

    var description: String {
        switch self {
        case .unhandled(let status):
            let message = SecCopyErrorMessageString(status, nil) as String? ?? "unknown"
            return "keychain error \(status): \(message)"
        case .notFound:
            return "not found"
        }
    }
}

/// Stores each secret as its own generic-password item, one Keychain
/// *service* per namespace (`dev.pawel.secrets.<namespace>`) so different
/// apps/projects (e.g. `movies`, `bitcashier`) land in genuinely separate
/// buckets, not just separate labels within one bucket.
///
/// No per-item `SecAccess` ACL is attached. An earlier version tried
/// restricting each item to "only this compiled binary" via the legacy
/// `SecAccess`/`SecTrustedApplication` API, but that ACL is keyed to the
/// binary's exact ad-hoc code signature — which has no stable identity
/// across rebuilds — so every rebuild orphaned every existing item's trust
/// and macOS re-prompted for a password, once per item, on next access.
/// With 80+ items that's unusable, and this tool gets rebuilt often. The
/// daemon's own Touch ID + session-pinning gate (see Daemon.swift) is the
/// actual security boundary; this ACL was a secondary layer against another
/// process on the same macOS account reading Keychain directly, and it
/// isn't workable to maintain against a tool under active iteration.
struct KeychainStore {
    /// `v2` since 2026-09-23: items re-created by the Apple Development
    /// signed build (see install.sh), which binds them to that signing
    /// identity instead of one build's cdhash. A fresh service rather than
    /// rewriting the old items in place, because updating an item keeps its
    /// old creator-only ACL — and deleting one owned by another build is
    /// itself a prompt. The unsuffixed `dev.pawel.secrets.<ns>` items are the
    /// pre-migration copies.
    static func service(for namespace: String) -> String {
        servicePrefix + namespace
    }

    /// Overridable so a test daemon works on its own items and never on the
    /// real vault's (see SECRETS_SOCKET_PATH in main.swift).
    static let servicePrefix = ProcessInfo.processInfo.environment["SECRETS_KEYCHAIN_PREFIX"] ?? "dev.pawel.secrets.v2."

    /// The `kind` attribute (kSecAttrDescription) of a key that has been
    /// deleted but could not be REMOVED. Only the build that created an item
    /// may SecItemDelete it -- any other build, even one signed with the same
    /// identity, gets errSecInvalidOwnerEdit (-25244), measured 2026-09-23 --
    /// while any same-identity build may update it. So a delete after a
    /// rebuild empties the item and marks it with this instead; get and list
    /// treat it as absent, and the next set revives it. Tombstones can be
    /// purged by hand in Keychain Access (service dev.pawel.secrets.v2.*).
    private static let tombstoneKind = "secrets:deleted"
    private static let liveKind = "secrets"

    static func set(namespace: String, key: String, value: String) throws {
        let data = Data(try VaultSeal.seal(value, service: service(for: namespace), account: key).utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service(for: namespace),
            kSecAttrAccount as String: key
        ]
        // Resetting the kind on every write is what revives a tombstone.
        let updateStatus = SecItemUpdate(
            query as CFDictionary,
            [kSecValueData as String: data, kSecAttrDescription as String: liveKind] as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrDescription as String] = liveKind
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw KeychainError.unhandled(addStatus)
            }
        } else if updateStatus != errSecSuccess {
            throw KeychainError.unhandled(updateStatus)
        }
    }

    static func get(namespace: String, key: String) throws -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service(for: namespace),
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else {
            throw status == errSecItemNotFound ? KeychainError.notFound : KeychainError.unhandled(status)
        }
        guard let item = result as? [String: Any],
              item[kSecAttrDescription as String] as? String != tombstoneKind,
              let data = item[kSecValueData as String] as? Data,
              let stored = String(data: data, encoding: .utf8) else {
            throw KeychainError.notFound
        }
        return try VaultSeal.open(stored, service: service(for: namespace), account: key)
    }

    /// Re-writes every legacy plaintext value in `namespace` sealed. Returns
    /// (sealed now, already sealed). Values are read and written through the
    /// normal path, so a value that fails to round-trip is left untouched.
    static func sealPlainValues(namespace: String) throws -> (sealed: Int, alreadySealed: Int) {
        var sealed = 0, already = 0
        for entry in try listWithComments(namespace: namespace) {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service(for: namespace),
                kSecAttrAccount as String: entry.key,
                kSecReturnData as String: true,
                kSecMatchLimit as String: kSecMatchLimitOne
            ]
            var result: AnyObject?
            guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
                  let data = result as? Data, let stored = String(data: data, encoding: .utf8) else { continue }
            if VaultSeal.isSealed(stored) { already += 1; continue }
            try set(namespace: namespace, key: entry.key, value: stored)
            guard try get(namespace: namespace, key: entry.key) == stored else {
                throw KeychainError.unhandled(errSecDecode)
            }
            sealed += 1
        }
        return (sealed, already)
    }

    /// Every namespace that has at least one item, from attributes alone.
    static func allNamespaces() throws -> [String] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let items = result as? [[String: Any]] else { throw KeychainError.unhandled(status) }
        let names = items.compactMap { item -> String? in
            guard let service = item[kSecAttrService as String] as? String, service.hasPrefix(servicePrefix) else { return nil }
            let namespace = String(service.dropFirst(servicePrefix.count))
            return isValidNamespace(namespace) ? namespace : nil   // "__vault" (the enclave key) is removed below
        }
        return Set(names).subtracting(["__vault"]).sorted()
    }

    static func delete(namespace: String, key: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service(for: namespace),
            kSecAttrAccount as String: key
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecInvalidOwnerEdit {
            // Created by another build: empty it and mark it deleted instead.
            let tombstone: [String: Any] = [
                kSecValueData as String: Data(),
                kSecAttrDescription as String: tombstoneKind,
                kSecAttrComment as String: ""
            ]
            let updateStatus = SecItemUpdate(query as CFDictionary, tombstone as CFDictionary)
            guard updateStatus == errSecSuccess else { throw KeychainError.unhandled(updateStatus) }
            return
        }
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unhandled(status)
        }
    }

    /// Stores a key's human description in the item's *comment attribute*,
    /// not inside its secret payload. Attributes are readable without the
    /// item's decrypt authorization, so `list` can show descriptions without
    /// ever touching a secret value — which matters because every item
    /// created by an older ad-hoc build of this tool still trusts only that
    /// build's exact code signature, and decrypting one raises a login
    /// keychain password prompt per item. Reading all of them to render
    /// `list` was a wall of 100+ prompts that "Always Allow" only ever
    /// cleared one at a time.
    static func setComment(namespace: String, key: String, comment: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service(for: namespace),
            kSecAttrAccount as String: key
        ]
        let status = SecItemUpdate(query as CFDictionary, [kSecAttrComment as String: comment] as CFDictionary)
        guard status == errSecSuccess else {
            throw status == errSecItemNotFound ? KeychainError.notFound : KeychainError.unhandled(status)
        }
    }

    /// Key names with their comment attribute, read from attributes alone —
    /// never decrypts, so it never prompts, whichever build created an item.
    static func listWithComments(namespace: String) throws -> [(key: String, comment: String?)] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service(for: namespace),
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let items = result as? [[String: Any]] else {
            throw KeychainError.unhandled(status)
        }
        return items
            .compactMap { item -> (key: String, comment: String?)? in
                guard let key = item[kSecAttrAccount as String] as? String,
                      item[kSecAttrDescription as String] as? String != tombstoneKind else { return nil }
                let comment = (item[kSecAttrComment as String] as? String).flatMap { $0.isEmpty ? nil : $0 }
                return (key, comment)
            }
            .sorted { $0.key < $1.key }
    }
}

/// The item storage TaggedSecrets works over: one opened (plaintext) string
/// per (namespace, key). KeychainStore seals into the Keychain; the tests use
/// an in-memory store sealing with a software key.
protocol SecretItemStore {
    func get(namespace: String, key: String) throws -> String
    func set(namespace: String, key: String, value: String) throws
    func delete(namespace: String, key: String) throws
    func setComment(namespace: String, key: String, comment: String) throws
    func keys(namespace: String) throws -> [String]
}

extension KeychainStore: SecretItemStore {
    func get(namespace: String, key: String) throws -> String { try Self.get(namespace: namespace, key: key) }
    func set(namespace: String, key: String, value: String) throws { try Self.set(namespace: namespace, key: key, value: value) }
    func delete(namespace: String, key: String) throws { try Self.delete(namespace: namespace, key: key) }
    func setComment(namespace: String, key: String, comment: String) throws {
        try Self.setComment(namespace: namespace, key: key, comment: comment)
    }
    func keys(namespace: String) throws -> [String] { try Self.listWithComments(namespace: namespace).map(\.key) }
}
