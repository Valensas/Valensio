//
//  DPoPKeyStore.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.12.2026.
//

import Foundation
import OSLog
import Security

/// Keeps one ``P256DPoPKey`` across launches: loads it from `storage`, or makes and stores a new one the first time.
///
/// Keep the key when the user signs out: tokens are bound to it, not the key to a user, and a new key is only needed
/// when the old one may have leaked. ``reset()`` makes the next ``key()`` a new key, which ends every session bound to
/// the old one (RFC 9449 §5).
public actor DPoPKeyStore {
    private let storage: any DPoPKeyStorage
    private let secureEnclave: Bool
    private var cached: P256DPoPKey?
    private let logger = Logger()

    /// - Parameter secureEnclave: Whether new keys go in the Secure Enclave when the device has one (RFC 9449 §11.4).
    public init(storage: any DPoPKeyStorage, secureEnclave: Bool = true) {
        self.storage = storage
        self.secureEnclave = secureEnclave
    }

    /// A store keeping the key in the Keychain under `service`.
    public init(keychainService service: String, secureEnclave: Bool = true) {
        self.init(storage: KeychainDPoPKeyStorage(service: service), secureEnclave: secureEnclave)
    }

    public func key() throws -> P256DPoPKey {
        if let cached { return cached }
        if let persisted = try storage.load() {
            do {
                let key = try P256DPoPKey(persisted: persisted)
                cached = key
                return key
            } catch {
                // E.g. a Secure Enclave key that this device's Secure Enclave can't use: tokens bound to it can't be
                // used either, so a new key costs nothing more.
                logger.warning("Stored DPoP key can't be loaded, making a new one: \(error)")
            }
        }
        let key = try P256DPoPKey.generate(secureEnclave: secureEnclave)
        try storage.save(key.persisted)
        cached = key
        return key
    }

    /// Deletes the key, so the next ``key()`` is a new one.
    public func reset() throws {
        cached = nil
        try storage.delete()
    }
}

/// Where a ``DPoPKeyStore`` keeps its key.
public protocol DPoPKeyStorage: Sendable {
    func load() throws -> P256DPoPKey.Persisted?
    func save(_ key: P256DPoPKey.Persisted) throws
    func delete() throws
}

/// Keeps the key in the Keychain as a generic password readable after the first unlock, on this device only: it is
/// never backed up or moved to another device, and requests sent in the background can still sign proofs.
public struct KeychainDPoPKeyStorage: DPoPKeyStorage {
    public let service: String
    public let account: String

    public init(service: String, account: String = "dpop-key") {
        self.service = service
        self.account = account
    }

    public func load() throws -> P256DPoPKey.Persisted? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data else { return nil }
            return try JSONDecoder().decode(P256DPoPKey.Persisted.self, from: data)
        case errSecItemNotFound:
            return nil
        default:
            throw KeychainError(status: status)
        }
    }

    public func save(_ key: P256DPoPKey.Persisted) throws {
        let data: Data = try JSONEncoder().encode(key)
        try delete()
        var query = baseQuery
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError(status: status) }
    }

    public func delete() throws {
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError(status: status) }
    }

    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }
}

public struct KeychainError: Error, Equatable {
    public let status: OSStatus
}
