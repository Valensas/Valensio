//
//  DPoPKey.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.12.2026.
//

import CryptoKit
import Foundation
import Security

/// The asymmetric key a client proves possession of with DPoP proofs (RFC 9449 §4.2).
///
/// Use one key for as long as the tokens bound to it live: a refresh token issued to a public client is bound to the
/// key it was requested with (§5), so a new key means signing in again.
public protocol DPoPSigningKey: Sendable {
    /// The JWS `alg` the key signs with (RFC 7518 §3.1). Asymmetric: never `none` or a MAC algorithm (RFC 9449 §4.2).
    var algorithm: String { get }
    /// The public key, put in every proof's `jwk` header. Holds no private key members (RFC 9449 §4.2).
    var publicJWK: JWK { get }
    /// Signs the JWS signing input (RFC 7515 §5.1), returning the JWS signature bytes (for ES256: `R || S`, RFC 7518
    /// §3.4).
    func signature(for signingInput: Data) throws -> Data
}

/// A public key as a JSON Web Key (RFC 7517). Elliptic curve keys only (RFC 7518 §6.2.1), the kind ``P256DPoPKey``
/// holds.
public struct JWK: Codable, Equatable, Sendable {
    public let kty: String
    public let crv: String
    public let x: String
    public let y: String

    public init(kty: String = "EC", crv: String, x: String, y: String) {
        self.kty = kty
        self.crv = crv
        self.x = x
        self.y = y
    }

    /// The JWK SHA-256 thumbprint (RFC 7638 §3): the base64url SHA-256 of the required members `crv`, `kty`, `x` and
    /// `y` in that order, without whitespace. Sent as `dpop_jkt` (RFC 9449 §10) and compared with an access token's
    /// `cnf.jkt` claim (§6.1).
    public var thumbprint: String {
        let members = "{\"crv\":\(Self.json(crv)),\"kty\":\(Self.json(kty)),\"x\":\(Self.json(x)),\"y\":\(Self.json(y))}"
        return JWTPayload.base64URLEncode(Data(SHA256.hash(data: Data(members.utf8))))
    }

    private static func json(_ value: String) -> String {
        let data = (try? JSONEncoder.dpop.encode(value)) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }
}

/// An ES256 key (ECDSA on P-256 with SHA-256, RFC 7518 §3.4), in the Secure Enclave when the device has one.
public struct P256DPoPKey: DPoPSigningKey {
    enum Storage {
        #if !os(tvOS)
        case secureEnclave(SecureEnclave.P256.Signing.PrivateKey)
        #endif
        case software(P256.Signing.PrivateKey)
    }

    let storage: Storage
    public let publicJWK: JWK
    public var algorithm: String { "ES256" }

    init(_ storage: Storage) {
        self.storage = storage
        let publicKey: P256.Signing.PublicKey
        switch storage {
        #if !os(tvOS)
        case .secureEnclave(let key): publicKey = key.publicKey
        #endif
        case .software(let key): publicKey = key.publicKey
        }
        // x963 is 0x04 || X || Y, each coordinate 32 bytes (RFC 7518 §6.2.1.2: full length, leading zeros kept).
        let point = publicKey.x963Representation
        self.publicJWK = JWK(
            crv: "P-256",
            x: JWTPayload.base64URLEncode(point.dropFirst().prefix(32)),
            y: JWTPayload.base64URLEncode(point.suffix(32))
        )
    }

    /// Whether the private key is in the Secure Enclave, which can't export it (RFC 9449 §11.4).
    public var isInSecureEnclave: Bool {
        #if !os(tvOS)
        if case .secureEnclave = storage { return true }
        #endif
        return false
    }

    /// A new key: in the Secure Enclave when `secureEnclave` is `true` and the device has one, in memory otherwise
    /// (e.g. on the Simulator).
    ///
    /// A Secure Enclave key signs from the first unlock after a restart on, without user presence: every request is
    /// signed, those sent while the device is locked included (e.g. a refresh in the background). CryptoKit's default
    /// would only sign while the device is unlocked.
    public static func generate(secureEnclave: Bool = true) throws -> P256DPoPKey {
        #if !os(tvOS)
        if secureEnclave, SecureEnclave.isAvailable {
            var error: Unmanaged<CFError>?
            guard let accessControl = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                .privateKeyUsage,
                &error
            ) else {
                throw error!.takeRetainedValue() as Error
            }
            return P256DPoPKey(.secureEnclave(try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl)))
        }
        #endif
        return P256DPoPKey(.software(P256.Signing.PrivateKey()))
    }

    public func signature(for signingInput: Data) throws -> Data {
        switch storage {
        #if !os(tvOS)
        case .secureEnclave(let key): try key.signature(for: signingInput).rawRepresentation
        #endif
        case .software(let key): try key.signature(for: signingInput).rawRepresentation
        }
    }

    // MARK: Persistence

    /// What to store to load the key again with ``init(persisted:)``: for a Secure Enclave key, a blob only this
    /// device's Secure Enclave can use; for a software key, the private key itself, so store it as a secret (e.g. in
    /// the Keychain, this device only).
    public var persisted: Persisted {
        switch storage {
        #if !os(tvOS)
        case .secureEnclave(let key): Persisted(kind: .secureEnclave, data: key.dataRepresentation)
        #endif
        case .software(let key): Persisted(kind: .software, data: key.rawRepresentation)
        }
    }

    public init(persisted: Persisted) throws {
        switch persisted.kind {
        case .secureEnclave:
            #if os(tvOS)
            throw DPoPError.keyUnavailable
            #else
            self.init(.secureEnclave(try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: persisted.data)))
            #endif
        case .software:
            self.init(.software(try P256.Signing.PrivateKey(rawRepresentation: persisted.data)))
        }
    }

    public struct Persisted: Codable, Equatable, Sendable {
        public enum Kind: String, Codable, Sendable {
            case secureEnclave, software
        }

        public let kind: Kind
        public let data: Data

        public init(kind: Kind, data: Data) {
            self.kind = kind
            self.data = data
        }
    }
}

extension JSONEncoder {
    /// Compact JSON for JWS segments, without escaping `/` (e.g. in `htu`).
    static var dpop: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }
}
