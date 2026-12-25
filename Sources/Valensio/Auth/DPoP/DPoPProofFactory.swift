//
//  DPoPProofFactory.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.12.2026.
//

import CryptoKit
import Foundation

/// Makes DPoP proof JWTs (RFC 9449 §4), signed with one key.
///
/// Every proof is new, with its own `jti`: each request needs a unique proof (§4), a retried one included (§7.3).
public final class DPoPProofFactory: Sendable {
    private let key: @Sendable () async throws -> any DPoPSigningKey
    private let now: @Sendable () -> Date

    /// Signs with the key `keyStore` keeps.
    ///
    /// - Parameter now: The time put in `iat`. The server rejects a proof whose `iat` is too far from its own clock
    ///   (§11.1), unless it uses nonces (§8).
    public init(keyStore: DPoPKeyStore, now: @escaping @Sendable () -> Date = { Date() }) {
        self.key = { try await keyStore.key() }
        self.now = now
    }

    /// Signs with `key`.
    public init(key: any DPoPSigningKey, now: @escaping @Sendable () -> Date = { Date() }) {
        self.key = { key }
        self.now = now
    }

    /// The public key proofs carry, e.g. for its thumbprint as `dpop_jkt` (§10).
    public func publicJWK() async throws -> JWK {
        try await key().publicJWK
    }

    /// The JWS `alg` proofs are signed with, e.g. `ES256`.
    public func algorithm() async throws -> String {
        try await key().algorithm
    }

    /// A proof for a request (§4.2).
    ///
    /// - Parameters:
    ///   - httpMethod: `htm`, the request's method.
    ///   - url: The request's URL. `htu` is this URL without its query and fragment.
    ///   - accessToken: The access token sent with the request, hashed into `ath` (§4.2, §7.1). `nil` for requests
    ///     without one, e.g. token requests.
    ///   - nonce: The last `DPoP-Nonce` the server sent (§8, §9), if any.
    public func proof(httpMethod: String, url: URL, accessToken: String? = nil, nonce: String? = nil) async throws -> String {
        let key = try await key()
        let header = Header(typ: "dpop+jwt", alg: key.algorithm, jwk: key.publicJWK)
        let claims = Claims(
            jti: UUID().uuidString,
            htm: httpMethod,
            htu: try Self.htu(for: url),
            iat: Int(now().timeIntervalSince1970),
            ath: accessToken.map { JWTPayload.base64URLEncode(Data(SHA256.hash(data: Data($0.utf8)))) },
            nonce: nonce
        )

        let encoder = JSONEncoder.dpop
        let signingInput = JWTPayload.base64URLEncode(try encoder.encode(header))
            + "." + JWTPayload.base64URLEncode(try encoder.encode(claims))
        let signature = try key.signature(for: Data(signingInput.utf8))
        return signingInput + "." + JWTPayload.base64URLEncode(signature)
    }

    /// The HTTP target URI without its query and fragment (§4.2).
    static func htu(for url: URL) throws -> String {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: true) else {
            throw ClientError.urlNotConvertiable
        }
        components.query = nil
        components.fragment = nil
        guard let htu = components.url?.absoluteString else { throw ClientError.urlComponentNotConvertible }
        return htu
    }

    private struct Header: Encodable {
        let typ: String
        let alg: String
        let jwk: JWK
    }

    /// `ath` and `nonce` are left out when `nil`.
    private struct Claims: Encodable {
        let jti: String
        let htm: String
        let htu: String
        let iat: Int
        let ath: String?
        let nonce: String?
    }
}
