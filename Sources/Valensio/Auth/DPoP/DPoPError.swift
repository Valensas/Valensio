//
//  DPoPError.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.12.2026.
//

import Foundation

public enum DPoPError: Error, Equatable {
    /// The token response's `token_type` isn't `DPoP`: the server issued a token that isn't bound to the key. A client
    /// for which that protection matters MUST discard the response (RFC 9449 §5).
    case tokenNotBound(tokenType: String?)
    /// The stored key can't be used on this device (e.g. a Secure Enclave key on a device without one).
    case keyUnavailable
    /// The server doesn't accept proofs signed with the key's `algorithm`: it lists `serverAlgorithms` in its
    /// metadata's `dpop_signing_alg_values_supported` (RFC 9449 §5.1) or in a `WWW-Authenticate: DPoP` challenge's
    /// `algs` (§7.1). Every proof would be rejected; the client needs a key of one of those algorithms.
    case unsupportedAlgorithm(algorithm: String, serverAlgorithms: [String])

    /// Throws ``tokenNotBound(tokenType:)`` unless `tokenType` is `DPoP`, compared case-insensitively (RFC 6749 §5.1).
    public static func requireBoundToken(tokenType: String?) throws {
        guard tokenType?.caseInsensitiveCompare("DPoP") == .orderedSame else {
            throw DPoPError.tokenNotBound(tokenType: tokenType)
        }
    }
}
