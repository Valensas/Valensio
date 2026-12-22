//
//  IDTokenValidator.swift
//  Valensio
//
//  Created by Ahmet Geymen on 22.12.2026.
//

import Foundation

/// The ID token checks of OIDC Core §3.1.3.7 for the authorization code flow.
///
/// The signature (step 6) and `at_hash` (§3.1.3.8) are not checked: the ID token comes straight from the token
/// endpoint over TLS, and for this flow the spec lets the client rely on TLS server validation instead.
struct IDTokenValidator {
    /// The issuer identifier, compared exactly with `iss` (step 2).
    let issuer: String
    let clientId: String
    /// Allowance for clock differences when checking `exp`.
    let clockSkew: TimeInterval

    /// Returns the token's claims.
    /// - Parameter nonce: The `nonce` sent in the authentication request; `nil` skips the check, as on refresh
    ///   (OIDC Core §12.2).
    @discardableResult
    func validate(_ idToken: String, nonce: String?, now: Date = Date()) throws -> [String: Any] {
        guard let claims = JWTPayload.claims(ofJWT: idToken), claims["sub"] is String else {
            throw OIDCError.malformedIDToken
        }

        // Step 2
        guard claims["iss"] as? String == issuer else { throw OIDCError.issuerMismatch }

        // Steps 3–5: `aud` is a string or an array of strings.
        let audiences: [String]
        switch claims["aud"] {
        case let audience as String: audiences = [audience]
        case let audience as [String]: audiences = audience
        default: throw OIDCError.audienceMismatch
        }
        guard audiences.contains(clientId) else { throw OIDCError.audienceMismatch }
        if let authorizedParty = claims["azp"] {
            guard authorizedParty as? String == clientId else { throw OIDCError.audienceMismatch }
        }

        // Step 9
        guard let exp = (claims["exp"] as? NSNumber)?.doubleValue else { throw OIDCError.malformedIDToken }
        guard now.timeIntervalSince1970 < exp + clockSkew else { throw OIDCError.expiredIDToken }

        // Step 11
        if let nonce {
            guard claims["nonce"] as? String == nonce else { throw OIDCError.nonceMismatch }
        }
        return claims
    }
}
