//
//  OIDCError.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

public enum OIDCError: Error, Equatable {
    /// OIDC Core §3.1.3.3
    case missingIDToken
    case malformedIDToken
    /// OIDC Core §3.1.3.7 step 2: `iss` is not the provider's issuer identifier.
    case issuerMismatch
    /// OIDC Core §3.1.3.7 steps 3–5: `aud` does not contain the client ID, or `azp` is not the client ID.
    case audienceMismatch
    /// OIDC Core §3.1.3.7 step 9
    case expiredIDToken
    /// OIDC Core §3.1.3.7 step 11
    case nonceMismatch
    /// OIDC Core §12.2: a refreshed ID token is for a different user.
    case subjectMismatch
    case noEndSessionEndpoint
}
