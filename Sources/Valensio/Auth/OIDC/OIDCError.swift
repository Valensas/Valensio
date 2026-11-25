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
    /// OIDC Core §3.1.3.7
    case nonceMismatch
    case noEndSessionEndpoint
}
