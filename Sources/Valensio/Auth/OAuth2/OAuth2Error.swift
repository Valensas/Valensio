//
//  OAuth2Error.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

public enum OAuth2Error: Error, Equatable {
    /// RFC 6749 §10.12
    case stateMismatch
    case missingAuthorizationCode
    /// RFC 6749 §4.1.2.1
    case authorizationDenied(OAuth2ErrorResponse)
    case noRevocationEndpoint
}
