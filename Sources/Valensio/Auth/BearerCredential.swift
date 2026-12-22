//
//  BearerCredential.swift
//  Valensio
//
//  Created by Ahmet Geymen on 19.11.2026.
//

import Foundation

/// A credential sent as `Authorization: Bearer <bearerToken>` (RFC 6750 §2.1).
public protocol BearerCredential: Sendable {
    var bearerToken: String { get }
    var refreshToken: String? { get }
}
