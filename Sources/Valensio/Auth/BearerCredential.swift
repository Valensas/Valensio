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

/// A credential that knows when its access token expires, so ``RefreshTokenInterceptor`` can refresh it before sending
/// it (see ``ProactiveRefreshPolicy/expiresAt(leeway:)``).
///
/// Count `expiresAt` on the device's clock from when the token was received (receipt time + `expires_in`, RFC 6749
/// §5.1): the device's clock being off from the server's then doesn't matter.
public protocol ExpiringCredential: BearerCredential {
    /// When the access token expires, or `nil` when unknown: then it is only refreshed after the server rejects it.
    var expiresAt: Date? { get }
}
