//
//  TokenRefresher.swift
//  Valensio
//
//  Created by Ahmet Geymen on 24.12.2026.
//

import Foundation

/// Refreshes a credential using its refresh token. ``OAuth2Client`` and ``OIDCClient`` conform to it, so either can
/// drive a ``RefreshTokenInterceptor``.
public protocol TokenRefresher<Credential>: Sendable {
    associatedtype Credential: BearerCredential
    /// Returns a new credential for `credential` using its refresh token (RFC 6749 §6).
    func refresh(_ credential: Credential) async throws -> Credential
}
