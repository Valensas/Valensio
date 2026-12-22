//
//  OIDCConfiguration.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

public struct OIDCConfiguration: Sendable {
    /// `openid` is always requested in addition to `oauth2.scopes` (OIDC Core §3.1.2.1).
    public var oauth2: OAuth2Configuration
    public var bearerSource: OIDCToken.BearerSource
    /// OIDC RP-Initiated Logout §2
    public var postLogoutRedirectURI: URL?
    /// Allowance, in seconds, for clock differences when checking the ID token's `exp`.
    public var idTokenClockSkew: TimeInterval

    public init(
        oauth2: OAuth2Configuration,
        bearerSource: OIDCToken.BearerSource = .accessToken,
        postLogoutRedirectURI: URL? = nil,
        idTokenClockSkew: TimeInterval = 60
    ) {
        self.oauth2 = oauth2
        self.bearerSource = bearerSource
        self.postLogoutRedirectURI = postLogoutRedirectURI
        self.idTokenClockSkew = idTokenClockSkew
    }
}

/// An authentication request (OIDC Core §3.1.2.1) and its `nonce`.
public struct OIDCAuthorizationRequest: Equatable, Sendable {
    public let oauth2: AuthorizationRequest
    public let nonce: String

    public var url: URL { oauth2.url }

    public init(oauth2: AuthorizationRequest, nonce: String) {
        self.oauth2 = oauth2
        self.nonce = nonce
    }
}
