//
//  OAuth2Token.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

/// An access token response (RFC 6749 §5.1).
public struct OAuth2Token: Equatable, Codable, Sendable, BearerCredential {
    public var accessToken: String
    public var tokenType: String
    public var expiresIn: Int?
    public var refreshToken: String?
    public var scope: String?
    /// Not part of RFC 6749; sent by some servers (e.g. Keycloak).
    public var refreshExpiresIn: Int?

    public init(
        accessToken: String,
        tokenType: String,
        expiresIn: Int? = nil,
        refreshToken: String? = nil,
        scope: String? = nil,
        refreshExpiresIn: Int? = nil
    ) {
        self.accessToken = accessToken
        self.tokenType = tokenType
        self.expiresIn = expiresIn
        self.refreshToken = refreshToken
        self.scope = scope
        self.refreshExpiresIn = refreshExpiresIn
    }

    public var bearerToken: String { accessToken }

    /// RFC 6749 §6: the server may not issue a new refresh token, the client keeps the previous one.
    func keepingRefreshToken(of previous: OAuth2Token) -> OAuth2Token {
        var token = self
        if token.refreshToken == nil {
            token.refreshToken = previous.refreshToken
        }
        return token
    }
}
