//
//  AuthorizationRequest.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

/// An authorization request (RFC 6749 §4.1.1) and what is needed to validate its response.
public struct AuthorizationRequest: Equatable, Sendable {
    public let url: URL
    public let redirectURI: URL
    public let state: String
    public let pkce: PKCE?

    public init(url: URL, redirectURI: URL, state: String, pkce: PKCE?) {
        self.url = url
        self.redirectURI = redirectURI
        self.state = state
        self.pkce = pkce
    }
}

/// RFC 7009 §2.1
public enum TokenTypeHint: String, Sendable {
    case accessToken = "access_token"
    case refreshToken = "refresh_token"
}
