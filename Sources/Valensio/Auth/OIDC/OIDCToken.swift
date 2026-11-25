//
//  OIDCToken.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

/// A token response with an ID token (OIDC Core §3.1.3.3). Encoded flat, like the token response itself.
public struct OIDCToken: Equatable, Codable, Sendable, BearerCredential {
    /// Which token is sent to resource servers. RFC 6750 expects the access token; some backends take the ID token.
    public enum BearerSource: String, Codable, Sendable {
        case accessToken
        case idToken
    }

    public var oauth2: OAuth2Token
    public var idToken: String
    public var bearerSource: BearerSource

    public init(oauth2: OAuth2Token, idToken: String, bearerSource: BearerSource = .accessToken) {
        self.oauth2 = oauth2
        self.idToken = idToken
        self.bearerSource = bearerSource
    }

    public var accessToken: String { oauth2.accessToken }
    public var refreshToken: String? { oauth2.refreshToken }

    public var bearerToken: String {
        switch bearerSource {
        case .accessToken: oauth2.accessToken
        case .idToken: idToken
        }
    }

    enum CodingKeys: String, CodingKey {
        case idToken, bearerSource
    }

    public init(from decoder: any Decoder) throws {
        oauth2 = try OAuth2Token(from: decoder)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        idToken = try container.decode(String.self, forKey: .idToken)
        bearerSource = try container.decodeIfPresent(BearerSource.self, forKey: .bearerSource) ?? .accessToken
    }

    public func encode(to encoder: any Encoder) throws {
        try oauth2.encode(to: encoder)
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(idToken, forKey: .idToken)
        try container.encode(bearerSource, forKey: .bearerSource)
    }
}

/// A token endpoint response whose `id_token` may be missing (OIDC Core §12.2).
struct OIDCTokenResponse: Decodable {
    let oauth2: OAuth2Token
    let idToken: String?

    enum CodingKeys: String, CodingKey {
        case idToken
    }

    init(from decoder: any Decoder) throws {
        oauth2 = try OAuth2Token(from: decoder)
        idToken = try decoder.container(keyedBy: CodingKeys.self).decodeIfPresent(String.self, forKey: .idToken)
    }
}
