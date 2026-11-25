//
//  OIDCProviderMetadata.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

/// OpenID Provider metadata (OIDC Discovery §3): the OAuth fields (RFC 8414 §2) plus the OIDC ones, from one document.
public struct OIDCProviderMetadata: Equatable, Codable, Sendable {
    public let oauth2: AuthorizationServerMetadata
    public let userinfoEndpoint: URL?
    /// OIDC RP-Initiated Logout §2.1
    public let endSessionEndpoint: URL?

    public init(oauth2: AuthorizationServerMetadata, userinfoEndpoint: URL? = nil, endSessionEndpoint: URL? = nil) {
        self.oauth2 = oauth2
        self.userinfoEndpoint = userinfoEndpoint
        self.endSessionEndpoint = endSessionEndpoint
    }

    enum CodingKeys: String, CodingKey {
        case userinfoEndpoint, endSessionEndpoint
    }

    public init(from decoder: any Decoder) throws {
        oauth2 = try AuthorizationServerMetadata(from: decoder)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        userinfoEndpoint = try container.decodeIfPresent(URL.self, forKey: .userinfoEndpoint)
        endSessionEndpoint = try container.decodeIfPresent(URL.self, forKey: .endSessionEndpoint)
    }

    public func encode(to encoder: any Encoder) throws {
        try oauth2.encode(to: encoder)
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(userinfoEndpoint, forKey: .userinfoEndpoint)
        try container.encodeIfPresent(endSessionEndpoint, forKey: .endSessionEndpoint)
    }
}
