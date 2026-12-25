//
//  AuthorizationServerMetadata.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

/// Authorization server metadata (RFC 8414 §2).
///
/// Keys are snake_case on the wire: decode with `keyDecodingStrategy = .convertFromSnakeCase`.
public struct AuthorizationServerMetadata: Equatable, Codable, Sendable {
    public let issuer: URL?
    public let authorizationEndpoint: URL
    public let tokenEndpoint: URL
    public let revocationEndpoint: URL?
    public let codeChallengeMethodsSupported: [String]?
    /// The JWS algorithms the server accepts DPoP proofs signed with (RFC 9449 §5.1).
    public let dpopSigningAlgValuesSupported: [String]?

    public init(
        issuer: URL? = nil,
        authorizationEndpoint: URL,
        tokenEndpoint: URL,
        revocationEndpoint: URL? = nil,
        codeChallengeMethodsSupported: [String]? = nil,
        dpopSigningAlgValuesSupported: [String]? = nil
    ) {
        self.issuer = issuer
        self.authorizationEndpoint = authorizationEndpoint
        self.tokenEndpoint = tokenEndpoint
        self.revocationEndpoint = revocationEndpoint
        self.codeChallengeMethodsSupported = codeChallengeMethodsSupported
        self.dpopSigningAlgValuesSupported = dpopSigningAlgValuesSupported
    }
}

/// Where an ``OAuth2Client`` gets its ``AuthorizationServerMetadata``.
public enum MetadataSource: Sendable {
    /// Fetched from the issuer's well-known URI (RFC 8414 §3).
    case discovery(issuer: URL)
    case fixed(AuthorizationServerMetadata)
    case custom(@Sendable () async throws -> AuthorizationServerMetadata)
}

extension MetadataSource {
    /// RFC 8414 §3.1: the well-known path goes between the host and the issuer's path.
    static func discoveryURL(issuer: URL) throws -> URL {
        guard var components = URLComponents(url: issuer, resolvingAgainstBaseURL: false) else {
            throw ClientError.urlNotConvertiable
        }
        let issuerPath = components.path == "/" ? "" : components.path
        components.path = "/.well-known/oauth-authorization-server" + issuerPath
        guard let url = components.url else { throw ClientError.urlComponentNotConvertible }
        return url
    }
}
