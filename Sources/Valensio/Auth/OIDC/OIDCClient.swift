//
//  OIDCClient.swift
//  Valensio
//
//  Created by Moray Baruh on 25.02.2025.
//

import Foundation

/// An OpenID Connect relying party built on ``OAuth2Client``: discovery, `openid` scope, `nonce`, ID token and
/// RP-initiated logout.
///
/// `@unchecked Sendable` only because ``HttpClient`` is not `Sendable`; all other state is immutable or actor-isolated.
public final class OIDCClient: TokenRefresher, @unchecked Sendable {
    public let issuer: URL
    public let configuration: OIDCConfiguration
    public let oauth2: OAuth2Client
    public var client: HttpClient { oauth2.client }

    private let discovery: Discovery

    /// The client's decoder must use `keyDecodingStrategy = .convertFromSnakeCase`; its encoder must form-encode.
    public init(client: HttpClient, issuer: URL, configuration: OIDCConfiguration) {
        let discovery = Discovery(client: client, issuer: issuer)
        self.issuer = issuer
        self.configuration = configuration
        self.discovery = discovery
        // One discovery document serves both layers.
        self.oauth2 = OAuth2Client(
            client: client,
            configuration: configuration.oauth2,
            metadata: .custom { try await discovery.metadata().oauth2 }
        )
    }

    public convenience init(issuer: URL, configuration: OIDCConfiguration, interceptors: [any HttpInterceptor] = []) {
        self.init(
            client: OAuth2Client.makeHttpClient(interceptors: interceptors),
            issuer: issuer,
            configuration: configuration
        )
    }

    public func metadata() async throws -> OIDCProviderMetadata {
        try await discovery.metadata()
    }

    // MARK: Sign-in

    /// - Parameter locales: `ui_locales`; defaults to the current and preferred locales, `[]` omits it.
    public func makeAuthorizationRequest(
        locales: [String]? = nil,
        additionalParameters: [String: String] = [:]
    ) async throws -> OIDCAuthorizationRequest {
        // OIDC Core §15.5.2
        let nonce = PKCE.randomURLSafeString(byteCount: 16)
        var parameters = additionalParameters
        parameters["nonce"] = nonce
        let locales = locales ?? ([Locale.current.identifier] + Locale.preferredLanguages)
        if !locales.isEmpty {
            parameters["ui_locales"] = locales.joined(separator: " ")
        }

        // OIDC Core §3.1.2.1
        let scopes = ["openid"] + configuration.oauth2.scopes.filter { $0 != "openid" }
        let request = try await oauth2.makeAuthorizationRequest(scopes: scopes, additionalParameters: parameters)
        return OIDCAuthorizationRequest(oauth2: request, nonce: nonce)
    }

    public func handleCallback(_ callbackURL: URL, for request: OIDCAuthorizationRequest) async throws -> OIDCToken {
        let code = try oauth2.authorizationCode(from: callbackURL, for: request.oauth2)
        let response = try await oauth2.exchangeCode(code, for: request.oauth2, as: OIDCTokenResponse.self)
        guard let idToken = response.idToken else { throw OIDCError.missingIDToken }
        try await idTokenValidator().validate(idToken, nonce: request.nonce)
        return OIDCToken(oauth2: response.oauth2, idToken: idToken, bearerSource: configuration.bearerSource)
    }

    @available(iOS 16.4, *)
    @available(tvOS 16.4, *)
    @available(macOS 13.3, *)
    @available(watchOS 9.4, *)
    @MainActor
    public func signIn(using authenticator: UIAuthenticator, locales: [String]? = nil) async throws -> OIDCToken {
        let request = try await makeAuthorizationRequest(locales: locales)
        return try await handleCallback(oauth2.present(request.oauth2, using: authenticator), for: request)
    }

    /// Checks the ID token against the discovered issuer, falling back to the configured one (OIDC Discovery §3).
    private func idTokenValidator() async throws -> IDTokenValidator {
        let metadata = try await metadata()
        return IDTokenValidator(
            issuer: (metadata.oauth2.issuer ?? issuer).absoluteString,
            clientId: configuration.oauth2.clientId,
            clockSkew: configuration.idTokenClockSkew
        )
    }

    // MARK: Refresh

    /// RFC 6749 §6; OIDC Core §12.2: a missing `id_token` keeps the previous one. A new one is validated like at
    /// sign-in, without a `nonce`, and must be for the same user.
    public func refresh(_ credential: OIDCToken) async throws -> OIDCToken {
        guard let refreshToken = credential.refreshToken else { throw AuthError.missingRefreshToken }
        let response: OIDCTokenResponse = try await oauth2.refresh(refreshToken: refreshToken)
        if let idToken = response.idToken {
            let claims = try await idTokenValidator().validate(idToken, nonce: nil)
            let previousSubject = JWTPayload.claims(ofJWT: credential.idToken)?["sub"] as? String
            guard claims["sub"] as? String == previousSubject else { throw OIDCError.subjectMismatch }
        }
        return OIDCToken(
            oauth2: response.oauth2.keepingRefreshToken(of: credential.oauth2),
            idToken: response.idToken ?? credential.idToken,
            bearerSource: configuration.bearerSource
        )
    }

    // MARK: Sign-out

    /// Revokes the refresh token (RFC 7009) when the provider supports it, then ends the session at the provider
    /// (OIDC RP-Initiated Logout §2).
    public func signOut(token: OIDCToken, revokeRefreshToken: Bool = true) async throws {
        let metadata = try await metadata()

        var revoked = false
        if revokeRefreshToken, metadata.oauth2.revocationEndpoint != nil, let refreshToken = token.refreshToken {
            try await oauth2.revoke(refreshToken, hint: .refreshToken)
            revoked = true
        }

        guard let endSessionEndpoint = metadata.endSessionEndpoint else {
            if revoked { return }
            throw OIDCError.noEndSessionEndpoint
        }
        var params = [
            "id_token_hint": [token.idToken],
            "client_id": [configuration.oauth2.clientId]
        ]
        if let postLogoutRedirectURI = configuration.postLogoutRedirectURI {
            params["post_logout_redirect_uri"] = [postLogoutRedirectURI.absoluteString]
        }
        try await client.request(method: .get, url: endSessionEndpoint, params: params)
    }
}

private final class Discovery: @unchecked Sendable {
    let client: HttpClient
    let issuer: URL
    let cache = MetadataCache<OIDCProviderMetadata>()

    init(client: HttpClient, issuer: URL) {
        self.client = client
        self.issuer = issuer
    }

    /// OIDC Discovery §4
    func metadata() async throws -> OIDCProviderMetadata {
        try await cache.value { [self] in
            try await client.request(method: .get, url: issuer.appendingPathComponent(".well-known/openid-configuration"))
        }
    }
}
