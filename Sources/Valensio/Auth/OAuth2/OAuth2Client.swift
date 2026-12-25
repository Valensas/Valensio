//
//  OAuth2Client.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation
import OSLog

/// An OAuth 2.0 client for the authorization code grant (RFC 6749 §4.1) with PKCE (RFC 7636), refresh (RFC 6749 §6)
/// and revocation (RFC 7009).
///
/// `@unchecked Sendable` only because ``HttpClient`` is not `Sendable`; all other state is immutable or actor-isolated.
public final class OAuth2Client: TokenRefresher, @unchecked Sendable {
    public let client: HttpClient
    public let configuration: OAuth2Configuration

    private let metadataSource: MetadataSource
    private let metadataCache = MetadataCache<AuthorizationServerMetadata>()
    private let logger = Logger()

    /// The client's decoder must use `keyDecodingStrategy = .convertFromSnakeCase`; its encoder must form-encode.
    public init(client: HttpClient, configuration: OAuth2Configuration, metadata: MetadataSource) {
        self.client = client
        self.configuration = configuration
        self.metadataSource = metadata
    }

    public convenience init(
        configuration: OAuth2Configuration,
        metadata: MetadataSource,
        interceptors: [any HttpInterceptor] = []
    ) {
        self.init(client: Self.makeHttpClient(interceptors: interceptors), configuration: configuration, metadata: metadata)
    }

    /// JSON responses with snake_case keys, form-encoded requests (RFC 6749 §4.1.3).
    public static func makeHttpClient(interceptors: [any HttpInterceptor] = []) -> HttpClient {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return HttpClient(decoder: decoder, encoder: URLFormEncoder(), interceptors: interceptors)
    }

    // MARK: Metadata

    public func metadata() async throws -> AuthorizationServerMetadata {
        switch metadataSource {
        case .fixed(let metadata):
            return metadata
        case .custom(let load):
            return try await metadataCache.value(load: load)
        case .discovery(let issuer):
            let client = UncheckedSendable(client)
            return try await metadataCache.value {
                try await client.value.request(method: .get, url: MetadataSource.discoveryURL(issuer: issuer))
            }
        }
    }

    // MARK: Authorization code grant

    /// Builds the authorization request URL (RFC 6749 §4.1.1) with `state` (§10.12) and the PKCE challenge
    /// (RFC 7636 §4.3).
    public func makeAuthorizationRequest(
        scopes: [String]? = nil,
        additionalParameters: [String: String] = [:]
    ) async throws -> AuthorizationRequest {
        let metadata = try await metadata()
        guard var components = URLComponents(url: metadata.authorizationEndpoint, resolvingAgainstBaseURL: false) else {
            throw ClientError.urlNotConvertiable
        }

        let state = PKCE.randomURLSafeString(byteCount: 16)
        let pkce = configuration.usePKCE ? PKCE.generate() : nil

        var parameters = additionalParameters
        parameters["response_type"] = "code"
        parameters["client_id"] = configuration.clientId
        parameters["redirect_uri"] = configuration.redirectURI.absoluteString
        parameters["state"] = state
        let scopes = scopes ?? configuration.scopes
        if !scopes.isEmpty {
            parameters["scope"] = scopes.joined(separator: " ") // RFC 6749 §3.3
        }
        if let pkce {
            parameters["code_challenge"] = pkce.codeChallenge
            parameters["code_challenge_method"] = PKCE.method
        }
        try await requireSupportedDPoPAlgorithm(metadata)
        if let dpop = configuration.dpop, dpop.bindsAuthorizationCode {
            parameters["dpop_jkt"] = try await dpop.proofFactory.publicJWK().thumbprint // RFC 9449 §10
        }

        components.queryItems = (components.queryItems ?? []) + parameters
            .sorted { $0.key < $1.key }
            .map { URLQueryItem(name: $0.key, value: $0.value) }
        guard let url = components.url else {
            throw ClientError.urlComponentNotConvertible
        }
        return AuthorizationRequest(url: url, redirectURI: configuration.redirectURI, state: state, pkce: pkce)
    }

    /// Validates the authorization response (RFC 6749 §4.1.2) and returns its code.
    public func authorizationCode(from callbackURL: URL, for request: AuthorizationRequest) throws -> String {
        let items = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ name: String) -> String? { items.first { $0.name == name }?.value }

        guard value("state") == request.state else {
            logger.warning("Authorization response state does not match the request")
            throw OAuth2Error.stateMismatch
        }
        if let error = value("error") {
            throw OAuth2Error.authorizationDenied(
                OAuth2ErrorResponse(error: error, errorDescription: value("error_description"), errorURI: value("error_uri"))
            )
        }
        guard let code = value("code") else {
            throw OAuth2Error.missingAuthorizationCode
        }
        return code
    }

    /// Exchanges an authorization code for a token (RFC 6749 §4.1.3, RFC 7636 §4.5).
    public func exchangeCode<Token: Decodable>(
        _ code: String,
        for request: AuthorizationRequest,
        as type: Token.Type = OAuth2Token.self
    ) async throws -> Token {
        var parameters = [
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": request.redirectURI.absoluteString
        ]
        parameters["code_verifier"] = request.pkce?.codeVerifier
        return try await requestToken(parameters: parameters)
    }

    public func handleCallback(_ callbackURL: URL, for request: AuthorizationRequest) async throws -> OAuth2Token {
        try await exchangeCode(authorizationCode(from: callbackURL, for: request), for: request)
    }

    @available(iOS 16.4, *)
    @available(tvOS 16.4, *)
    @available(macOS 13.3, *)
    @available(watchOS 9.4, *)
    @MainActor
    public func authorize(
        using authenticator: UIAuthenticator,
        scopes: [String]? = nil,
        additionalParameters: [String: String] = [:]
    ) async throws -> OAuth2Token {
        let request = try await makeAuthorizationRequest(scopes: scopes, additionalParameters: additionalParameters)
        return try await handleCallback(present(request, using: authenticator), for: request)
    }

    @available(iOS 16.4, *)
    @available(tvOS 16.4, *)
    @available(macOS 13.3, *)
    @available(watchOS 9.4, *)
    @MainActor
    func present(_ request: AuthorizationRequest, using authenticator: UIAuthenticator) async throws -> URL {
        guard let scheme = request.redirectURI.scheme else { throw ClientError.urlNotConvertiable }
        return try await authenticator.authenticate(
            using: request.url,
            callbackURLScheme: scheme,
            preferredBrowserSession: .shared
        )
    }

    // MARK: Refresh

    /// RFC 6749 §6
    public func refresh(_ credential: OAuth2Token) async throws -> OAuth2Token {
        guard let refreshToken = credential.refreshToken else { throw AuthError.missingRefreshToken }
        let token: OAuth2Token = try await refresh(refreshToken: refreshToken)
        return token.keepingRefreshToken(of: credential)
    }

    /// RFC 6749 §6
    public func refresh<Token: Decodable>(refreshToken: String, as type: Token.Type = Token.self) async throws -> Token {
        try await requestToken(parameters: ["grant_type": "refresh_token", "refresh_token": refreshToken])
    }

    // MARK: Token endpoint

    /// Sends a token request with client authentication (RFC 6749 §2.3) and decodes the response (§5.1). An error
    /// response (§5.2) is thrown as ``HttpStatusError``; read it with ``OAuth2ErrorResponse/init(_:)``.
    ///
    /// With ``DPoPOptions/requiresBoundTokens``, a response whose `token_type` isn't `DPoP` throws
    /// ``DPoPError/tokenNotBound(tokenType:)`` (RFC 9449 §5).
    ///
    /// With ``OAuth2Configuration/dpop``, a server whose `dpop_signing_alg_values_supported` (RFC 9449 §5.1) leaves out
    /// the key's algorithm throws ``DPoPError/unsupportedAlgorithm(algorithm:serverAlgorithms:)`` before anything is
    /// sent.
    public func requestToken<Token: Decodable>(
        parameters: [String: String],
        as type: Token.Type = Token.self
    ) async throws -> Token {
        let metadata = try await metadata()
        try await requireSupportedDPoPAlgorithm(metadata)
        var body = parameters
        var headers: [String: String] = [:]
        configuration.clientAuthentication.apply(clientId: configuration.clientId, body: &body, headers: &headers)
        let response: TokenResponse<Token> = try await client.request(
            method: .post,
            url: metadata.tokenEndpoint,
            body: body,
            headers: headers
        )
        if let dpop = configuration.dpop, dpop.requiresBoundTokens {
            try DPoPError.requireBoundToken(tokenType: response.tokenType)
        }
        return response.token
    }

    /// Throws when the server lists the algorithms it accepts DPoP proofs signed with (RFC 9449 §5.1) and the key's
    /// isn't one of them. A server listing none accepts any.
    private func requireSupportedDPoPAlgorithm(_ metadata: AuthorizationServerMetadata) async throws {
        guard let dpop = configuration.dpop, let supported = metadata.dpopSigningAlgValuesSupported else { return }
        let algorithm = try await dpop.proofFactory.algorithm()
        guard supported.contains(algorithm) else {
            throw DPoPError.unsupportedAlgorithm(algorithm: algorithm, serverAlgorithms: supported)
        }
    }

    // MARK: Revocation

    /// RFC 7009 §2.1
    public func revoke(_ token: String, hint: TokenTypeHint? = nil) async throws {
        guard let endpoint = try await metadata().revocationEndpoint else {
            throw OAuth2Error.noRevocationEndpoint
        }
        var body = ["token": token]
        body["token_type_hint"] = hint?.rawValue
        var headers: [String: String] = [:]
        configuration.clientAuthentication.apply(clientId: configuration.clientId, body: &body, headers: &headers)
        try await client.request(method: .post, url: endpoint, body: body, headers: headers)
    }
}

/// A token response decoded as `Token`, with its `token_type` read too, whatever `Token` keeps of it.
private struct TokenResponse<Token: Decodable>: Decodable {
    let token: Token
    let tokenType: String?

    private enum CodingKeys: String, CodingKey {
        case tokenType // `token_type`, with `.convertFromSnakeCase`
    }

    init(from decoder: any Decoder) throws {
        token = try Token(from: decoder)
        tokenType = try decoder.container(keyedBy: CodingKeys.self).decodeIfPresent(String.self, forKey: .tokenType)
    }
}

/// Lets a non-`Sendable` value cross into a `@Sendable` closure owned by a type that is already `@unchecked Sendable`.
struct UncheckedSendable<Value>: @unchecked Sendable {
    let value: Value
    init(_ value: Value) { self.value = value }
}
