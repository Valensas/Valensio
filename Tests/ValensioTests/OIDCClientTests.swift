//
//  OIDCClientTests.swift
//  ValensioTests
//
//  Created by Moray Baruh on 6.05.2025.
//

import Foundation
import Testing
import Valensio

/// Covers what OIDC adds on top of OAuth 2.0. The OAuth steps `OIDCClient` delegates to `OAuth2Client` are covered in
/// `OAuth2ClientTests`: `state` and error callbacks, PKCE, client authentication, and the code exchange, refresh and
/// revocation request bodies.
struct OIDCClientTests {
    private func makeClient(
        _ server: MockAuthServer,
        bearerSource: OIDCToken.BearerSource = .accessToken
    ) -> OIDCClient {
        OIDCClient(
            issuer: .httpbin,
            configuration: OIDCConfiguration(
                oauth2: OAuth2Configuration(
                    clientId: MockAuthServer.clientId,
                    appScheme: "valensio",
                    scopes: ["email", "profile"]
                ),
                bearerSource: bearerSource,
                postLogoutRedirectURI: URL(string: "valensio:/logout")
            ),
            interceptors: [server]
        )
    }

    private let signedInToken = OIDCToken(
        oauth2: OAuth2Token(accessToken: "access-1", tokenType: "Bearer", refreshToken: "refresh-1"),
        idToken: TestJWT.make(["iss": URL.httpbin.absoluteString, "sub": "user", "aud": MockAuthServer.clientId])
    )

    /// Runs the authorization response for `request` without a UI, issuing ID tokens with `nonce`.
    private func callback(
        _ client: OIDCClient,
        _ server: MockAuthServer,
        _ request: OIDCAuthorizationRequest,
        nonce: String?
    ) async throws -> OIDCToken {
        server.nonce = nonce
        return try await client.handleCallback(
            callbackURL(["code": "authorization-code", "state": request.oauth2.state]),
            for: request
        )
    }

    // MARK: Sign-in

    @Test
    @available(iOS 16.4, tvOS 16.4, macOS 13.3, watchOS 9.4, *)
    @MainActor
    func signInRequestsOpenIDWithNonce() async throws {
        let server = MockAuthServer()
        let authenticator = MockUIAuthenticator(server: server)
        let token = try await makeClient(server).signIn(using: authenticator, locales: ["tr-TR"])

        // OIDC Core §3.1.2.1
        let query = queryParameters(authenticator.authorizationURL)
        #expect(query["scope"] == "openid email profile")
        #expect(query["nonce"]?.isEmpty == false)
        #expect(query["ui_locales"] == "tr-TR")
        #expect(query["code_challenge"] != nil)

        #expect(TestJWT.claims(of: token.idToken)?["nonce"] as? String == query["nonce"])
        #expect(token.accessToken == "access-1")
        #expect(token.bearerToken == "access-1")
        // OIDC Discovery §4; one document serves the OAuth and OIDC layers.
        #expect(server.requests.map(\.path) == ["/.well-known/openid-configuration", "/token"])
    }

    @Test
    func nonceMismatchIsRejected() async throws {
        // OIDC Core §3.1.3.7
        let server = MockAuthServer()
        let client = makeClient(server)
        let request = try await client.makeAuthorizationRequest()

        await #expect(throws: OIDCError.nonceMismatch) {
            _ = try await callback(client, server, request, nonce: "replayed")
        }
    }

    @Test
    func idTokenWithoutNonceIsRejected() async throws {
        // OIDC Core §3.1.3.7
        let server = MockAuthServer()
        let client = makeClient(server)
        let request = try await client.makeAuthorizationRequest()

        await #expect(throws: OIDCError.nonceMismatch) {
            _ = try await callback(client, server, request, nonce: nil)
        }
    }

    @Test
    func responseWithoutIDTokenIsRejected() async throws {
        // OIDC Core §3.1.3.3
        let server = MockAuthServer()
        server.codeExchangeIDToken = .omitted
        let client = makeClient(server)
        let request = try await client.makeAuthorizationRequest()

        await #expect(throws: OIDCError.missingIDToken) {
            _ = try await callback(client, server, request, nonce: request.nonce)
        }
    }

    @Test
    func malformedIDTokenIsRejected() async throws {
        let server = MockAuthServer()
        server.codeExchangeIDToken = .malformed
        let client = makeClient(server)
        let request = try await client.makeAuthorizationRequest()

        await #expect(throws: OIDCError.malformedIDToken) {
            _ = try await callback(client, server, request, nonce: request.nonce)
        }
    }

    /// Signs in with ID token claims changed by `edit`.
    private func signIn(editingClaims edit: @escaping (inout [String: Any]) -> Void) async throws -> OIDCToken {
        let server = MockAuthServer()
        server.editIDTokenClaims = edit
        let client = makeClient(server)
        let request = try await client.makeAuthorizationRequest()
        return try await callback(client, server, request, nonce: request.nonce)
    }

    @Test
    func idTokenFromAnotherIssuerIsRejected() async throws {
        // OIDC Core §3.1.3.7 step 2: exact match
        await #expect(throws: OIDCError.issuerMismatch) {
            _ = try await signIn { $0["iss"] = "https://attacker.example" }
        }
        await #expect(throws: OIDCError.issuerMismatch) {
            _ = try await signIn { $0["iss"] = URL.httpbin.absoluteString + "/" }
        }
        await #expect(throws: OIDCError.issuerMismatch) {
            _ = try await signIn { $0["iss"] = nil }
        }
    }

    @Test
    func idTokenForAnotherClientIsRejected() async throws {
        // OIDC Core §3.1.3.7 step 3
        await #expect(throws: OIDCError.audienceMismatch) {
            _ = try await signIn { $0["aud"] = "other-client" }
        }
        await #expect(throws: OIDCError.audienceMismatch) {
            _ = try await signIn { $0["aud"] = ["other-client"] }
        }
        await #expect(throws: OIDCError.audienceMismatch) {
            _ = try await signIn { $0["aud"] = nil }
        }
        // Step 5
        await #expect(throws: OIDCError.audienceMismatch) {
            _ = try await signIn { $0["aud"] = [MockAuthServer.clientId, "other-client"]; $0["azp"] = "other-client" }
        }
    }

    @Test
    func idTokenWithSeveralAudiencesIsAccepted() async throws {
        let token = try await signIn { $0["aud"] = ["other-client", MockAuthServer.clientId]; $0["azp"] = MockAuthServer.clientId }
        #expect(token.accessToken == "access-1")
    }

    @Test
    func expiredIDTokenIsRejected() async throws {
        // OIDC Core §3.1.3.7 step 9
        await #expect(throws: OIDCError.expiredIDToken) {
            _ = try await signIn { $0["exp"] = Date().timeIntervalSince1970 - 120 }
        }
        await #expect(throws: OIDCError.malformedIDToken) {
            _ = try await signIn { $0["exp"] = nil }
        }
    }

    @Test
    func idTokenExpiredWithinClockSkewIsAccepted() async throws {
        let token = try await signIn { $0["exp"] = Date().timeIntervalSince1970 - 30 }
        #expect(token.accessToken == "access-1")
    }

    @Test
    func idTokenWithoutSubjectIsRejected() async throws {
        // OIDC Core §2: `sub` is required.
        await #expect(throws: OIDCError.malformedIDToken) {
            _ = try await signIn { $0["sub"] = nil }
        }
    }

    @Test
    func authenticationRequestKeepsRequiredParameters() async throws {
        // OIDC Core §3.1.2.1
        let server = MockAuthServer()
        let request = try await makeClient(server).makeAuthorizationRequest(
            additionalParameters: ["nonce": "fixed", "state": "fixed", "prompt": "login"]
        )
        let query = queryParameters(request.url)

        #expect(query["response_type"] == "code")
        #expect(query["client_id"] == MockAuthServer.clientId)
        #expect(query["redirect_uri"] == "valensio:/login")
        #expect(query["nonce"] == request.nonce)
        #expect(query["state"] == request.oauth2.state)
        #expect(request.nonce != "fixed")
        #expect(request.oauth2.state != "fixed")
        #expect(query["prompt"] == "login")
    }

    @Test
    func openIDScopeIsSentOnce() async throws {
        let server = MockAuthServer()
        let client = OIDCClient(
            issuer: .httpbin,
            configuration: OIDCConfiguration(
                oauth2: OAuth2Configuration(clientId: MockAuthServer.clientId, appScheme: "valensio", scopes: ["email", "openid"])
            ),
            interceptors: [server]
        )
        let request = try await client.makeAuthorizationRequest()

        #expect(queryParameters(request.url)["scope"] == "openid email")
    }

    @Test
    func uiLocalesDefaultToPreferredAndCanBeOmitted() async throws {
        let client = makeClient(MockAuthServer())

        let defaulted = try await client.makeAuthorizationRequest()
        let expected = ([Locale.current.identifier] + Locale.preferredLanguages).joined(separator: " ")
        #expect(queryParameters(defaulted.url)["ui_locales"] == expected)

        let omitted = try await client.makeAuthorizationRequest(locales: [])
        #expect(queryParameters(omitted.url)["ui_locales"] == nil)
    }

    @Test
    @available(iOS 16.4, tvOS 16.4, macOS 13.3, watchOS 9.4, *)
    @MainActor
    func cancelledSignInSendsNoTokenRequest() async throws {
        let server = MockAuthServer()
        let authenticator = MockUIAuthenticator(server: server)
        authenticator.error = CancellationError()

        await #expect(throws: CancellationError.self) {
            _ = try await makeClient(server).signIn(using: authenticator)
        }
        #expect(server.requests(to: "/token").isEmpty)
    }

    @Test
    func idTokenCanBeTheBearer() async throws {
        let server = MockAuthServer()
        let client = makeClient(server, bearerSource: .idToken)
        let request = try await client.makeAuthorizationRequest()
        let token = try await callback(client, server, request, nonce: request.nonce)

        let interceptor = BearerTokenInterceptor(tokenStore: OIDCTokenStore(token: token))
        let httpRequest = HttpRequest(urlRequest: URLRequest(url: URL.httpbin), body: nil)
        _ = try await interceptor.intercept(request: httpRequest) { request in
            #expect(request.urlRequest.value(forHTTPHeaderField: "Authorization") == "Bearer \(token.idToken)")
            return HttpResponse(urlResponse: URLResponse(), data: Data())
        }
    }

    // MARK: Refresh

    @Test
    func refreshKeepsIDTokenWhenOmitted() async throws {
        // OIDC Core §12.2
        let server = MockAuthServer()
        server.refreshIncludesIDToken = false
        let token = try await makeClient(server).refresh(signedInToken)

        #expect(token.accessToken == "access-2")
        #expect(token.refreshToken == "refresh-2")
        #expect(token.idToken == signedInToken.idToken)
    }

    @Test
    func refreshUsesReissuedIDToken() async throws {
        let server = MockAuthServer()
        let token = try await makeClient(server).refresh(signedInToken)

        #expect(TestJWT.claims(of: token.idToken)?["jti"] as? String == "id-2")
    }

    @Test
    func refreshedIDTokenNeedsNoNonce() async throws {
        // OIDC Core §12.2
        let server = MockAuthServer()
        server.nonce = nil
        let token = try await makeClient(server).refresh(signedInToken)

        #expect(TestJWT.claims(of: token.idToken)?["nonce"] == nil)
    }

    @Test
    func refreshedIDTokenForAnotherUserIsRejected() async throws {
        // OIDC Core §12.2
        let server = MockAuthServer()
        server.editIDTokenClaims = { $0["sub"] = "someone-else" }

        await #expect(throws: OIDCError.subjectMismatch) {
            _ = try await makeClient(server).refresh(signedInToken)
        }
    }

    @Test
    func refreshedIDTokenIsValidated() async throws {
        let server = MockAuthServer()
        server.editIDTokenClaims = { $0["iss"] = "https://attacker.example" }
        await #expect(throws: OIDCError.issuerMismatch) {
            _ = try await makeClient(server).refresh(signedInToken)
        }

        server.editIDTokenClaims = { $0["aud"] = "other-client" }
        await #expect(throws: OIDCError.audienceMismatch) {
            _ = try await makeClient(server).refresh(signedInToken)
        }

        server.editIDTokenClaims = { $0["exp"] = Date().timeIntervalSince1970 - 120 }
        await #expect(throws: OIDCError.expiredIDToken) {
            _ = try await makeClient(server).refresh(signedInToken)
        }
    }

    @Test
    func refreshKeepsRefreshTokenAndBearerSource() async throws {
        // RFC 6749 §6
        let server = MockAuthServer()
        server.refreshIncludesRefreshToken = false
        let token = try await makeClient(server, bearerSource: .idToken).refresh(signedInToken)

        #expect(token.refreshToken == "refresh-1")
        #expect(token.bearerSource == .idToken)
        #expect(token.bearerToken == token.idToken)
    }

    @Test
    func discoveryIsSharedAcrossFlows() async throws {
        let server = MockAuthServer()
        let client = makeClient(server)
        let request = try await client.makeAuthorizationRequest()
        let token = try await callback(client, server, request, nonce: request.nonce)
        _ = try await client.refresh(token)
        try await client.signOut(token: token)

        #expect(server.requests(to: "/.well-known/openid-configuration").count == 1)
    }

    // MARK: Sign-out

    @Test
    func signOutRevokesThenEndsSession() async throws {
        let server = MockAuthServer()
        try await makeClient(server).signOut(token: signedInToken)

        #expect(server.requests.map(\.path) == ["/.well-known/openid-configuration", "/revoke", "/endSession"])
        // RFC 7009 §2.1
        #expect(server.requests[1].form["token"] == "refresh-1")
        #expect(server.requests[1].form["token_type_hint"] == "refresh_token")
        // OIDC RP-Initiated Logout §2
        let query = server.requests[2].query
        #expect(query["id_token_hint"] == signedInToken.idToken)
        #expect(query["client_id"] == MockAuthServer.clientId)
        #expect(query["post_logout_redirect_uri"] == "valensio:/logout")
    }

    @Test
    func signOutWithoutProviderEndpointsThrows() async throws {
        let server = MockAuthServer()
        server.includeRevocationEndpoint = false
        server.includeEndSessionEndpoint = false

        await #expect(throws: OIDCError.noEndSessionEndpoint) {
            try await makeClient(server).signOut(token: signedInToken)
        }
    }

    @Test
    func signOutCanSkipRevocation() async throws {
        let server = MockAuthServer()
        try await makeClient(server).signOut(token: signedInToken, revokeRefreshToken: false)

        #expect(server.requests.map(\.path) == ["/.well-known/openid-configuration", "/endSession"])
    }

    @Test
    func signOutWithoutEndSessionEndpointOnlyRevokes() async throws {
        let server = MockAuthServer()
        server.includeEndSessionEndpoint = false
        try await makeClient(server).signOut(token: signedInToken)

        #expect(server.requests.map(\.path) == ["/.well-known/openid-configuration", "/revoke"])
    }

    @Test
    func signOutWithoutRevocationEndpointOnlyEndsSession() async throws {
        let server = MockAuthServer()
        server.includeRevocationEndpoint = false
        try await makeClient(server).signOut(token: signedInToken)

        #expect(server.requests.map(\.path) == ["/.well-known/openid-configuration", "/endSession"])
    }

    // MARK: Storage

    @Test
    func tokenRoundTripsAndDefaultsToAccessTokenBearer() throws {
        let token = OIDCToken(oauth2: signedInToken.oauth2, idToken: "id", bearerSource: .idToken)
        let decoded = try JSONDecoder().decode(OIDCToken.self, from: JSONEncoder().encode(token))
        #expect(decoded == token)

        let stored = #"{"accessToken":"a","tokenType":"Bearer","idToken":"id"}"#
        let legacy = try JSONDecoder().decode(OIDCToken.self, from: Data(stored.utf8))
        #expect(legacy.bearerSource == .accessToken)
    }
}

private final class OIDCTokenStore: TokenStore {
    var token: OIDCToken?

    init(token: OIDCToken?) {
        self.token = token
    }
}
