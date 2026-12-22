//
//  OAuth2ClientTests.swift
//  ValensioTests
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation
import Testing
import Valensio

struct OAuth2ClientTests {
    private func makeClient(
        _ server: MockAuthServer,
        authentication: ClientAuthentication = .none,
        usePKCE: Bool = true,
        issuer: URL = .httpbin
    ) -> OAuth2Client {
        OAuth2Client(
            configuration: OAuth2Configuration(
                clientId: MockAuthServer.clientId,
                clientAuthentication: authentication,
                appScheme: "valensio",
                scopes: ["read", "write"],
                usePKCE: usePKCE
            ),
            metadata: .discovery(issuer: issuer),
            interceptors: [server]
        )
    }

    // MARK: PKCE

    @Test
    func pkceChallengeMatchesSpecExample() {
        // RFC 7636 Appendix B
        let pkce = PKCE(codeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        #expect(pkce.codeChallenge == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }

    @Test
    func generatedVerifierIsValid() {
        // RFC 7636 §4.1
        let verifier = PKCE.generate().codeVerifier
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        #expect((43...128).contains(verifier.count))
        #expect(verifier.unicodeScalars.allSatisfy(unreserved.contains))
        #expect(verifier != PKCE.generate().codeVerifier)
    }

    // MARK: Authorization request

    @Test
    func authorizationRequestCarriesStateAndChallenge() async throws {
        let server = MockAuthServer()
        let request = try await makeClient(server).makeAuthorizationRequest()
        let query = queryParameters(request.url)

        // RFC 6749 §4.1.1, RFC 7636 §4.3
        #expect(request.url.path == "/authorize")
        #expect(query["response_type"] == "code")
        #expect(query["client_id"] == MockAuthServer.clientId)
        #expect(query["redirect_uri"] == "valensio:/login")
        #expect(query["scope"] == "read write")
        #expect(query["state"] == request.state)
        #expect(query["code_challenge"] == request.pkce?.codeChallenge)
        #expect(query["code_challenge_method"] == "S256")
    }

    @Test
    func discoveryInsertsWellKnownBeforeIssuerPath() async throws {
        // RFC 8414 §3.1
        let server = MockAuthServer()
        _ = try await makeClient(server, issuer: URL.httpbin.appendingPathComponent("tenant")).metadata()
        #expect(server.requests.map(\.path) == ["/.well-known/oauth-authorization-server/tenant"])
    }

    @Test
    func concurrentCallsFetchMetadataOnce() async throws {
        let server = MockAuthServer()
        server.discoveryDelay = 0.05
        let client = makeClient(server)

        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<5 {
                group.addTask { _ = try await client.metadata() }
            }
            try await group.waitForAll()
        }
        _ = try await client.metadata()

        #expect(server.requests.count == 1)
    }

    @Test
    func fixedMetadataIsNotFetched() async throws {
        let server = MockAuthServer()
        let metadata = AuthorizationServerMetadata(
            authorizationEndpoint: URL.httpbin.appendingPathComponent("authorize"),
            tokenEndpoint: URL.httpbin.appendingPathComponent("token")
        )
        let client = OAuth2Client(
            configuration: OAuth2Configuration(clientId: MockAuthServer.clientId, appScheme: "valensio"),
            metadata: .fixed(metadata),
            interceptors: [server]
        )

        _ = try await client.refresh(OAuth2Token(accessToken: "a", tokenType: "Bearer", refreshToken: "refresh-1"))

        #expect(server.requests.map(\.path) == ["/token"])
    }

    // MARK: Authorization response

    @Test
    @available(iOS 16.4, tvOS 16.4, macOS 13.3, watchOS 9.4, *)
    @MainActor
    func authorizeExchangesCodeWithVerifier() async throws {
        let server = MockAuthServer()
        let authenticator = MockUIAuthenticator(server: server)
        let token = try await makeClient(server).authorize(using: authenticator)

        #expect(token.accessToken == "access-1")
        #expect(token.bearerToken == "access-1")
        #expect(token.refreshToken == "refresh-1")

        // RFC 6749 §4.1.3, RFC 7636 §4.5
        let challenge = queryParameters(authenticator.authorizationURL)["code_challenge"]
        let form = try #require(server.requests(to: "/token").first).form
        #expect(form["grant_type"] == "authorization_code")
        #expect(form["code"] == "authorization-code")
        #expect(form["redirect_uri"] == "valensio:/login")
        #expect(form["code_verifier"].map { PKCE(codeVerifier: $0).codeChallenge } == challenge)
    }

    @Test
    func withoutPKCENoChallengeIsSent() async throws {
        let server = MockAuthServer()
        let client = makeClient(server, usePKCE: false)
        let request = try await client.makeAuthorizationRequest()

        _ = try await client.handleCallback(callbackURL(["code": "authorization-code", "state": request.state]), for: request)

        #expect(request.pkce == nil)
        #expect(queryParameters(request.url)["code_challenge"] == nil)
        #expect(server.requests(to: "/token").first?.form["code_verifier"] == nil)
    }

    @Test
    func stateMismatchIsRejected() async throws {
        // RFC 6749 §10.12
        let server = MockAuthServer()
        let client = makeClient(server)
        let request = try await client.makeAuthorizationRequest()

        await #expect(throws: OAuth2Error.stateMismatch) {
            _ = try await client.handleCallback(callbackURL(["code": "authorization-code", "state": "forged"]), for: request)
        }
        #expect(server.requests(to: "/token").isEmpty)
    }

    @Test
    func errorResponseIsThrown() async throws {
        // RFC 6749 §4.1.2.1
        let server = MockAuthServer()
        let client = makeClient(server)
        let request = try await client.makeAuthorizationRequest()
        let callback = callbackURL(["error": "access_denied", "error_description": "User cancelled", "state": request.state])

        await #expect(throws: OAuth2Error.authorizationDenied(.init(error: "access_denied", errorDescription: "User cancelled"))) {
            _ = try await client.handleCallback(callback, for: request)
        }
    }

    @Test
    func missingCodeIsRejected() async throws {
        let server = MockAuthServer()
        let client = makeClient(server)
        let request = try await client.makeAuthorizationRequest()

        await #expect(throws: OAuth2Error.missingAuthorizationCode) {
            _ = try await client.handleCallback(callbackURL(["state": request.state]), for: request)
        }
    }

    // MARK: Client authentication (RFC 6749 §2.3.1)

    private func refreshRequest(_ authentication: ClientAuthentication) async throws -> MockAuthServer.Request {
        let server = MockAuthServer()
        _ = try await makeClient(server, authentication: authentication)
            .refresh(OAuth2Token(accessToken: "a", tokenType: "Bearer", refreshToken: "refresh-1"))
        return try #require(server.requests(to: "/token").first)
    }

    @Test
    func publicClientSendsOnlyClientId() async throws {
        let request = try await refreshRequest(.none)
        #expect(request.form["client_id"] == MockAuthServer.clientId)
        #expect(request.form["client_secret"] == nil)
        #expect(request.headers["Authorization"] == nil)
    }

    @Test
    func basicAuthenticationFormEncodesCredentials() async throws {
        let request = try await refreshRequest(.clientSecretBasic("s e/cret"))
        let expected = "Basic " + Data("client-id:s+e%2Fcret".utf8).base64EncodedString()
        #expect(request.headers["Authorization"] == expected)
        #expect(request.form["client_id"] == nil)
        #expect(request.form["client_secret"] == nil)
    }

    @Test
    func postAuthenticationSendsSecretInBody() async throws {
        let request = try await refreshRequest(.clientSecretPost("secret"))
        #expect(request.form["client_id"] == MockAuthServer.clientId)
        #expect(request.form["client_secret"] == "secret")
        #expect(request.headers["Authorization"] == nil)
    }

    // MARK: Refresh

    @Test
    func refreshKeepsRefreshTokenWhenNotReissued() async throws {
        // RFC 6749 §6
        let server = MockAuthServer()
        server.refreshIncludesRefreshToken = false
        let token = try await makeClient(server)
            .refresh(OAuth2Token(accessToken: "a", tokenType: "Bearer", refreshToken: "refresh-1"))

        #expect(token.accessToken == "access-2")
        #expect(token.refreshToken == "refresh-1")
        #expect(server.requests(to: "/token").first?.form["grant_type"] == "refresh_token")
        #expect(server.requests(to: "/token").first?.form["refresh_token"] == "refresh-1")
    }

    // MARK: Revocation (RFC 7009 §2.1)

    @Test
    func revokeSendsTokenAndHint() async throws {
        let server = MockAuthServer()
        try await makeClient(server).revoke("refresh-1", hint: .refreshToken)

        let request = try #require(server.requests(to: "/revoke").first)
        #expect(request.method == "POST")
        #expect(request.form["token"] == "refresh-1")
        #expect(request.form["token_type_hint"] == "refresh_token")
        #expect(request.form["client_id"] == MockAuthServer.clientId)
    }

    @Test
    func revokeWithoutEndpointThrows() async throws {
        let server = MockAuthServer()
        server.includeRevocationEndpoint = false

        await #expect(throws: OAuth2Error.noRevocationEndpoint) {
            try await makeClient(server).revoke("refresh-1")
        }
    }
}
