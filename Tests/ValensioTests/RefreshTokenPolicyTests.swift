//
//  RefreshTokenPolicyTests.swift
//  ValensioTests
//

import Foundation
import Valensio
import Testing

/// Covers `RefreshTokenConfiguration` and the single-flight / stale-token behaviour of `RefreshTokenInterceptor`.
struct RefreshTokenPolicyTests {
    private let request = HttpRequest(urlRequest: URLRequest(url: URL.httpbin), body: nil)
    private let ok = HttpResponse(urlResponse: URLResponse(), data: Data())

    /// The settings apps use to match the standard OAuth refresh rules.
    private let oauthConfiguration = RefreshTokenConfiguration(
        refreshTrigger: .invalidTokenChallenge,
        signOutPolicy: .onInvalidGrant,
        signOutOnUnauthorizedAfterRefresh: false,
        retryPolicy: RetryPolicy(maxRetries: 2, initialDelay: 0.01)
    )

    private static func status(_ code: Int, body: String = "", headers: [String: String] = [:]) -> HttpStatusError {
        HttpStatusError(status: code, data: Data(body.utf8), headers: headers)
    }

    private static let invalidToken = status(401, headers: ["www-authenticate": #"Bearer realm="api", error="invalid_token", error_description="expired""#])
    private static let invalidGrant = status(400, body: #"{"error":"invalid_grant","error_description":"used"}"#)

    /// Fails with `failure` while the store holds the old token, succeeds otherwise.
    private func chain(_ store: SingleTokenStore<OAuth2Token>, failure: HttpStatusError = Self.invalidToken) -> (HttpRequest) async throws -> HttpResponse {
        { [ok] _ in
            if await store.token == MockTokens.oldToken { throw failure }
            return ok
        }
    }

    // MARK: Retry policy

    @Test
    func retriesRefreshOn503() async throws {
        let refresher = MockTokenRefresher(results: [.failure(Self.status(503)), .failure(Self.status(503)), .success(MockTokens.newToken)])
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        _ = try await interceptor.intercept(request: request, chain: chain(store))

        #expect(await refresher.callCount == 3)
        #expect(await store.token == MockTokens.newToken)
    }

    @Test
    func stopsRetryingAfterMaxRetriesAndKeepsSession() async throws {
        let refresher = MockTokenRefresher(results: [.failure(Self.status(503))])
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        let error = await #expect(throws: HttpStatusError.self) {
            _ = try await interceptor.intercept(request: request, chain: chain(store))
        }

        #expect(error?.status == 503)
        #expect(await refresher.callCount == 3)
        #expect(await store.token == MockTokens.oldToken)
    }

    @Test
    func doesNotRetryByDefault() async throws {
        let refresher = MockTokenRefresher(results: [.failure(Self.status(503)), .success(MockTokens.newToken)])
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store)

        await #expect(throws: AuthError.signedOut) {
            _ = try await interceptor.intercept(request: request, chain: chain(store, failure: Self.status(401)))
        }

        #expect(await refresher.callCount == 1)
        #expect(await store.token == nil)
    }

    @Test
    func doesNotRetryOtherStatuses() async throws {
        let refresher = MockTokenRefresher(results: [.failure(Self.status(500)), .success(MockTokens.newToken)])
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        await #expect(throws: HttpStatusError.self) {
            _ = try await interceptor.intercept(request: request, chain: chain(store))
        }

        #expect(await refresher.callCount == 1)
    }

    // MARK: Sign-out policy

    @Test
    func keepsSessionOnNetworkError() async throws {
        let refresher = MockTokenRefresher(results: [.failure(URLError(.notConnectedToInternet))])
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        let error = await #expect(throws: URLError.self) {
            _ = try await interceptor.intercept(request: request, chain: chain(store))
        }

        #expect(error?.code == .notConnectedToInternet)
        #expect(await store.token == MockTokens.oldToken)
    }

    @Test
    func signsOutOnInvalidGrant() async throws {
        let refresher = MockTokenRefresher(results: [.failure(Self.invalidGrant)])
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        await #expect(throws: AuthError.signedOut) {
            _ = try await interceptor.intercept(request: request, chain: chain(store))
        }

        #expect(await store.token == nil)
    }

    @Test
    func keepsSessionOnOtherOAuthErrors() async throws {
        let refresher = MockTokenRefresher(results: [.failure(Self.status(400, body: #"{"error":"invalid_request"}"#))])
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        await #expect(throws: HttpStatusError.self) {
            _ = try await interceptor.intercept(request: request, chain: chain(store))
        }

        #expect(await store.token == MockTokens.oldToken)
    }

    @Test
    func keepsSessionOnUnauthorizedAfterRefreshWhenConfigured() async throws {
        let refresher = MockTokenRefresher()
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        var chainCalls = 0
        let error = await #expect(throws: HttpStatusError.self) {
            _ = try await interceptor.intercept(request: request) { _ in
                chainCalls += 1
                throw Self.invalidToken
            }
        }

        #expect(error?.status == 401)
        #expect(chainCalls == 2)
        #expect(await store.token == MockTokens.newToken)
    }

    // MARK: Refresh trigger

    @Test
    func invalidTokenChallengeIgnoresOtherUnauthorized() async throws {
        let refresher = MockTokenRefresher()
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        for failure in [Self.status(401), Self.status(401, headers: ["WWW-Authenticate": #"Bearer error="insufficient_scope""#])] {
            let error = await #expect(throws: HttpStatusError.self) {
                _ = try await interceptor.intercept(request: request, chain: chain(store, failure: failure))
            }
            #expect(error?.status == 401)
        }

        #expect(await refresher.called == false)
        #expect(await store.token == MockTokens.oldToken)
    }

    @Test
    func invalidTokenChallengeRefreshes() async throws {
        let refresher = MockTokenRefresher()
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        _ = try await interceptor.intercept(
            request: request,
            chain: chain(store, failure: Self.status(401, headers: ["WWW-Authenticate": "Bearer error=invalid_token"]))
        )

        #expect(await refresher.refreshTokens == ["old-refresh"])
        #expect(await store.token == MockTokens.newToken)
    }

    // MARK: Single flight and stale tokens

    @Test
    func concurrentFailuresShareOneRefresh() async throws {
        let refresher = MockTokenRefresher(results: [.success(MockTokens.newToken)], delay: 0.1)
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<5 {
                group.addTask {
                    let request = HttpRequest(urlRequest: URLRequest(url: URL.httpbin), body: nil)
                    _ = try await interceptor.intercept(request: request) { _ in
                        if await store.token == MockTokens.oldToken { throw Self.invalidToken }
                        return HttpResponse(urlResponse: URLResponse(), data: Data())
                    }
                }
            }
            try await group.waitForAll()
        }

        #expect(await refresher.callCount == 1)
        #expect(await store.token == MockTokens.newToken)
    }

    @Test
    func requestSentWithReplacedTokenRetriesWithoutRefreshing() async throws {
        let refresher = MockTokenRefresher()
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        var chainCalls = 0
        _ = try await interceptor.intercept(request: request) { [ok] _ in
            chainCalls += 1
            if chainCalls == 1 {
                await store.set(MockTokens.newToken) // another request refreshed while this one was out
                throw Self.invalidToken
            }
            return ok
        }

        #expect(await refresher.called == false)
        #expect(chainCalls == 2)
    }

    @Test
    func neverSendsAUsedRefreshTokenTwice() async throws {
        let refresher = MockTokenRefresher(results: [.success(MockTokens.newToken), .failure(Self.invalidGrant)])
        let store = makeTokenStore()
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        _ = try await interceptor.intercept(request: request, chain: chain(store))
        // A request that read the store before the first refresh was stored comes back with the old token.
        await store.set(MockTokens.oldToken)
        _ = try await interceptor.intercept(request: request, chain: chain(store))

        #expect(await refresher.callCount == 1)
        #expect(await store.token == MockTokens.newToken)
    }

    @Test
    func loginDuringRefreshWins() async throws {
        let store = makeTokenStore()
        let refresher = MockTokenRefresher(results: [.success(MockTokens.newToken)], delay: 0.05) {
            await store.set(MockTokens.loginToken)
        }
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        _ = try await interceptor.intercept(request: request, chain: chain(store))

        #expect(await store.token == MockTokens.loginToken)
    }

    @Test
    func failedRefreshDoesNotSignOutANewLogin() async throws {
        let store = makeTokenStore()
        let refresher = MockTokenRefresher(results: [.failure(Self.invalidGrant)], delay: 0.05) {
            await store.set(MockTokens.loginToken)
        }
        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: oauthConfiguration)

        await #expect(throws: AuthError.signedOut) {
            _ = try await interceptor.intercept(request: request, chain: chain(store))
        }

        #expect(await store.token == MockTokens.loginToken)
    }
}
