//
//  ProactiveRefreshTests.swift
//  ValensioTests
//
//  Created by Ahmet Geymen on 22.12.2026.
//

import Foundation
import Testing
import Valensio

/// Covers `RefreshTokenConfiguration.proactiveRefresh` and the `TokenStore.replace` / `remove` hooks.
struct ProactiveRefreshTests {
    private static let invalidToken = HttpStatusError(
        status: 401,
        data: Data(),
        headers: ["WWW-Authenticate": #"Bearer error="invalid_token""#]
    )
    private static let invalidGrant = HttpStatusError(status: 400, data: Data(#"{"error":"invalid_grant"}"#.utf8))

    private static func configuration(_ proactiveRefresh: ProactiveRefreshPolicy?) -> RefreshTokenConfiguration {
        RefreshTokenConfiguration(
            refreshTrigger: .invalidTokenChallenge,
            signOutPolicy: .onInvalidGrant,
            signOutOnUnauthorizedAfterRefresh: false,
            proactiveRefresh: proactiveRefresh
        )
    }

    // MARK: expiresAt

    @Test
    func refreshesATokenAboutToExpireBeforeSending() async throws {
        let store = SessionStore(.expiring("old", in: 10))
        let refresher = ExpiringTokenRefresher()
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(leeway: 30), server: server)

        #expect(await refresher.refreshed == ["old"])
        #expect(await server.bearers == ["old-refreshed"])
        #expect(await store.token?.bearerToken == "old-refreshed")
    }

    @Test
    func sendsATokenFarFromExpiryAsItIs() async throws {
        let store = SessionStore(.expiring("old", in: 3600))
        let refresher = ExpiringTokenRefresher()
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(leeway: 30), server: server)

        #expect(await refresher.refreshed.isEmpty)
        #expect(await server.bearers == ["old"])
    }

    @Test
    func neverRefreshesATokenWithoutExpiry() async throws {
        let store = SessionStore(ExpiringToken(bearerToken: "old", refreshToken: "old-refresh", expiresAt: nil))
        let refresher = ExpiringTokenRefresher()
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)

        #expect(await refresher.refreshed.isEmpty)
        #expect(await server.bearers == ["old"])
    }

    @Test
    func neverRefreshesATokenWithoutRefreshToken() async throws {
        let store = SessionStore(ExpiringToken(bearerToken: "old", refreshToken: nil, expiresAt: Date()))
        let refresher = ExpiringTokenRefresher()
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)

        #expect(await refresher.refreshed.isEmpty)
        #expect(await server.bearers == ["old"])
    }

    @Test
    func doesNotRefreshBeforeSendingByDefault() async throws {
        let store = SessionStore(.expiring("old", in: -10))
        let refresher = ExpiringTokenRefresher()
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: nil, server: server)

        #expect(await refresher.refreshed.isEmpty)
        #expect(await server.bearers == ["old"])
    }

    // MARK: tokenClaims

    @Test
    func refreshesAJWTWhoseExpIsNear() async throws {
        let store = SessionStore(.claims(TokenExpiryTests.makeJWT(exp: Date().addingTimeInterval(10))))
        let refresher = ExpiringTokenRefresher()

        try await send(store: store, refresher: refresher, policy: .tokenClaims(format: .jwt), server: RecordingServer())

        #expect(await refresher.refreshed.count == 1)
    }

    @Test
    func sendsAJWTFarFromExpAsItIs() async throws {
        let store = SessionStore(.claims(TokenExpiryTests.makeJWT(exp: Date().addingTimeInterval(3600))))
        let refresher = ExpiringTokenRefresher()

        try await send(store: store, refresher: refresher, policy: .tokenClaims(format: .jwt), server: RecordingServer())

        #expect(await refresher.refreshed.isEmpty)
    }

    @Test
    func neverRefreshesAnUnreadableToken() async throws {
        let store = SessionStore(.claims("opaque-token"))
        let refresher = ExpiringTokenRefresher()
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .tokenClaims(format: .jwt), server: server)

        #expect(await refresher.refreshed.isEmpty)
        #expect(await server.bearers == ["opaque-token"])
    }

    // MARK: Single flight

    @Test
    func concurrentRequestsShareOneRefresh() async throws {
        let store = SessionStore(.expiring("old", in: 10))
        let refresher = ExpiringTokenRefresher(delay: 0.1)
        let server = RecordingServer()
        let refresh = RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: Self.configuration(.expiresAt()))
        let bearer = BearerTokenInterceptor(tokenStore: store)

        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<5 {
                group.addTask { try await Self.send(through: [refresh, bearer], to: server) }
            }
            try await group.waitForAll()
        }

        #expect(await refresher.refreshed == ["old"])
        #expect(await server.bearers == Array(repeating: "old-refreshed", count: 5))
    }

    @Test
    func aRejectedRefreshedTokenIsNotRefreshedTwiceWithTheSameRefreshToken() async throws {
        let store = SessionStore(.expiring("old", in: 10))
        let refresher = ExpiringTokenRefresher()
        // The proactively refreshed token still expires soon, and the server rejects it: refreshed once more on the
        // 401, with the new refresh token.
        let server = RecordingServer(rejecting: ["old-refreshed"])

        try await send(store: store, refresher: refresher, policy: .expiresAt(leeway: 30), server: server)

        #expect(await refresher.refreshed == ["old", "old-refreshed"])
        #expect(await refresher.refreshTokens == ["old-refresh", "old-refresh-2"])
        #expect(await server.bearers == ["old-refreshed", "old-refreshed-refreshed"])
    }

    // MARK: Failures

    @Test
    func sendsTheTokenAsItIsWhenTheRefreshFailsForNow() async throws {
        let store = SessionStore(.expiring("old", in: 10))
        let refresher = ExpiringTokenRefresher(results: [.failure(URLError(.notConnectedToInternet))])
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)

        #expect(await server.bearers == ["old"])
        #expect(await store.token?.bearerToken == "old")
    }

    @Test
    func aRejectedTokenIsRefreshedAgainAfterTheProactiveRefreshFailedForNow() async throws {
        let store = SessionStore(.expiring("old", in: 10))
        let refresher = ExpiringTokenRefresher(results: [.failure(URLError(.timedOut)), .success(())])
        let server = RecordingServer(rejecting: ["old"])

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)

        #expect(await refresher.refreshed == ["old", "old"])
        #expect(await server.bearers == ["old", "old-refreshed"])
    }

    @Test
    func signsOutWhenTheRefreshIsRefused() async throws {
        let store = SessionStore(.expiring("old", in: 10))
        let refresher = ExpiringTokenRefresher(results: [.failure(Self.invalidGrant)])
        let server = RecordingServer()

        await #expect(throws: AuthError.signedOut) {
            try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)
        }

        #expect(await store.token == nil)
        #expect(await server.bearers.isEmpty)
    }

    @Test
    func sendsWithTheNextSessionWhenTheRefreshIsRefused() async throws {
        let store = SessionStore(.expiring("strong", in: 10), .expiring("weak", in: 3600))
        let refresher = ExpiringTokenRefresher(results: [.failure(Self.invalidGrant)])
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)

        #expect(await store.removed == ["strong"])
        #expect(await server.bearers == ["weak"])
    }

    @Test
    func refreshesTheNextSessionTooWhenItIsAboutToExpire() async throws {
        let store = SessionStore(.expiring("strong", in: 10), .expiring("weak", in: 10))
        let refresher = ExpiringTokenRefresher(results: [.failure(Self.invalidGrant), .success(())])
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)

        #expect(await refresher.refreshed == ["strong", "weak"])
        #expect(await server.bearers == ["weak-refreshed"])
    }

    // MARK: Store hooks

    @Test
    func theStoreGetsTheCredentialARefreshReplaces() async throws {
        let store = SessionStore(.expiring("strong", in: 10), .expiring("weak", in: 3600))
        let login = ExpiringToken.expiring("login", in: 3600)
        // A stronger session is stored while the refresh runs: SingleTokenStore's `replace` would drop the refreshed token.
        let refresher = ExpiringTokenRefresher(delay: 0.05) { await store.storeStrongest(login) }

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: RecordingServer())

        #expect(await store.replaced == ["strong": "strong-refreshed"])
        #expect(await store.token == login)
    }

    @Test
    func theSingleTokenStoreKeepsALoginStoredDuringTheRefresh() async throws {
        let store = SingleTokenStore(ExpiringToken.expiring("old", in: 10))
        let login = ExpiringToken.expiring("login", in: 3600)
        let refresher = ExpiringTokenRefresher(delay: 0.05) { await store.set(login) }
        let interceptors: [any HttpInterceptor] = [
            RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: Self.configuration(.expiresAt())),
            BearerTokenInterceptor(tokenStore: store),
        ]

        try await Self.send(through: interceptors, to: RecordingServer())

        #expect(await store.token == login)
    }

    @Test
    func theStoreGetsTheCredentialWhoseRefreshWasRefusedOnA401() async throws {
        let store = SessionStore(.expiring("strong", in: 3600), .expiring("weak", in: 3600))
        let refresher = ExpiringTokenRefresher(results: [.failure(Self.invalidGrant)])

        await #expect(throws: AuthError.signedOut) {
            try await send(store: store, refresher: refresher, policy: nil, server: RecordingServer(rejecting: ["strong"]))
        }

        #expect(await store.removed == ["strong"])
        #expect(await store.token?.bearerToken == "weak")
    }

    // MARK: Helpers

    private func send(
        store: SessionStore,
        refresher: ExpiringTokenRefresher,
        policy: ProactiveRefreshPolicy?,
        server: RecordingServer
    ) async throws {
        try await Self.send(through: Self.interceptors(store: store, refresher: refresher, policy: policy), to: server)
    }

    private static func interceptors(
        store: SessionStore,
        refresher: ExpiringTokenRefresher,
        policy: ProactiveRefreshPolicy?
    ) -> [any HttpInterceptor] {
        [
            RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: configuration(policy)),
            BearerTokenInterceptor(tokenStore: store),
        ]
    }

    private static func send(through interceptors: [any HttpInterceptor], to server: RecordingServer) async throws {
        let request = HttpRequest(urlRequest: URLRequest(url: URL.httpbin), body: nil)
        _ = try await run(interceptors[...], request: request, server: server)
    }

    private static func run(
        _ interceptors: ArraySlice<any HttpInterceptor>,
        request: HttpRequest,
        server: RecordingServer
    ) async throws -> HttpResponse {
        guard let first = interceptors.first else {
            let bearer = request.urlRequest.value(forHTTPHeaderField: "Authorization").map { String($0.dropFirst("Bearer ".count)) }
            if await server.record(bearer) {
                throw HttpStatusError(status: 401, data: Data(), headers: ["WWW-Authenticate": #"Bearer error="invalid_token""#])
            }
            return HttpResponse(urlResponse: URLResponse(), data: Data())
        }
        return try await first.intercept(request: request) { request in
            try await run(interceptors.dropFirst(), request: request, server: server)
        }
    }
}

// MARK: - Mocks

/// A credential whose expiry is known, for `.expiresAt`, or read from its token, for `.tokenClaims`.
private struct ExpiringToken: ExpiringCredential, Equatable {
    var bearerToken: String
    var refreshToken: String?
    var expiresAt: Date?

    static func expiring(_ token: String, in seconds: TimeInterval) -> ExpiringToken {
        ExpiringToken(bearerToken: token, refreshToken: "\(token)-refresh", expiresAt: Date().addingTimeInterval(seconds))
    }

    static func claims(_ token: String) -> ExpiringToken {
        ExpiringToken(bearerToken: token, refreshToken: "\(token)-refresh", expiresAt: nil)
    }
}

/// Refreshes `<token>` into `<token>-refreshed`, still expiring in 10s, with the refresh token `<refresh token>-2`.
/// Answers each call with the next of `results`, repeating the last one once they run out.
private actor ExpiringTokenRefresher: TokenRefresher {
    private var results: [Result<Void, any Error>]
    private let delay: TimeInterval
    private let onCall: (@Sendable () async -> Void)?
    /// The bearer tokens of the credentials refreshed, in order.
    private(set) var refreshed: [String] = []
    private(set) var refreshTokens: [String] = []

    init(results: [Result<Void, any Error>] = [.success(())], delay: TimeInterval = 0, onCall: (@Sendable () async -> Void)? = nil) {
        self.results = results
        self.delay = delay
        self.onCall = onCall
    }

    func refresh(_ credential: ExpiringToken) async throws -> ExpiringToken {
        refreshed.append(credential.bearerToken)
        refreshTokens.append(credential.refreshToken ?? "")
        let result = results.count > 1 ? results.removeFirst() : results[0]
        await onCall?()
        if delay > 0 {
            try await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
        }
        try result.get()
        return ExpiringToken(
            bearerToken: "\(credential.bearerToken)-refreshed",
            refreshToken: "\(credential.refreshToken ?? "")-2",
            expiresAt: Date().addingTimeInterval(10)
        )
    }
}

/// Holds several sessions, strongest first, and sends the strongest. Refreshed and removed credentials go to their own
/// session, as `TokenStore.replace` and `remove` allow.
private actor SessionStore: TokenStore {
    private var sessions: [ExpiringToken]
    /// Each refreshed session's stale bearer token and the refreshed one.
    private(set) var replaced: [String: String] = [:]
    /// The bearer tokens of the sessions removed, in order.
    private(set) var removed: [String] = []

    init(_ sessions: ExpiringToken...) {
        self.sessions = sessions
    }

    var token: ExpiringToken? { sessions.first }

    func storeStrongest(_ credential: ExpiringToken) {
        sessions.insert(credential, at: 0)
    }

    func replace(_ stale: ExpiringToken, with refreshed: ExpiringToken) {
        guard let index = sessions.firstIndex(of: stale) else { return }
        sessions[index] = refreshed
        replaced[stale.bearerToken] = refreshed.bearerToken
    }

    func remove(_ credential: ExpiringToken) {
        sessions.removeAll { $0 == credential }
        removed.append(credential.bearerToken)
    }
}

/// Records the bearer token of each request, and says whether to answer it with a `401 invalid_token` challenge (when
/// the bearer is one of `rejected`) rather than `200`. It only handles the `Sendable` bearer string, so the caller
/// builds the non-`Sendable` request and response outside this actor.
private actor RecordingServer {
    private let rejected: Set<String>
    private(set) var bearers: [String?] = []

    init(rejecting rejected: Set<String> = []) {
        self.rejected = rejected
    }

    /// Records `bearer` and returns whether it should be rejected.
    func record(_ bearer: String?) -> Bool {
        bearers.append(bearer)
        if let bearer, rejected.contains(bearer) { return true }
        return false
    }
}
