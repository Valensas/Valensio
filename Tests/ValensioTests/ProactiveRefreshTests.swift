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

        #expect(refresher.refreshed == ["old"])
        #expect(server.bearers == ["old-refreshed"])
        #expect(store.token?.bearerToken == "old-refreshed")
    }

    @Test
    func sendsATokenFarFromExpiryAsItIs() async throws {
        let store = SessionStore(.expiring("old", in: 3600))
        let refresher = ExpiringTokenRefresher()
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(leeway: 30), server: server)

        #expect(refresher.refreshed.isEmpty)
        #expect(server.bearers == ["old"])
    }

    @Test
    func neverRefreshesATokenWithoutExpiry() async throws {
        let store = SessionStore(ExpiringToken(bearerToken: "old", refreshToken: "old-refresh", expiresAt: nil))
        let refresher = ExpiringTokenRefresher()
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)

        #expect(refresher.refreshed.isEmpty)
        #expect(server.bearers == ["old"])
    }

    @Test
    func neverRefreshesATokenWithoutRefreshToken() async throws {
        let store = SessionStore(ExpiringToken(bearerToken: "old", refreshToken: nil, expiresAt: Date()))
        let refresher = ExpiringTokenRefresher()
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)

        #expect(refresher.refreshed.isEmpty)
        #expect(server.bearers == ["old"])
    }

    @Test
    func doesNotRefreshBeforeSendingByDefault() async throws {
        let store = SessionStore(.expiring("old", in: -10))
        let refresher = ExpiringTokenRefresher()
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: nil, server: server)

        #expect(refresher.refreshed.isEmpty)
        #expect(server.bearers == ["old"])
    }

    // MARK: tokenClaims

    @Test
    func refreshesAJWTWhoseExpIsNear() async throws {
        let store = SessionStore(.claims(TokenExpiryTests.makeJWT(exp: Date().addingTimeInterval(10))))
        let refresher = ExpiringTokenRefresher()

        try await send(store: store, refresher: refresher, policy: .tokenClaims(format: .jwt), server: RecordingServer())

        #expect(refresher.refreshed.count == 1)
    }

    @Test
    func sendsAJWTFarFromExpAsItIs() async throws {
        let store = SessionStore(.claims(TokenExpiryTests.makeJWT(exp: Date().addingTimeInterval(3600))))
        let refresher = ExpiringTokenRefresher()

        try await send(store: store, refresher: refresher, policy: .tokenClaims(format: .jwt), server: RecordingServer())

        #expect(refresher.refreshed.isEmpty)
    }

    @Test
    func neverRefreshesAnUnreadableToken() async throws {
        let store = SessionStore(.claims("opaque-token"))
        let refresher = ExpiringTokenRefresher()
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .tokenClaims(format: .jwt), server: server)

        #expect(refresher.refreshed.isEmpty)
        #expect(server.bearers == ["opaque-token"])
    }

    // MARK: Single flight

    @Test
    func concurrentRequestsShareOneRefresh() async throws {
        let store = SessionStore(.expiring("old", in: 10))
        let refresher = ExpiringTokenRefresher(delay: 0.1)
        let server = RecordingServer()
        let interceptors = InterceptorsBox(Self.interceptors(store: store, refresher: refresher, policy: .expiresAt()))

        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<5 {
                group.addTask { try await Self.send(through: interceptors.value, to: server) }
            }
            try await group.waitForAll()
        }

        #expect(refresher.refreshed == ["old"])
        #expect(server.bearers == Array(repeating: "old-refreshed", count: 5))
    }

    @Test
    func aRejectedRefreshedTokenIsNotRefreshedTwiceWithTheSameRefreshToken() async throws {
        let store = SessionStore(.expiring("old", in: 10))
        let refresher = ExpiringTokenRefresher()
        // The proactively refreshed token still expires soon, and the server rejects it: refreshed once more on the
        // 401, with the new refresh token.
        let server = RecordingServer(rejecting: ["old-refreshed"])

        try await send(store: store, refresher: refresher, policy: .expiresAt(leeway: 30), server: server)

        #expect(refresher.refreshed == ["old", "old-refreshed"])
        #expect(refresher.refreshTokens == ["old-refresh", "old-refresh-2"])
        #expect(server.bearers == ["old-refreshed", "old-refreshed-refreshed"])
    }

    // MARK: Failures

    @Test
    func sendsTheTokenAsItIsWhenTheRefreshFailsForNow() async throws {
        let store = SessionStore(.expiring("old", in: 10))
        let refresher = ExpiringTokenRefresher(results: [.failure(URLError(.notConnectedToInternet))])
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)

        #expect(server.bearers == ["old"])
        #expect(store.token?.bearerToken == "old")
    }

    @Test
    func aRejectedTokenIsRefreshedAgainAfterTheProactiveRefreshFailedForNow() async throws {
        let store = SessionStore(.expiring("old", in: 10))
        let refresher = ExpiringTokenRefresher(results: [.failure(URLError(.timedOut)), .success(())])
        let server = RecordingServer(rejecting: ["old"])

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)

        #expect(refresher.refreshed == ["old", "old"])
        #expect(server.bearers == ["old", "old-refreshed"])
    }

    @Test
    func signsOutWhenTheRefreshIsRefused() async throws {
        let store = SessionStore(.expiring("old", in: 10))
        let refresher = ExpiringTokenRefresher(results: [.failure(Self.invalidGrant)])
        let server = RecordingServer()

        await #expect(throws: AuthError.signedOut) {
            try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)
        }

        #expect(store.token == nil)
        #expect(server.bearers.isEmpty)
    }

    @Test
    func sendsWithTheNextSessionWhenTheRefreshIsRefused() async throws {
        let store = SessionStore(.expiring("strong", in: 10), .expiring("weak", in: 3600))
        let refresher = ExpiringTokenRefresher(results: [.failure(Self.invalidGrant)])
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)

        #expect(store.removed == ["strong"])
        #expect(server.bearers == ["weak"])
    }

    @Test
    func refreshesTheNextSessionTooWhenItIsAboutToExpire() async throws {
        let store = SessionStore(.expiring("strong", in: 10), .expiring("weak", in: 10))
        let refresher = ExpiringTokenRefresher(results: [.failure(Self.invalidGrant), .success(())])
        let server = RecordingServer()

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: server)

        #expect(refresher.refreshed == ["strong", "weak"])
        #expect(server.bearers == ["weak-refreshed"])
    }

    // MARK: Store hooks

    @Test
    func theStoreGetsTheCredentialARefreshReplaces() async throws {
        let store = SessionStore(.expiring("strong", in: 10), .expiring("weak", in: 3600))
        let login = ExpiringToken.expiring("login", in: 3600)
        // A stronger session is stored while the refresh runs: the default `replace` would drop the refreshed token.
        let refresher = ExpiringTokenRefresher(delay: 0.05) { store.storeStrongest(login) }

        try await send(store: store, refresher: refresher, policy: .expiresAt(), server: RecordingServer())

        #expect(store.replaced == ["strong": "strong-refreshed"])
        #expect(store.token == login)
    }

    @Test
    func theDefaultReplaceKeepsALoginStoredDuringTheRefresh() async throws {
        let store = SingleTokenStore(.expiring("old", in: 10))
        let login = ExpiringToken.expiring("login", in: 3600)
        let refresher = ExpiringTokenRefresher(delay: 0.05) { store.token = login }
        let interceptors: [any HttpInterceptor] = [
            RefreshTokenInterceptor(refresher: refresher, tokenStore: store, configuration: Self.configuration(.expiresAt())),
            BearerTokenInterceptor(tokenStore: store),
        ]

        try await Self.send(through: interceptors, to: RecordingServer())

        #expect(store.token == login)
    }

    @Test
    func theStoreGetsTheCredentialWhoseRefreshWasRefusedOnA401() async throws {
        let store = SessionStore(.expiring("strong", in: 3600), .expiring("weak", in: 3600))
        let refresher = ExpiringTokenRefresher(results: [.failure(Self.invalidGrant)])

        await #expect(throws: AuthError.signedOut) {
            try await send(store: store, refresher: refresher, policy: nil, server: RecordingServer(rejecting: ["strong"]))
        }

        #expect(store.removed == ["strong"])
        #expect(store.token?.bearerToken == "weak")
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
        guard let first = interceptors.first else { return try server.respond(to: request) }
        return try await first.intercept(request: request) { request in
            try await run(interceptors.dropFirst(), request: request, server: server)
        }
    }
}

// MARK: - Mocks

/// Shares one set of interceptors, and so one refresh, between concurrent requests.
private final class InterceptorsBox: @unchecked Sendable {
    let value: [any HttpInterceptor]
    init(_ value: [any HttpInterceptor]) { self.value = value }
}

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
private final class ExpiringTokenRefresher: TokenRefresher, @unchecked Sendable {
    private let lock = NSLock()
    private var results: [Result<Void, any Error>]
    private let delay: TimeInterval
    private let onCall: (@Sendable () -> Void)?
    private var _refreshed: [String] = []
    private var _refreshTokens: [String] = []

    /// The bearer tokens of the credentials refreshed, in order.
    var refreshed: [String] { lock.withLock { _refreshed } }
    var refreshTokens: [String] { lock.withLock { _refreshTokens } }

    init(results: [Result<Void, any Error>] = [.success(())], delay: TimeInterval = 0, onCall: (@Sendable () -> Void)? = nil) {
        self.results = results
        self.delay = delay
        self.onCall = onCall
    }

    func refresh(_ credential: ExpiringToken) async throws -> ExpiringToken {
        let result = lock.withLock {
            _refreshed.append(credential.bearerToken)
            _refreshTokens.append(credential.refreshToken ?? "")
            return results.count > 1 ? results.removeFirst() : results[0]
        }
        onCall?()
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
private final class SessionStore: TokenStore, @unchecked Sendable {
    private let lock = NSLock()
    private var sessions: [ExpiringToken]
    private var _replaced: [String: String] = [:]
    private var _removed: [String] = []

    /// Each refreshed session's stale bearer token and the refreshed one.
    var replaced: [String: String] { lock.withLock { _replaced } }
    /// The bearer tokens of the sessions removed, in order.
    var removed: [String] { lock.withLock { _removed } }

    init(_ sessions: ExpiringToken...) {
        self.sessions = sessions
    }

    var token: ExpiringToken? {
        get { lock.withLock { sessions.first } }
        set { Issue.record("The interceptor should go through replace and remove") }
    }

    func storeStrongest(_ credential: ExpiringToken) {
        lock.withLock { sessions.insert(credential, at: 0) }
    }

    func replace(_ stale: ExpiringToken, with refreshed: ExpiringToken) {
        lock.withLock {
            guard let index = sessions.firstIndex(of: stale) else { return }
            sessions[index] = refreshed
            _replaced[stale.bearerToken] = refreshed.bearerToken
        }
    }

    func remove(_ credential: ExpiringToken) {
        lock.withLock {
            sessions.removeAll { $0 == credential }
            _removed.append(credential.bearerToken)
        }
    }
}

/// One session, through the default `replace` and `remove`.
private final class SingleTokenStore: TokenStore, @unchecked Sendable {
    private let lock = NSLock()
    private var _token: ExpiringToken?

    init(_ token: ExpiringToken) {
        _token = token
    }

    var token: ExpiringToken? {
        get { lock.withLock { _token } }
        set { lock.withLock { _token = newValue } }
    }
}

/// Answers `200`, or a `401 invalid_token` challenge to a request sent with one of `rejected`, and records the bearer
/// token of each request.
private final class RecordingServer: @unchecked Sendable {
    private let lock = NSLock()
    private let rejected: Set<String>
    private var _bearers: [String?] = []

    var bearers: [String?] { lock.withLock { _bearers } }

    init(rejecting rejected: Set<String> = []) {
        self.rejected = rejected
    }

    func respond(to request: HttpRequest) throws -> HttpResponse {
        let bearer = request.urlRequest.value(forHTTPHeaderField: "Authorization").map { String($0.dropFirst("Bearer ".count)) }
        lock.withLock { _bearers.append(bearer) }
        if let bearer, rejected.contains(bearer) {
            throw HttpStatusError(status: 401, data: Data(), headers: ["WWW-Authenticate": #"Bearer error="invalid_token""#])
        }
        return HttpResponse(urlResponse: URLResponse(), data: Data())
    }
}
