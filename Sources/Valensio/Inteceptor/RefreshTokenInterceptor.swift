//
//  RefreshTokenInterceptor.swift
//  Valensio
//
//  Created by Moray Baruh on 10.04.2025.
//

import OSLog
import Foundation

public protocol TokenRefresher<Credential>: Sendable {
    associatedtype Credential: BearerCredential
    /// Returns a new credential for `credential` using its refresh token (RFC 6749 §6).
    func refresh(_ credential: Credential) async throws -> Credential
}

/// Where the interceptors read and write the credential. A class, so every interceptor given the same store sees the
/// same credential.
public protocol TokenStore<Credential>: AnyObject {
    associatedtype Credential: BearerCredential
    /// The credential requests are sent with.
    var token: Credential? { get set }

    /// Stores `refreshed`, the credential ``RefreshTokenInterceptor`` got by refreshing `stale`.
    ///
    /// The default implementation stores it only while ``token`` is still `stale`: a credential stored in the meantime
    /// (e.g. a new login) wins over the refresh. A store holding several sessions can store it under `stale`'s session
    /// instead: refresh tokens are single use, so a refresh result that isn't stored leaves its session unable to
    /// refresh again.
    func replace(_ stale: Credential, with refreshed: Credential)

    /// Ends the session of `credential`, whose refresh was refused (see ``SignOutPolicy``) or whose refreshed token was
    /// rejected too (see ``RefreshTokenConfiguration/signOutOnUnauthorizedAfterRefresh``).
    ///
    /// The default implementation sets ``token`` to `nil` only while it is still `credential`, so a session stored in
    /// the meantime isn't ended. A store holding several sessions can end `credential`'s session only.
    func remove(_ credential: Credential)
}

extension TokenStore {
    public func replace(_ stale: Credential, with refreshed: Credential) {
        guard token?.bearerToken == stale.bearerToken else { return }
        token = refreshed
    }

    public func remove(_ credential: Credential) {
        guard token?.bearerToken == credential.bearerToken else { return }
        token = nil
    }
}

/// Refreshes the token when a request fails with a status the ``RefreshTrigger`` accepts (any `401` by default), then
/// sends the request once more.
///
/// Requests failing together share one refresh, and a refresh token is never sent twice: a request that was sent with
/// a token another request has already replaced is retried with the current token instead of refreshing again. A
/// session stored while a refresh runs (e.g. the user logs in again) is kept over the refresh's result.
///
/// With a ``RefreshTokenConfiguration/proactiveRefresh`` policy, a token about to expire is also refreshed before the
/// request is sent, through the same shared refresh.
///
/// What happens when the refresh fails, or the retried request is still unauthorized, is set by
/// ``RefreshTokenConfiguration``; its defaults sign the user out in both cases.
public class RefreshTokenInterceptor<Refresher: TokenRefresher, Store: TokenStore>: HttpInterceptor
where Refresher.Credential == Store.Credential {
    public typealias Configuration = RefreshTokenConfiguration

    public let tokenRefresher: Refresher
    public let tokenStore: Store
    public let configuration: Configuration

    private let coordinator = RefreshCoordinator<Refresher>()
    private let logger = Logger()

    public init(refresher: Refresher, tokenStore: Store, configuration: Configuration = .init()) {
        self.tokenStore = tokenStore
        self.tokenRefresher = refresher
        self.configuration = configuration
    }

    public func intercept(
        request: HttpRequest,
        chain: (HttpRequest) async throws -> HttpResponse
    ) async throws -> HttpResponse {
        if let proactiveRefresh = configuration.proactiveRefresh {
            try await refreshBeforeSending(proactiveRefresh)
        }

        guard let sentCredential = tokenStore.token, sentCredential.refreshToken != nil else {
            return try await chain(request)
        }

        do {
            return try await chain(request)
        } catch let error as HttpStatusError {
            guard configuration.refreshTrigger.shouldRefresh(error) else {
                throw error
            }
            logger.info("Received status \(error.status), will try to refresh token")
            return try await refreshTokenAndRetry(sentCredential: sentCredential, request: request, chain: chain)
        }
    }

    /// Refreshes the stored credential first if `policy` says it is about to expire.
    ///
    /// When the refresh fails and the ``SignOutPolicy`` keeps the session (e.g. no connection), the request is sent
    /// with the token as it is: if the server rejects it, the refresh is tried again. When the policy ends the session,
    /// the request is sent with whatever credential the store holds next, checked the same way. A store holding a
    /// single session holds none, and ``AuthError/signedOut`` is thrown.
    private func refreshBeforeSending(_ policy: ProactiveRefreshPolicy) async throws {
        var signedOut: Set<String> = []
        while let credential = tokenStore.token,
            credential.refreshToken != nil,
            !signedOut.contains(credential.bearerToken),
            policy.needsRefresh(credential)
        {
            logger.info("Token is about to expire, refreshing it before sending the request")
            do {
                try await refresh(credential)
                return
            } catch {
                guard configuration.signOutPolicy.shouldSignOut(error) else {
                    logger.warning("Error refreshing token before sending, sending it as it is: \(error)")
                    return
                }
                logger.warning("Error refreshing token before sending, signing out: \(error)")
                tokenStore.remove(credential)
                signedOut.insert(credential.bearerToken)
            }
        }
        if !signedOut.isEmpty, tokenStore.token == nil {
            throw AuthError.signedOut
        }
    }

    private func refreshTokenAndRetry(
        sentCredential: Store.Credential,
        request: HttpRequest,
        chain: (HttpRequest) async throws -> HttpResponse
    ) async throws -> HttpResponse {
        if let current = tokenStore.token, current.bearerToken == sentCredential.bearerToken {
            do {
                try await refresh(current)
            } catch {
                guard configuration.signOutPolicy.shouldSignOut(error) else {
                    logger.warning("Error refreshing token, keeping the session: \(error)")
                    throw error
                }
                logger.warning("Error refreshing token, signing out user: \(error)")
                tokenStore.remove(current)
                throw AuthError.signedOut
            }
        } else {
            // Someone refreshed (or logged in) since the request was sent.
            logger.info("Token was already replaced, retrying with the current one")
        }

        let retriedCredential = tokenStore.token
        do {
            return try await chain(request)
        } catch let error as HttpStatusError
            where error.status == 401 && configuration.signOutOnUnauthorizedAfterRefresh {
            // Still getting 401 after refreshing the token.
            // There is nothing more we can do, log the user out.
            logger.info("Received status 401 after refreshing token, signing out user")
            if let retriedCredential {
                tokenStore.remove(retriedCredential)
            }
            throw AuthError.signedOut
        }
    }

    /// Refreshes `credential` through the shared ``RefreshCoordinator`` and hands the result to the store (see
    /// ``TokenStore/replace(_:with:)``). Requests sharing this refresh all get here: the first one stores it, the
    /// others find it stored.
    private func refresh(_ credential: Store.Credential) async throws {
        guard let refreshToken = credential.refreshToken else {
            throw AuthError.missingRefreshToken
        }

        let refreshed = try await coordinator.refresh(
            credential: credential,
            refreshToken: refreshToken,
            refresher: tokenRefresher,
            retryPolicy: configuration.retryPolicy
        )
        tokenStore.replace(credential, with: refreshed)
        logger.info("Successfully refreshed token")
    }
}

// MARK: - Configuration

/// How a ``RefreshTokenInterceptor`` decides when to refresh, when to give up the session and whether to retry the
/// refresh. The defaults refresh on any `401`, sign out on any refresh error or on a `401` after the refresh, never
/// retry the refresh, and never refresh before sending.
public struct RefreshTokenConfiguration: Sendable {
    /// Which failed responses trigger a refresh.
    public var refreshTrigger: RefreshTrigger
    /// Which refresh errors end the session. Other errors are rethrown and the stored token is kept.
    public var signOutPolicy: SignOutPolicy
    /// Whether a `401` on the request sent with the refreshed token ends the session. When `false`, the error is
    /// rethrown and the token is kept.
    public var signOutOnUnauthorizedAfterRefresh: Bool
    /// How to retry a failed refresh call, or `nil` to not retry it.
    public var retryPolicy: RetryPolicy?
    /// When to refresh the token before sending a request, or `nil` to refresh only after a failed response.
    public var proactiveRefresh: ProactiveRefreshPolicy?

    public init(
        refreshTrigger: RefreshTrigger = .anyUnauthorized,
        signOutPolicy: SignOutPolicy = .always,
        signOutOnUnauthorizedAfterRefresh: Bool = true,
        retryPolicy: RetryPolicy? = nil,
        proactiveRefresh: ProactiveRefreshPolicy? = nil
    ) {
        self.refreshTrigger = refreshTrigger
        self.signOutPolicy = signOutPolicy
        self.signOutOnUnauthorizedAfterRefresh = signOutOnUnauthorizedAfterRefresh
        self.retryPolicy = retryPolicy
        self.proactiveRefresh = proactiveRefresh
    }
}

/// Decides whether a failed response should trigger a token refresh.
public struct RefreshTrigger: Sendable {
    private let predicate: @Sendable (HttpStatusError) -> Bool

    public init(_ predicate: @escaping @Sendable (HttpStatusError) -> Bool) {
        self.predicate = predicate
    }

    public func shouldRefresh(_ error: HttpStatusError) -> Bool {
        predicate(error)
    }

    /// Any `401`.
    public static let anyUnauthorized = RefreshTrigger { $0.status == 401 }

    /// A `401` whose `WWW-Authenticate` challenge says the token is no longer valid
    /// (`Bearer error="invalid_token"`, RFC 6750 §3.1). Other `401`s can't be fixed by a refresh.
    public static let invalidTokenChallenge = RefreshTrigger { error in
        guard error.status == 401, let challenge = error.header("WWW-Authenticate") else { return false }
        return challenge.hasAuthParam(name: "error", value: "invalid_token")
    }

    public static func custom(_ predicate: @escaping @Sendable (HttpStatusError) -> Bool) -> RefreshTrigger {
        RefreshTrigger(predicate)
    }
}

/// Decides whether a refresh error ends the session.
public struct SignOutPolicy: Sendable {
    private let predicate: @Sendable (any Error) -> Bool

    public init(_ predicate: @escaping @Sendable (any Error) -> Bool) {
        self.predicate = predicate
    }

    public func shouldSignOut(_ error: any Error) -> Bool {
        predicate(error)
    }

    /// Any refresh error ends the session.
    public static let always = SignOutPolicy { _ in true }

    /// Only an OAuth `invalid_grant` answer (a `400` with `{"error": "invalid_grant"}`, RFC 6749 §5.2) ends the
    /// session: the refresh token is expired, revoked or already used. Anything else (no connection, a timeout, a
    /// server error) keeps it, so a later request can refresh again.
    public static let onInvalidGrant = SignOutPolicy { error in
        guard let error = error as? HttpStatusError, error.status == 400 else { return false }
        return OAuth2ErrorResponse(error)?.error == "invalid_grant"
    }

    public static func custom(_ predicate: @escaping @Sendable (any Error) -> Bool) -> SignOutPolicy {
        SignOutPolicy(predicate)
    }
}

/// Retries a refresh call that failed with one of `statusCodes`, waiting `initialDelay` before the first retry and
/// twice as long before each next one.
public struct RetryPolicy: Sendable {
    public var maxRetries: Int
    public var initialDelay: TimeInterval
    public var statusCodes: Set<Int>

    public init(maxRetries: Int, initialDelay: TimeInterval = 1, statusCodes: Set<Int> = [503]) {
        self.maxRetries = maxRetries
        self.initialDelay = initialDelay
        self.statusCodes = statusCodes
    }

    func shouldRetry(_ error: any Error, attempt: Int) -> Bool {
        guard attempt < maxRetries, let error = error as? HttpStatusError else { return false }
        return statusCodes.contains(error.status)
    }

    func delay(beforeRetry attempt: Int) -> TimeInterval {
        initialDelay * pow(2, Double(attempt))
    }
}

/// Decides whether a stored credential is refreshed before a request is sent with it, so a token about to expire
/// doesn't cost a rejected request first. A credential without a refresh token is never refreshed.
public struct ProactiveRefreshPolicy: Sendable {
    private let predicate: @Sendable (any BearerCredential) -> Bool

    public init(_ predicate: @escaping @Sendable (any BearerCredential) -> Bool) {
        self.predicate = predicate
    }

    public func needsRefresh(_ credential: any BearerCredential) -> Bool {
        predicate(credential)
    }

    /// When an ``ExpiringCredential``'s `expiresAt` is less than `leeway` seconds away. Never for a credential without
    /// `expiresAt`. Counted on the device's clock only, so the device's clock being off from the server's doesn't
    /// matter; `leeway` covers the time the request takes to reach the server.
    public static func expiresAt(leeway: TimeInterval = 30) -> ProactiveRefreshPolicy {
        ProactiveRefreshPolicy { credential in
            guard let expiresAt = (credential as? any ExpiringCredential)?.expiresAt else { return false }
            return Date() >= expiresAt.addingTimeInterval(-leeway)
        }
    }

    /// When the bearer token's `exp` claim (see ``TokenExpiry``) is less than `leeway` seconds away. Never for a token
    /// without a readable `exp`. Compares the server's `exp` with the device's clock, so a device clock that is off
    /// refreshes too early or too late; prefer ``expiresAt(leeway:)`` when the token's lifetime is known.
    public static func tokenClaims(format: TokenFormat, leeway: TimeInterval = 30) -> ProactiveRefreshPolicy {
        ProactiveRefreshPolicy { credential in
            guard let expiresAt = TokenExpiry.expirationDate(of: credential.bearerToken, format: format) else {
                return false
            }
            return Date() >= expiresAt.addingTimeInterval(-leeway)
        }
    }

    public static func custom(
        _ predicate: @escaping @Sendable (any BearerCredential) -> Bool
    ) -> ProactiveRefreshPolicy {
        ProactiveRefreshPolicy(predicate)
    }
}

// MARK: - Internals

/// Runs at most one refresh at a time, and remembers the last one so a refresh token is never sent twice.
private actor RefreshCoordinator<Refresher: TokenRefresher> {
    private var inFlight: (refreshToken: String, task: Task<Refresher.Credential, any Error>)?
    private var lastRefresh: (refreshToken: String, credential: Refresher.Credential)?

    func refresh(
        credential: Refresher.Credential,
        refreshToken: String,
        refresher: Refresher,
        retryPolicy: RetryPolicy?
    ) async throws -> Refresher.Credential {
        if let lastRefresh, lastRefresh.refreshToken == refreshToken {
            return lastRefresh.credential
        }
        if let inFlight {
            if inFlight.refreshToken == refreshToken {
                return try await inFlight.task.value
            }
            // Another session's refresh: let it finish, then refresh this one.
            _ = try? await inFlight.task.value
            return try await refresh(
                credential: credential,
                refreshToken: refreshToken,
                refresher: refresher,
                retryPolicy: retryPolicy
            )
        }

        let task = Task {
            try await Self.refresh(credential: credential, refresher: refresher, retryPolicy: retryPolicy)
        }
        inFlight = (refreshToken, task)
        defer { inFlight = nil }

        let credential = try await task.value
        lastRefresh = (refreshToken, credential)
        return credential
    }

    private static func refresh(
        credential: Refresher.Credential,
        refresher: Refresher,
        retryPolicy: RetryPolicy?
    ) async throws -> Refresher.Credential {
        var attempt = 0
        while true {
            do {
                return try await refresher.refresh(credential)
            } catch {
                guard let retryPolicy, retryPolicy.shouldRetry(error, attempt: attempt) else { throw error }
                let delay = retryPolicy.delay(beforeRetry: attempt)
                try await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
                attempt += 1
            }
        }
    }
}

private extension String {
    /// Whether this `WWW-Authenticate` value has the auth-param `name=value` (quoted or not) in any challenge.
    func hasAuthParam(name: String, value: String) -> Bool {
        let pattern = "(^|[\\s,])\(NSRegularExpression.escapedPattern(for: name))\\s*=\\s*\"?"
            + "\(NSRegularExpression.escapedPattern(for: value))\"?(?=$|[\\s,])"
        guard let regex = try? NSRegularExpression(pattern: pattern, options: .caseInsensitive) else { return false }
        return regex.firstMatch(in: self, range: NSRange(startIndex..., in: self)) != nil
    }
}
