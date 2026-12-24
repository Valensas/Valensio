//
//  MockTokenRefresher.swift
//  Valensio
//
//  Created by Moray Baruh on 6.05.2025.
//


import Foundation
import Valensio

actor MockTokenRefresher: TokenRefresher {
    private var results: [Result<OAuth2Token, any Error>]
    private let delay: TimeInterval
    private let onCall: (@Sendable () async -> Void)?
    private var _callCount = 0
    private var _refreshTokens: [String] = []

    var called: Bool { _callCount > 0 }
    var callCount: Int { _callCount }
    /// The refresh tokens it was called with, in order.
    var refreshTokens: [String] { _refreshTokens }

    init(error: Bool = false) {
        self.results = [error ? .failure(HttpStatusError(status: 401, data: Data())) : .success(MockTokens.newToken)]
        self.delay = 0
        self.onCall = nil
    }

    /// Answers each call with the next of `results`, repeating the last one once they run out.
    init(results: [Result<OAuth2Token, any Error>], delay: TimeInterval = 0, onCall: (@Sendable () async -> Void)? = nil) {
        precondition(!results.isEmpty)
        self.results = results
        self.delay = delay
        self.onCall = onCall
    }

    func refresh(_ credential: OAuth2Token) async throws -> OAuth2Token {
        _callCount += 1
        _refreshTokens.append(credential.refreshToken ?? "")
        let result: Result<OAuth2Token, any Error> = results.count > 1 ? results.removeFirst() : results[0]
        await onCall?()
        if delay > 0 {
            try await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
        }
        return try result.get()
    }
}
