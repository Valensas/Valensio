//
//  SingleTokenStore.swift
//  Valensio
//
//  Created by Ahmet Geymen on 24.12.2026.
//

import Foundation

/// A ``TokenStore`` holding one credential in memory: the behaviour every store had by default before.
///
/// ``replace(_:with:)`` and ``remove(_:)`` act only while the store still holds the credential concerned, so a
/// credential stored meanwhile (e.g. a new login) wins over a refresh or a sign-out. The methods check and write in one
/// step, with no suspension in between, so the check can't go stale before the write.
public actor SingleTokenStore<Credential: BearerCredential>: TokenStore {
    public private(set) var token: Credential?

    public init(_ token: Credential? = nil) {
        self.token = token
    }

    /// Stores `token`, e.g. after sign-in, or `nil` to sign out.
    public func set(_ token: Credential?) {
        self.token = token
    }

    public func replace(_ stale: Credential, with refreshed: Credential) {
        guard token?.bearerToken == stale.bearerToken else { return }
        token = refreshed
    }

    public func remove(_ credential: Credential) {
        guard token?.bearerToken == credential.bearerToken else { return }
        token = nil
    }
}
