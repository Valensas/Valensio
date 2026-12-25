//
//  TokenStore.swift
//  Valensio
//
//  Created by Ahmet Geymen on 24.12.2026.
//

import Foundation

/// Where the interceptors read the credential to send, and hand refreshed and ended credentials to. `Sendable` and
/// async, so a store can be an actor: pass the same instance to ``RefreshTokenInterceptor`` and
/// ``BearerTokenInterceptor``, so a refreshed token is the one sent.
///
/// There is no default behaviour: ``SingleTokenStore`` holds one credential in memory the way every store did before,
/// and a store holding several sessions implements ``replace(_:with:)`` and ``remove(_:)`` for the credential's own
/// session.
public protocol TokenStore<Credential>: AnyObject, Sendable {
    associatedtype Credential: BearerCredential

    /// The credential requests are sent with.
    var token: Credential? { get async }

    /// Stores `refreshed`, the credential ``RefreshTokenInterceptor`` got by refreshing `stale`.
    ///
    /// Store it only while ``token`` is still `stale`, so a credential stored in the meantime (e.g. a new login) wins
    /// over the refresh; see ``SingleTokenStore/replace(_:with:)``. A store holding several sessions can store it under
    /// `stale`'s session instead: refresh tokens are single use, so a refresh result that isn't stored leaves its
    /// session unable to refresh again.
    func replace(_ stale: Credential, with refreshed: Credential) async

    /// Ends the session of `credential`, whose refresh was refused (see ``SignOutPolicy``) or whose refreshed token was
    /// rejected too (see ``RefreshTokenConfiguration/signOutOnUnauthorizedAfterRefresh``).
    ///
    /// End it only while ``token`` is still `credential`, so a session stored in the meantime isn't ended; see
    /// ``SingleTokenStore/remove(_:)``. A store holding several sessions can end `credential`'s session only.
    func remove(_ credential: Credential) async
}
