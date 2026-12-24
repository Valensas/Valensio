//
//  SingleTokenStoreTests.swift
//  ValensioTests
//
//  Created by Ahmet Geymen on 24.12.2026.
//

import Foundation
import Testing
import Valensio

/// Covers `SingleTokenStore`, the in-memory single-session store with the behaviour every store had by default before.
struct SingleTokenStoreTests {
    private let old = OAuth2Token(accessToken: "old-token", tokenType: "Bearer", refreshToken: "old-refresh")
    private let new = OAuth2Token(accessToken: "new-token", tokenType: "Bearer", refreshToken: "new-refresh")

    @Test
    func setStoresAndSetNilClears() async {
        let store = SingleTokenStore<OAuth2Token>()
        #expect(await store.token == nil)

        await store.set(old)
        #expect(await store.token == old)

        await store.set(nil)
        #expect(await store.token == nil)
    }

    @Test
    func replaceStoresTheRefreshedCredentialWhileTheStaleOneIsHeld() async {
        let store = SingleTokenStore(old)

        await store.replace(old, with: new)

        #expect(await store.token == new)
    }

    @Test
    func replaceDoesNothingWhenTheStoreNoLongerHoldsTheStaleCredential() async {
        let login = OAuth2Token(accessToken: "login-token", tokenType: "Bearer", refreshToken: "login-refresh")
        let store = SingleTokenStore(login)

        await store.replace(old, with: new)

        #expect(await store.token == login)
    }

    @Test
    func removeClearsWhileTheCredentialIsHeld() async {
        let store = SingleTokenStore(old)

        await store.remove(old)

        #expect(await store.token == nil)
    }

    @Test
    func removeDoesNothingWhenTheStoreHoldsAnotherCredential() async {
        let store = SingleTokenStore(new)

        await store.remove(old)

        #expect(await store.token == new)
    }
}
