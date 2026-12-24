//
//  MockTokenStore.swift
//  Valensio
//
//  Created by Moray Baruh on 6.05.2025.
//


import Foundation
import Valensio

/// The three credentials the interceptor tests move between a store.
enum MockTokens {
    static let oldToken = OAuth2Token(accessToken: "old-token", tokenType: "Bearer", refreshToken: "old-refresh")
    static let newToken = OAuth2Token(accessToken: "new-token", tokenType: "Bearer", refreshToken: "new-refresh")
    static let loginToken = OAuth2Token(accessToken: "login-token", tokenType: "Bearer", refreshToken: "login-refresh")
}

/// A `SingleTokenStore` starting with `token`, defaulting to `MockTokens.oldToken` so the tests read as they did with
/// the old `MockTokenStore()`.
func makeTokenStore(_ token: OAuth2Token? = MockTokens.oldToken) -> SingleTokenStore<OAuth2Token> {
    SingleTokenStore(token)
}
