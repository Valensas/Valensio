//
//  MockTokenStore.swift
//  Valensio
//
//  Created by Moray Baruh on 6.05.2025.
//


import Foundation
import Valensio

final class MockTokenStore: TokenStore, @unchecked Sendable {
    static let oldToken = OAuth2Token(accessToken: "old-token", tokenType: "Bearer", refreshToken: "old-refresh")
    static let newToken = OAuth2Token(accessToken: "new-token", tokenType: "Bearer", refreshToken: "new-refresh")
    static let loginToken = OAuth2Token(accessToken: "login-token", tokenType: "Bearer", refreshToken: "login-refresh")

    private let lock = NSLock()
    private var _token: OAuth2Token? = oldToken

    var token: OAuth2Token? {
        get { lock.withLock { _token } }
        set { lock.withLock { _token = newValue } }
    }
}
