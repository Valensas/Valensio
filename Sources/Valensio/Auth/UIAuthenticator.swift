//
//  UIAuthenticator.swift
//  Valensio
//
//  Created by Moray Baruh on 25.02.2025.
//

import Foundation
import SwiftUI
import AuthenticationServices

/// Presents the authorization endpoint and returns the redirect URL (RFC 8252 §7).
@available(iOS 16.4, *)
@available(tvOS 16.4, *)
@available(macOS 13.3, *)
@available(watchOS 9.4, *)
public protocol UIAuthenticator {
    @MainActor
    func authenticate(
        using url: URL,
        callbackURLScheme: String,
        preferredBrowserSession: WebAuthenticationSession.BrowserSession?
    ) async throws -> URL
}

@available(iOS 16.4, *)
@available(tvOS 16.4, *)
@available(macOS 13.3, *)
@available(watchOS 9.4, *)
extension WebAuthenticationSession: UIAuthenticator {
}
