//
//  PKCE.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation
import CryptoKit

/// Proof Key for Code Exchange (RFC 7636).
public struct PKCE: Equatable, Sendable {
    public static let method = "S256"

    public let codeVerifier: String
    public let codeChallenge: String

    public init(codeVerifier: String) {
        self.codeVerifier = codeVerifier
        // RFC 7636 §4.2: BASE64URL(SHA256(ASCII(code_verifier)))
        self.codeChallenge = JWTPayload.base64URLEncode(Data(SHA256.hash(data: Data(codeVerifier.utf8))))
    }

    /// RFC 7636 §4.1: 32 random octets, base64url-encoded to 43 characters.
    public static func generate() -> PKCE {
        PKCE(codeVerifier: randomURLSafeString(byteCount: 32))
    }

    static func randomURLSafeString(byteCount: Int) -> String {
        var generator = SystemRandomNumberGenerator()
        let bytes = (0..<byteCount).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        return JWTPayload.base64URLEncode(Data(bytes))
    }
}
