//
//  JWTPayload.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

/// Reads token claims without verifying the signature.
enum JWTPayload {
    /// Base64url without padding (RFC 7515 §2).
    static func base64URLDecode(_ value: String) -> Data? {
        var base64 = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder == 1 { return nil }
        if remainder > 0 { base64 += String(repeating: "=", count: 4 - remainder) }
        return Data(base64Encoded: base64)
    }

    static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func claims(from data: Data) -> [String: Any]? {
        try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }

    /// Claims of a JWS compact serialization `header.payload.signature` (RFC 7519 §3).
    static func claims(ofJWT token: String) -> [String: Any]? {
        let segments = token.components(separatedBy: ".")
        guard segments.count >= 3, let data = base64URLDecode(segments[1]) else { return nil }
        return claims(from: data)
    }
}
