//
//  TokenExpiry.swift
//  Valensio
//
//  Created by Ahmet Geymen on 19.11.2026.
//

import Foundation

/// Supported token formats for client-side expiration checking.
public enum TokenFormat: Sendable {
    /// PASETO `v4.public` tokens: `v4.public.<payload || 64-byte Ed25519 signature>`.
    case pasetoV4Public
    /// JSON Web Tokens: `header.payload.signature`.
    case jwt
}

/// Stateless, reusable inspector for deciding whether a bearer token has expired
/// based on its `exp` claim, without verifying the signature.
///
/// This is a *proactive* check (e.g. at app launch). ``RefreshTokenInterceptor`` refreshes on a 401, and before
/// sending with ``ProactiveRefreshPolicy/tokenClaims(format:leeway:)``.
public enum TokenExpiry {

    /// Evaluates whether a token has expired based on its `exp` claim.
    /// - Parameters:
    ///   - token: The raw token string (PASETO or JWT).
    ///   - format: The format guiding how segments and payload are parsed.
    ///   - clockSkew: Safety buffer (seconds) applied against clock skew. Defaults to 60.
    /// - Returns: `true` if the token is expired, malformed, or unparseable; `false` otherwise.
    public static func isExpired(
        _ token: String,
        format: TokenFormat,
        clockSkew: TimeInterval = 60
    ) -> Bool {
        guard let expirationDate = expirationDate(of: token, format: format) else { return true }
        // Apply the clock-skew safety buffer
        return Date() >= expirationDate.addingTimeInterval(-clockSkew)
    }

    /// The token's `exp` claim (RFC 7519 §4.1.4), or `nil` if the token is malformed, unparseable or has no `exp`.
    ///
    /// Unlike ``isExpired(_:format:clockSkew:)``, an unreadable token gives `nil` rather than counting as expired, so
    /// callers can tell "expires now" from "unknown".
    public static func expirationDate(of token: String, format: TokenFormat) -> Date? {
        let segments = token.components(separatedBy: ".")

        // 1. Basic segment count validation based on token type
        let payloadSegmentIndex: Int
        switch format {
        case .pasetoV4Public:
            // v4.public format: v4.public.<payload_and_sig> (3 segments expected)
            guard segments.count >= 3, segments[0] == "v4", segments[1] == "public" else { return nil }
            payloadSegmentIndex = 2
        case .jwt:
            // JWT format: header.payload.signature (3 segments expected)
            guard segments.count >= 3 else { return nil }
            payloadSegmentIndex = 1
        }

        guard let decodedData = JWTPayload.base64URLDecode(segments[payloadSegmentIndex]) else {
            return nil
        }

        // 2. Extract JSON payload data depending on token type architecture
        let jsonData: Data
        switch format {
        case .pasetoV4Public:
            // PASETO v4.public appends a 64-byte Ed25519 signature at the end of the decoded segment
            let signatureLength = 64
            guard decodedData.count > signatureLength else { return nil }
            jsonData = decodedData.subdata(in: 0..<(decodedData.count - signatureLength))
        case .jwt:
            // JWT payload segment consists directly of pure JSON data
            jsonData = decodedData
        }

        // 3. Parse JSON claims dictionary and extract 'exp' (RFC 7519 §4.1.4)
        guard let json = JWTPayload.claims(from: jsonData), let exp = json["exp"] else {
            return nil
        }

        if let timestamp = exp as? NSNumber {
            return Date(timeIntervalSince1970: timestamp.doubleValue)
        } else if let timestampDouble = exp as? Double {
            return Date(timeIntervalSince1970: timestampDouble)
        } else if let timestampInt = exp as? Int {
            return Date(timeIntervalSince1970: Double(timestampInt))
        } else if let dateString = exp as? String {
            return ISO8601DateFormatter().date(from: dateString)
        } else {
            return nil
        }
    }
}
