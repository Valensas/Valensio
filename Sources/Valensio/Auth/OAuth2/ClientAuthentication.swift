//
//  ClientAuthentication.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

/// How the client authenticates to the token and revocation endpoints.
public enum ClientAuthentication: Equatable, Sendable {
    /// Public client: only `client_id` is sent (RFC 6749 §2.1, RFC 8252 §8.5).
    case none
    /// `Authorization: Basic` (RFC 6749 §2.3.1).
    case clientSecretBasic(String)
    /// `client_id` and `client_secret` in the body (RFC 6749 §2.3.1).
    case clientSecretPost(String)

    func apply(clientId: String, body: inout [String: String], headers: inout [String: String]) {
        switch self {
        case .none:
            body["client_id"] = clientId
        case .clientSecretBasic(let secret):
            // RFC 6749 §2.3.1: form-encode id and secret before base64.
            let credentials = "\(Self.formEncode(clientId)):\(Self.formEncode(secret))"
            headers["Authorization"] = "Basic " + Data(credentials.utf8).base64EncodedString()
        case .clientSecretPost(let secret):
            body["client_id"] = clientId
            body["client_secret"] = secret
        }
    }

    /// `application/x-www-form-urlencoded` (RFC 6749 Appendix B).
    static func formEncode(_ value: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "*-._ ")
        return (value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value)
            .replacingOccurrences(of: " ", with: "+")
    }
}
