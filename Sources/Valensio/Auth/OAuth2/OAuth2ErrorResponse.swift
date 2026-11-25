//
//  OAuth2ErrorResponse.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

/// An OAuth error answer (RFC 6749 §4.1.2.1, §5.2), e.g. `{"error": "invalid_grant"}`.
public struct OAuth2ErrorResponse: Equatable, Codable, Sendable {
    public let error: String
    public let errorDescription: String?
    public let errorURI: String?

    public init(error: String, errorDescription: String? = nil, errorURI: String? = nil) {
        self.error = error
        self.errorDescription = errorDescription
        self.errorURI = errorURI
    }

    enum CodingKeys: String, CodingKey {
        case error
        case errorDescription = "error_description"
        case errorURI = "error_uri"
    }

    /// Decodes the body of a failed token request.
    public init?(_ error: HttpStatusError) {
        guard let body = try? JSONDecoder().decode(Self.self, from: error.data) else { return nil }
        self = body
    }
}
