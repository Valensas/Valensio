//
//  OAuth2Configuration.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

public struct OAuth2Configuration: Sendable {
    public var clientId: String
    public var clientAuthentication: ClientAuthentication
    /// RFC 6749 §3.1.2
    public var redirectURI: URL
    public var scopes: [String]
    /// RFC 7636; recommended for every client (RFC 9700 §2.1.1).
    public var usePKCE: Bool

    public init(
        clientId: String,
        clientAuthentication: ClientAuthentication = .none,
        redirectURI: URL,
        scopes: [String] = [],
        usePKCE: Bool = true
    ) {
        self.clientId = clientId
        self.clientAuthentication = clientAuthentication
        self.redirectURI = redirectURI
        self.scopes = scopes
        self.usePKCE = usePKCE
    }

    /// Uses `<appScheme>:/login` as the redirect URI (RFC 8252 §7.1).
    public init(
        clientId: String,
        clientAuthentication: ClientAuthentication = .none,
        appScheme: String,
        scopes: [String] = [],
        usePKCE: Bool = true
    ) {
        var components = URLComponents()
        components.scheme = appScheme
        components.path = "/login"
        self.init(
            clientId: clientId,
            clientAuthentication: clientAuthentication,
            redirectURI: components.url!,
            scopes: scopes,
            usePKCE: usePKCE
        )
    }
}
