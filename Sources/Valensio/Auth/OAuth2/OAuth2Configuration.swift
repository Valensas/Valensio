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
    /// Binds tokens to a key with DPoP (RFC 9449), or `nil` for bearer tokens.
    public var dpop: DPoPOptions?

    public init(
        clientId: String,
        clientAuthentication: ClientAuthentication = .none,
        redirectURI: URL,
        scopes: [String] = [],
        usePKCE: Bool = true,
        dpop: DPoPOptions? = nil
    ) {
        self.clientId = clientId
        self.clientAuthentication = clientAuthentication
        self.redirectURI = redirectURI
        self.scopes = scopes
        self.usePKCE = usePKCE
        self.dpop = dpop
    }

    /// Uses `<appScheme>:/login` as the redirect URI (RFC 8252 §7.1).
    public init(
        clientId: String,
        clientAuthentication: ClientAuthentication = .none,
        appScheme: String,
        scopes: [String] = [],
        usePKCE: Bool = true,
        dpop: DPoPOptions? = nil
    ) {
        var components = URLComponents()
        components.scheme = appScheme
        components.path = "/login"
        self.init(
            clientId: clientId,
            clientAuthentication: clientAuthentication,
            redirectURI: components.url!,
            scopes: scopes,
            usePKCE: usePKCE,
            dpop: dpop
        )
    }
}

/// How an ``OAuth2Client`` uses DPoP (RFC 9449).
///
/// The token requests get their proofs from a ``DPoPInterceptor`` on the client's ``HttpClient``: give it the same
/// ``DPoPProofFactory``, e.g. `OAuth2Client(configuration:metadata:interceptors: [DPoPInterceptor(proofFactory:)])`.
public struct DPoPOptions: Sendable {
    public var proofFactory: DPoPProofFactory
    /// Whether a token response whose `token_type` isn't `DPoP` is discarded, throwing
    /// ``DPoPError/tokenNotBound(tokenType:)``: the server didn't bind the token to the key (RFC 9449 §5).
    public var requiresBoundTokens: Bool
    /// Whether authorization requests carry `dpop_jkt`, binding the authorization code to the key (RFC 9449 §10).
    public var bindsAuthorizationCode: Bool

    public init(proofFactory: DPoPProofFactory, requiresBoundTokens: Bool = true, bindsAuthorizationCode: Bool = true) {
        self.proofFactory = proofFactory
        self.requiresBoundTokens = requiresBoundTokens
        self.bindsAuthorizationCode = bindsAuthorizationCode
    }
}
