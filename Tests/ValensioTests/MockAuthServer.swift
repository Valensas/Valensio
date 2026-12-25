//
//  MockAuthServer.swift
//  ValensioTests
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation
import SwiftUI
import AuthenticationServices
import Valensio

enum TestJWT {
    /// An unsigned JWT carrying `claims`.
    static func make(_ claims: [String: Any]) -> String {
        func segment(_ object: [String: Any]) -> String {
            try! JSONSerialization.data(withJSONObject: object).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        }
        return "\(segment(["alg": "none", "typ": "JWT"])).\(segment(claims)).signature"
    }

    static func claims(of token: String) -> [String: Any]? {
        var payload = token.components(separatedBy: ".")[1]
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        payload += String(repeating: "=", count: (4 - payload.count % 4) % 4)
        guard let data = Data(base64Encoded: payload) else { return nil }
        return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }
}

func queryParameters(_ url: URL?) -> [String: String] {
    guard let url else { return [:] }
    let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
    return Dictionary(items.map { ($0.name, $0.value ?? "") }, uniquingKeysWith: { _, last in last })
}

func formParameters(_ body: String) -> [String: String] {
    queryParameters(URL(string: "x:?" + body.replacingOccurrences(of: "+", with: "%20")))
}

/// An authorization server answering in the wire format (snake_case JSON, form-encoded requests).
final class MockAuthServer: HttpInterceptor, @unchecked Sendable {
    struct Request {
        let url: URL
        let method: String
        let headers: [String: String]
        let form: [String: String]
        var path: String { url.path }
        var query: [String: String] { queryParameters(url) }
    }

    static let clientId = "client-id"

    private let lock = NSLock()
    private var _requests: [Request] = []
    private var _nonce: String?
    var requests: [Request] { lock.withLock { _requests } }
    /// The `nonce` put in issued ID tokens; ``MockUIAuthenticator`` copies it from the authorization request.
    var nonce: String? {
        get { lock.withLock { _nonce } }
        set { lock.withLock { _nonce = newValue } }
    }

    var discoveryDelay: TimeInterval = 0
    var includeRevocationEndpoint = true
    var includeEndSessionEndpoint = true
    var refreshIncludesRefreshToken = true
    var refreshIncludesIDToken = true
    /// The `token_type` of issued tokens.
    var tokenType = "Bearer"
    /// `dpop_signing_alg_values_supported` in the metadata, left out when `nil`.
    var dpopAlgorithms: [String]?
    /// The `id_token` of the authorization code response.
    var codeExchangeIDToken: IDTokenResponse = .issued
    /// Changes the claims of every issued ID token.
    var editIDTokenClaims: (inout [String: Any]) -> Void = { _ in }

    enum IDTokenResponse {
        case issued, omitted, malformed
    }

    func requests(to path: String) -> [Request] { requests.filter { $0.path == path } }

    func intercept(request: HttpRequest, chain: (HttpRequest) async throws -> HttpResponse) async throws -> HttpResponse {
        let url = request.urlRequest.url!
        let recorded = Request(
            url: url,
            method: request.urlRequest.httpMethod ?? "GET",
            headers: request.urlRequest.allHTTPHeaderFields ?? [:],
            form: formParameters(request.body?.stream.readAll() ?? "")
        )
        lock.withLock { _requests.append(recorded) }

        if url.path.hasPrefix("/.well-known/") {
            if discoveryDelay > 0 {
                try await Task.sleep(nanoseconds: UInt64(discoveryDelay * 1_000_000_000))
            }
            return try json(metadata)
        }

        switch url.path {
        case "/token":
            switch recorded.form["grant_type"] {
            case "authorization_code" where recorded.form["code"] == "authorization-code":
                let idToken: String? = switch codeExchangeIDToken {
                case .issued: idToken("id-1")
                case .omitted: nil
                case .malformed: "not-a-jwt"
                }
                return try json(token(access: "access-1", refresh: "refresh-1", idToken: idToken))
            case "refresh_token":
                return try json(token(
                    access: "access-2",
                    refresh: refreshIncludesRefreshToken ? "refresh-2" : nil,
                    idToken: refreshIncludesIDToken ? idToken("id-2") : nil
                ))
            default:
                throw HttpStatusError(status: 400, data: Data(#"{"error":"invalid_grant"}"#.utf8))
            }
        case "/revoke", "/endSession":
            return HttpResponse(urlResponse: Self.ok(url), data: Data())
        default:
            throw HttpStatusError(status: 404, data: Data())
        }
    }

    private var metadata: [String: Any] {
        var metadata: [String: Any] = [
            "issuer": URL.httpbin.absoluteString,
            "authorization_endpoint": URL.httpbin.appendingPathComponent("authorize").absoluteString,
            "token_endpoint": URL.httpbin.appendingPathComponent("token").absoluteString,
            "code_challenge_methods_supported": ["S256"]
        ]
        if includeRevocationEndpoint {
            metadata["revocation_endpoint"] = URL.httpbin.appendingPathComponent("revoke").absoluteString
        }
        if let dpopAlgorithms {
            metadata["dpop_signing_alg_values_supported"] = dpopAlgorithms
        }
        if includeEndSessionEndpoint {
            metadata["end_session_endpoint"] = URL.httpbin.appendingPathComponent("endSession").absoluteString
        }
        return metadata
    }

    private func idToken(_ id: String) -> String {
        var claims: [String: Any] = [
            "jti": id,
            "iss": URL.httpbin.absoluteString,
            "sub": "user",
            "aud": Self.clientId,
            "exp": Date().timeIntervalSince1970 + 3600
        ]
        claims["nonce"] = nonce
        editIDTokenClaims(&claims)
        return TestJWT.make(claims)
    }

    private func token(access: String, refresh: String?, idToken: String?) -> [String: Any] {
        var token: [String: Any] = ["access_token": access, "token_type": tokenType, "expires_in": 300]
        token["refresh_token"] = refresh
        token["id_token"] = idToken
        return token
    }

    private func json(_ object: [String: Any]) throws -> HttpResponse {
        HttpResponse(urlResponse: Self.ok(URL.httpbin), data: try JSONSerialization.data(withJSONObject: object))
    }

    private static func ok(_ url: URL) -> HTTPURLResponse {
        HTTPURLResponse(url: url, statusCode: 200, httpVersion: "1.1", headerFields: nil)!
    }
}

/// Plays the user approving the request: redirects back with a code and the request's `state`.
@available(iOS 16.4, *)
@available(tvOS 16.4, *)
@available(macOS 13.3, *)
@available(watchOS 9.4, *)
final class MockUIAuthenticator: UIAuthenticator {
    let server: MockAuthServer
    /// Thrown instead of redirecting back, like a user cancelling the browser sheet.
    var error: (any Error)?
    private(set) var authorizationURL: URL?

    init(server: MockAuthServer) {
        self.server = server
    }

    @MainActor
    func authenticate(
        using url: URL,
        callbackURLScheme: String,
        preferredBrowserSession: WebAuthenticationSession.BrowserSession?
    ) async throws -> URL {
        authorizationURL = url
        if let error { throw error }
        let query = queryParameters(url)
        server.nonce = query["nonce"]

        var components = URLComponents()
        components.scheme = callbackURLScheme
        components.path = "/login"
        components.queryItems = [
            URLQueryItem(name: "code", value: "authorization-code"),
            URLQueryItem(name: "state", value: query["state"])
        ]
        return components.url!
    }
}

/// The redirect an authorization server sends back, for tests that call `handleCallback` directly.
func callbackURL(_ parameters: [String: String]) -> URL {
    var components = URLComponents(string: "valensio:/login")!
    components.queryItems = parameters.sorted { $0.key < $1.key }.map { URLQueryItem(name: $0.key, value: $0.value) }
    return components.url!
}
