//
//  DPoPInterceptor.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.12.2026.
//

import Foundation
import OSLog

/// Sends requests with a DPoP proof (RFC 9449), and the stored access token as `Authorization: DPoP <token>` (§7.1).
///
/// Use it in place of ``BearerTokenInterceptor``, inside ``RefreshTokenInterceptor`` so a refreshed token gets a new
/// proof too. For token requests (§5), which carry a proof but no access token, use ``init(proofFactory:nonceStore:appliesTo:)``
/// on the client the ``TokenRefresher`` sends them with; with the same ``DPoPProofFactory``, since a public client's
/// refresh token is bound to the key it was requested with.
///
/// Nonces: the newest `DPoP-Nonce` a server sends, on any response, goes in the next proofs to it (§8.2). When a
/// server asks for a nonce (`use_dpop_nonce`: a `400` from an authorization server, §8, or a `401` challenge from a
/// resource server, §9), the request is sent once more with a new proof carrying it.
///
/// A `WWW-Authenticate: DPoP` challenge whose `algs` (§7.1) leaves out the key's algorithm throws
/// ``DPoPError/unsupportedAlgorithm(algorithm:serverAlgorithms:)`` instead of the response's error: every proof would be
/// rejected.
public final class DPoPInterceptor: HttpInterceptor, Sendable {
    public let proofFactory: DPoPProofFactory
    public let nonceStore: DPoPNonceStore

    private let accessToken: (@Sendable () async -> String?)?
    private let appliesTo: @Sendable (URLRequest) -> Bool
    private let logger = Logger()

    /// Sends `tokenStore`'s token with a proof.
    ///
    /// - Parameter appliesTo: Which requests get the token and a proof; others are sent as they are. Limit it to the
    ///   servers the token is for: the token and the proofs' public key shouldn't go anywhere else.
    public init<Store: TokenStore>(
        tokenStore: Store,
        proofFactory: DPoPProofFactory,
        nonceStore: DPoPNonceStore = DPoPNonceStore(),
        appliesTo: @escaping @Sendable (URLRequest) -> Bool = { _ in true }
    ) {
        self.accessToken = { await tokenStore.token?.bearerToken }
        self.proofFactory = proofFactory
        self.nonceStore = nonceStore
        self.appliesTo = appliesTo
    }

    /// Sends a proof without an access token, e.g. on token requests (§5).
    public init(
        proofFactory: DPoPProofFactory,
        nonceStore: DPoPNonceStore = DPoPNonceStore(),
        appliesTo: @escaping @Sendable (URLRequest) -> Bool = { _ in true }
    ) {
        self.accessToken = nil
        self.proofFactory = proofFactory
        self.nonceStore = nonceStore
        self.appliesTo = appliesTo
    }

    public func intercept(
        request: HttpRequest,
        chain: (HttpRequest) async throws -> HttpResponse
    ) async throws -> HttpResponse {
        guard appliesTo(request.urlRequest), let url = request.urlRequest.url else {
            return try await chain(request)
        }
        // Read once, so the retry sends the same token; a refreshed one is sent by RefreshTokenInterceptor's retry.
        let token = await accessToken?()

        let sentNonce = await nonceStore.nonce(for: url)
        do {
            return try await send(request, url: url, token: token, nonce: sentNonce, chain: chain)
        } catch let error as HttpStatusError {
            guard let nonce = error.header("DPoP-Nonce"), nonce != sentNonce, Self.isNonceChallenge(error) else {
                throw error
            }
            logger.info("Server asked for a DPoP nonce, sending the request again with it")
            return try await send(request, url: url, token: token, nonce: nonce, chain: chain)
        }
    }

    /// Sends `request` with a new proof, and keeps the nonce the server answers with, whether it succeeds or fails.
    private func send(
        _ request: HttpRequest,
        url: URL,
        token: String?,
        nonce: String?,
        chain: (HttpRequest) async throws -> HttpResponse
    ) async throws -> HttpResponse {
        do {
            let response = try await chain(signed(request, url: url, token: token, nonce: nonce))
            await rememberNonce(Self.header("DPoP-Nonce", of: response), for: url)
            return response
        } catch let error as HttpStatusError {
            await rememberNonce(error.header("DPoP-Nonce"), for: url)
            if let accepted = Self.acceptedAlgorithms(error) {
                let algorithm = try await proofFactory.algorithm()
                if !accepted.contains(algorithm) {
                    logger.error("Server accepts DPoP proofs signed with \(accepted) only, not \(algorithm)")
                    throw DPoPError.unsupportedAlgorithm(algorithm: algorithm, serverAlgorithms: accepted)
                }
            }
            throw error
        }
    }

    private func signed(_ request: HttpRequest, url: URL, token: String?, nonce: String?) async throws -> HttpRequest {
        var urlRequest = request.urlRequest
        let proof = try await proofFactory.proof(
            httpMethod: urlRequest.httpMethod ?? "GET",
            url: url,
            accessToken: token,
            nonce: nonce
        )
        // setValue replaces any earlier value: a request carries one DPoP header (§4.3).
        urlRequest.setValue(proof, forHTTPHeaderField: "DPoP")
        if let token {
            urlRequest.setValue("DPoP \(token)", forHTTPHeaderField: "Authorization")
        }
        return HttpRequest(urlRequest: urlRequest, body: request.body)
    }

    private func rememberNonce(_ nonce: String?, for url: URL) async {
        guard let nonce else { return }
        await nonceStore.store(nonce, for: url)
    }

    private static func header(_ name: String, of response: HttpResponse) -> String? {
        (response.urlResponse as? HTTPURLResponse)?.value(forHTTPHeaderField: name)
    }

    /// The space-delimited `algs` of a `WWW-Authenticate` challenge (§7.1), quoted or not; `nil` without one.
    static func acceptedAlgorithms(_ error: HttpStatusError) -> [String]? {
        guard let challenge = error.header("WWW-Authenticate"),
            let regex = try? NSRegularExpression(
                pattern: #"(?:^|[\s,])algs\s*=\s*(?:"([^"]*)"|([^\s,"]+))"#,
                options: .caseInsensitive
            ),
            let match = regex.firstMatch(in: challenge, range: NSRange(challenge.startIndex..., in: challenge))
        else { return nil }
        let range = [1, 2].lazy.map { match.range(at: $0) }.first { $0.location != NSNotFound }
        guard let range, let value = Range(range, in: challenge) else { return nil }
        let algorithms = challenge[value].split(separator: " ").map(String.init)
        return algorithms.isEmpty ? nil : algorithms
    }

    /// `use_dpop_nonce` from an authorization server (a `400` error response, §8) or a resource server (a `401`
    /// challenge, §9).
    static func isNonceChallenge(_ error: HttpStatusError) -> Bool {
        switch error.status {
        case 400:
            return OAuth2ErrorResponse(error)?.error == "use_dpop_nonce"
        case 401:
            return error.header("WWW-Authenticate")?.hasAuthParam(name: "error", value: "use_dpop_nonce") ?? false
        default:
            return false
        }
    }
}
