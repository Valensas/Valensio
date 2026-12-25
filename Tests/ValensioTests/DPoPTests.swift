//
//  DPoPTests.swift
//  ValensioTests
//
//  Created by Ahmet Geymen on 25.12.2026.
//

import CryptoKit
import Foundation
import Security
import Testing
@testable import Valensio

/// A DPoP proof JWT split into its parts, with its signature checked against the `jwk` header.
private struct DecodedProof {
    let header: [String: Any]
    let claims: [String: Any]
    let signatureIsValid: Bool

    init(_ proof: String) throws {
        struct Malformed: Error {}
        func decode(_ segment: String) throws -> Data {
            guard let data = JWTPayload.base64URLDecode(segment) else { throw Malformed() }
            return data
        }
        func object(_ segment: String) throws -> [String: Any] {
            guard let object = JWTPayload.claims(from: try decode(segment)) else { throw Malformed() }
            return object
        }

        let parts = proof.components(separatedBy: ".")
        try #require(parts.count == 3)
        header = try object(parts[0])
        claims = try object(parts[1])

        let jwk = try #require(header["jwk"] as? [String: String])
        let x = try decode(jwk["x"] ?? "")
        let y = try decode(jwk["y"] ?? "")
        let publicKey = try P256.Signing.PublicKey(x963Representation: Data([0x04]) + x + y)
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: try decode(parts[2]))
        signatureIsValid = publicKey.isValidSignature(signature, for: Data("\(parts[0]).\(parts[1])".utf8))
    }

    var jti: String? { claims["jti"] as? String }
    var nonce: String? { claims["nonce"] as? String }
    var ath: String? { claims["ath"] as? String }
}

private func ath(_ token: String) -> String {
    JWTPayload.base64URLEncode(Data(SHA256.hash(data: Data(token.utf8))))
}

private final class InMemoryKeyStorage: DPoPKeyStorage, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: P256DPoPKey.Persisted?
    private var _saves = 0

    init(_ stored: P256DPoPKey.Persisted? = nil) { self.stored = stored }

    var saves: Int { lock.withLock { _saves } }
    func load() throws -> P256DPoPKey.Persisted? { lock.withLock { stored } }
    func save(_ key: P256DPoPKey.Persisted) throws { lock.withLock { stored = key; _saves += 1 } }
    func delete() throws { lock.withLock { stored = nil } }
}

// MARK: - Proofs

struct DPoPProofTests {
    let key = try! P256DPoPKey.generate(secureEnclave: false)
    let now = Date(timeIntervalSince1970: 1_700_000_000)

    var factory: DPoPProofFactory {
        let now = now
        return DPoPProofFactory(key: key, now: { now })
    }

    @Test
    func proofHasTheHeaderAndClaimsOfRFC9449() async throws {
        let proof = try DecodedProof(await factory.proof(
            httpMethod: "POST",
            url: URL(string: "https://server.example.com/token?a=b#frag")!
        ))

        // §4.2
        #expect(proof.header["typ"] as? String == "dpop+jwt")
        #expect(proof.header["alg"] as? String == "ES256")
        #expect(proof.header["jwk"] as? [String: String] == [
            "kty": "EC", "crv": "P-256", "x": key.publicJWK.x, "y": key.publicJWK.y
        ])
        #expect(proof.signatureIsValid)
        #expect(proof.claims["htm"] as? String == "POST")
        #expect(proof.claims["htu"] as? String == "https://server.example.com/token")
        #expect(proof.claims["iat"] as? Int == 1_700_000_000)
        #expect(UUID(uuidString: try #require(proof.jti)) != nil)
        #expect(proof.ath == nil)
        #expect(proof.nonce == nil)
    }

    @Test
    func proofBindsTheAccessTokenAndNonce() async throws {
        let proof = try DecodedProof(await factory.proof(
            httpMethod: "GET",
            url: URL(string: "https://resource.example.org/protectedresource")!,
            accessToken: "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU",
            nonce: "eyJ7S_zG.eyJH0-Z.HX4w-7v"
        ))

        // RFC 9449 §7.1, Figure 14: the `ath` of this access token.
        #expect(proof.ath == "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo")
        #expect(proof.nonce == "eyJ7S_zG.eyJH0-Z.HX4w-7v")
        #expect(proof.signatureIsValid)
    }

    /// Proofs from the backend's DPoP guide, which passed its proof check: the same JWS form (base64url without
    /// padding, a raw `R || S` signature, the `jwk` coordinates) as the proofs made here.
    @Test(arguments: [
        ("POST", "https://api.example.com/flow/start", nil, "eyJhbGciOiJFUzI1NiIsImp3ayI6eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6InRiQU5FM1JFcm9QcnJYdkdVUWw5LTdOUXZNaFFBaWh4ZWV6a3BMVzVacWMiLCJ5IjoiMl8yOXlsYTNwWXp2STI1RmtlN0o5UC1tb0tveG5BejJSYXVBYVRwQ045RSJ9LCJ0eXAiOiJkcG9wK2p3dCJ9.eyJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9hcGkuZXhhbXBsZS5jb20vZmxvdy9zdGFydCIsImlhdCI6MTc5Njk5MjUwMCwianRpIjoiMGI4ZTFjM2EtNmYyZC00YTU3LTljNDEtMmU3ZDVhOWY4YjEwIn0.1Q8Z793q7f4Cf8k6uFBpzry8taZHt9Ndz3_vYbIxN5ysfCTclCiRRGYaNHYnWETWejRWXoptnJR9sZG0BTdllQ"),
        ("GET", "https://api.example.com/v1/screens/by-name/home", "v4.public.example", "eyJhbGciOiJFUzI1NiIsImp3ayI6eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6InRiQU5FM1JFcm9QcnJYdkdVUWw5LTdOUXZNaFFBaWh4ZWV6a3BMVzVacWMiLCJ5IjoiMl8yOXlsYTNwWXp2STI1RmtlN0o5UC1tb0tveG5BejJSYXVBYVRwQ045RSJ9LCJ0eXAiOiJkcG9wK2p3dCJ9.eyJhdGgiOiJCT2FZZndHeHFfdzVSOHk3UDdvR3VSa1YzZ0N1LUFVa09aWFVrVkFOOUk4IiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9hcGkuZXhhbXBsZS5jb20vdjEvc2NyZWVucy9ieS1uYW1lL2hvbWUiLCJpYXQiOjE3OTY5OTI1NTAsImp0aSI6IjVmMGM2ZjFlLThhNTMtNGIwZS05YTUzLTBkNmY1ZjdjMmIxMSJ9.uTi_Epk55RyFMUWl253ZJyttcF6RLk-nCrtky0w7DEhAmN1s4g318OeTn4otPYOzdG6NTwJXfLx9ab7MyjyKJQ"),
        ("POST", "https://api.example.com/oauth/token", nil, "eyJhbGciOiJFUzI1NiIsImp3ayI6eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6InRiQU5FM1JFcm9QcnJYdkdVUWw5LTdOUXZNaFFBaWh4ZWV6a3BMVzVacWMiLCJ5IjoiMl8yOXlsYTNwWXp2STI1RmtlN0o5UC1tb0tveG5BejJSYXVBYVRwQ045RSJ9LCJ0eXAiOiJkcG9wK2p3dCJ9.eyJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9hcGkuZXhhbXBsZS5jb20vb2F1dGgvdG9rZW4iLCJpYXQiOjE3OTY5OTI4NTAsImp0aSI6ImMyYTllN2Q0LTFiM2YtNGU4Ni1hNWQyLTdmMGI5YzZlM2EyMSJ9.qfwAmrMzh4RIUmf0jc7ruaDlQMOWh9weoKlH1Gc2CIZTbLoZPqQRW85BIdVXXlkO2DZcl7750tlxsOTz78MATg"),
    ] as [(String, String, String?, String)])
    func backendExampleProofsCheckOut(method: String, htu: String, accessToken: String?, proof: String) throws {
        let decoded = try DecodedProof(proof)
        #expect(decoded.signatureIsValid)
        #expect(decoded.header["typ"] as? String == "dpop+jwt")
        #expect(decoded.claims["htm"] as? String == method)
        #expect(decoded.claims["htu"] as? String == htu)
        #expect(decoded.ath == accessToken.map(ath))
    }

    @Test
    func everyProofIsNew() async throws {
        let url = URL(string: "https://server.example.com/token")!
        let first = try DecodedProof(await factory.proof(httpMethod: "POST", url: url))
        let second = try DecodedProof(await factory.proof(httpMethod: "POST", url: url))
        #expect(first.jti != second.jti) // §4, §7.3
    }

    @Test
    func thumbprintMatchesRFC9449Example() {
        // RFC 9449 §6.1: the `jkt` of the example key.
        let jwk = JWK(
            crv: "P-256",
            x: "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
            y: "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA"
        )
        #expect(jwk.thumbprint == "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")
    }

    @Test
    func publicKeyCoordinatesAreFullLength() {
        // RFC 7518 §6.2.1.2: 32 bytes each, 43 base64url characters.
        for _ in 0..<20 {
            let jwk = try! P256DPoPKey.generate(secureEnclave: false).publicJWK
            #expect(jwk.x.count == 43)
            #expect(jwk.y.count == 43)
        }
    }

    @Test
    func requireBoundTokenAcceptsOnlyDPoP() throws {
        try DPoPError.requireBoundToken(tokenType: "DPoP")
        try DPoPError.requireBoundToken(tokenType: "dpop") // RFC 6749 §5.1: case-insensitive
        #expect(throws: DPoPError.tokenNotBound(tokenType: "Bearer")) {
            try DPoPError.requireBoundToken(tokenType: "Bearer")
        }
        #expect(throws: DPoPError.tokenNotBound(tokenType: nil)) {
            try DPoPError.requireBoundToken(tokenType: nil)
        }
    }
}

// MARK: - Keys

struct DPoPKeyStoreTests {
    @Test
    func persistedKeyLoadsAsTheSameKey() throws {
        let key = try P256DPoPKey.generate(secureEnclave: false)
        let loaded = try P256DPoPKey(persisted: key.persisted)
        #expect(loaded.publicJWK == key.publicJWK)
        #expect(!loaded.isInSecureEnclave)
    }

    @Test
    func makesTheKeyOnceAndKeepsIt() async throws {
        let storage = InMemoryKeyStorage()
        let first = try await DPoPKeyStore(storage: storage, secureEnclave: false).key()
        let again = try await DPoPKeyStore(storage: storage, secureEnclave: false).key()
        #expect(first.publicJWK == again.publicJWK)
        #expect(storage.saves == 1)
    }

    @Test
    func resetMakesANewKey() async throws {
        let store = DPoPKeyStore(storage: InMemoryKeyStorage(), secureEnclave: false)
        let first = try await store.key()
        try await store.reset()
        #expect(try await store.key().publicJWK != first.publicJWK)
    }

    @Test
    func replacesAKeyThatCantBeLoaded() async throws {
        let storage = InMemoryKeyStorage(.init(kind: .secureEnclave, data: Data("not a key".utf8)))
        let key = try await DPoPKeyStore(storage: storage, secureEnclave: false).key()
        #expect(try storage.load() == key.persisted)
    }

    /// A Swift package's test bundle runs without a host app on the iOS simulator, so it can't reach the Keychain
    /// (`errSecMissingEntitlement`); the storage is only checked where it can.
    @Test(.enabled(if: keychainIsReachable(), "The Keychain needs an entitled host app here"))
    func keychainStorageRoundTrips() throws {
        let storage = KeychainDPoPKeyStorage(service: "valensio-tests-\(UUID().uuidString)")
        defer { try? storage.delete() }
        let key = try P256DPoPKey.generate(secureEnclave: false)

        #expect(try storage.load() == nil)
        try storage.save(key.persisted)
        try storage.save(key.persisted) // replaces, doesn't fail as a duplicate
        #expect(try storage.load() == key.persisted)
        try storage.delete()
        #expect(try storage.load() == nil)
    }
}

/// Whether this process can write to the Keychain: adds and deletes a probe item.
private func keychainIsReachable() -> Bool {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "valensio-tests-probe-\(UUID().uuidString)",
        kSecAttrAccount as String: "probe",
    ]
    var item = query
    item[kSecValueData as String] = Data("probe".utf8)
    guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { return false }
    SecItemDelete(query as CFDictionary)
    return true
}

// MARK: - Nonces

struct DPoPNonceStoreTests {
    @Test
    func keepsTheNewestNoncePerOrigin() async {
        let store = DPoPNonceStore()
        await store.store("as-1", for: URL(string: "https://as.example.com/token")!)
        await store.store("as-2", for: URL(string: "https://AS.example.com:443/other")!)
        await store.store("rs-1", for: URL(string: "https://rs.example.com/resource")!)

        #expect(await store.nonce(for: URL(string: "https://as.example.com/token")!) == "as-2")
        #expect(await store.nonce(for: URL(string: "https://rs.example.com/x")!) == "rs-1")
        #expect(await store.nonce(for: URL(string: "https://rs.example.com:8443/x")!) == nil)
        #expect(await store.nonce(for: URL(string: "http://rs.example.com/x")!) == nil)
    }
}

// MARK: - Interceptor

/// Answers each request with the next of `responses`, and records what was sent.
private actor FakeServer {
    enum Answer {
        case ok(headers: [String: String] = [:])
        case error(HttpStatusError)
    }

    private var answers: [Answer]
    private(set) var sent: [URLRequest] = []

    init(_ answers: [Answer]) { self.answers = answers }

    /// Records `request` and returns the headers of the answer, or throws its error.
    private func receive(_ request: URLRequest) throws -> [String: String] {
        sent.append(request)
        let answer = answers.isEmpty ? .ok() : answers.removeFirst()
        switch answer {
        case .ok(let headers): return headers
        case .error(let error): throw error
        }
    }

    nonisolated func respond(to request: URLRequest) async throws -> HttpResponse {
        let headers = try await receive(request)
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "1.1", headerFields: headers)!
        return HttpResponse(urlResponse: response, data: Data())
    }

    nonisolated func proofs() async throws -> [DecodedProof] {
        try await sent.map { try DecodedProof($0.value(forHTTPHeaderField: "DPoP") ?? "") }
    }
}

struct DPoPInterceptorTests {
    static let url = URL(string: "https://api.example.com/accounts?page=2")!
    let factory = DPoPProofFactory(key: try! P256DPoPKey.generate(secureEnclave: false))

    @concurrent
    private static func send(
        through interceptor: some HttpInterceptor & Sendable,
        to server: FakeServer,
        url: URL = url,
        method: String = "GET"
    ) async throws {
        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = method
        _ = try await interceptor.intercept(request: HttpRequest(urlRequest: urlRequest, body: nil)) {
            try await server.respond(to: $0.urlRequest)
        }
    }

    @Test
    func sendsTheTokenWithTheDPoPSchemeAndABoundProof() async throws {
        let server = FakeServer([.ok()])
        let interceptor = DPoPInterceptor(tokenStore: makeTokenStore(), proofFactory: factory)
        try await Self.send(through: interceptor, to: server)

        let request = try #require(await server.sent.first)
        #expect(request.value(forHTTPHeaderField: "Authorization") == "DPoP old-token") // §7.1
        let proof = try #require(await server.proofs().first)
        #expect(proof.ath == ath("old-token"))
        #expect(proof.claims["htm"] as? String == "GET")
        #expect(proof.claims["htu"] as? String == "https://api.example.com/accounts")
        #expect(proof.signatureIsValid)
    }

    @Test
    func sendsAProofAloneWithoutAToken() async throws {
        let server = FakeServer([.ok()])
        for interceptor in [
            DPoPInterceptor(proofFactory: factory),
            DPoPInterceptor(tokenStore: makeTokenStore(nil), proofFactory: factory),
        ] {
            try await Self.send(through: interceptor, to: server, method: "POST")
        }

        for request in await server.sent {
            #expect(request.value(forHTTPHeaderField: "Authorization") == nil)
        }
        for proof in try await server.proofs() {
            #expect(proof.ath == nil)
            #expect(proof.claims["htm"] as? String == "POST")
        }
    }

    @Test
    func leavesRequestsItDoesntApplyToAlone() async throws {
        let server = FakeServer([.ok()])
        let interceptor = DPoPInterceptor(
            tokenStore: makeTokenStore(),
            proofFactory: factory,
            appliesTo: { $0.url?.host == "api.example.com" }
        )
        try await Self.send(through: interceptor, to: server, url: URL(string: "https://cdn.example.com/logo.png")!)

        let request = try #require(await server.sent.first)
        #expect(request.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(request.value(forHTTPHeaderField: "DPoP") == nil)
    }

    @Test(arguments: [
        // §9: a resource server's challenge
        HttpStatusError(
            status: 401,
            data: Data(),
            headers: [
                "WWW-Authenticate": #"DPoP error="use_dpop_nonce", error_description="Resource server requires nonce""#,
                "DPoP-Nonce": "eyJ7S_zG.eyJH0-Z.HX4w-7v",
            ]
        ),
        // §8: an authorization server's error response
        HttpStatusError(
            status: 400,
            data: Data(#"{"error":"use_dpop_nonce","error_description":"Authorization server requires nonce"}"#.utf8),
            headers: ["DPoP-Nonce": "eyJ7S_zG.eyJH0-Z.HX4w-7v"]
        ),
    ])
    func retriesOnceWithTheNonceTheServerAskedFor(challenge: HttpStatusError) async throws {
        let server = FakeServer([.error(challenge), .ok()])
        let nonces = DPoPNonceStore()
        let interceptor = DPoPInterceptor(tokenStore: makeTokenStore(), proofFactory: factory, nonceStore: nonces)
        try await Self.send(through: interceptor, to: server)

        let proofs = try await server.proofs()
        try #require(proofs.count == 2)
        #expect(proofs[0].nonce == nil)
        #expect(proofs[1].nonce == "eyJ7S_zG.eyJH0-Z.HX4w-7v")
        #expect(proofs[0].jti != proofs[1].jti) // §7.3
        #expect(proofs[1].ath == ath("old-token"))
        #expect(await nonces.nonce(for: Self.url) == "eyJ7S_zG.eyJH0-Z.HX4w-7v")
    }

    @Test
    func usesANonceSentOnASuccessfulResponse() async throws {
        // §8.2: the newest nonce, from any response, goes in the next proof.
        let server = FakeServer([.ok(headers: ["DPoP-Nonce": "nonce-1"]), .ok(headers: ["DPoP-Nonce": "nonce-2"]), .ok()])
        let interceptor = DPoPInterceptor(proofFactory: factory)
        for _ in 0..<3 {
            try await Self.send(through: interceptor, to: server)
        }
        #expect(try await server.proofs().map(\.nonce) == [nil, "nonce-1", "nonce-2"])
    }

    @Test
    func doesntRetryWhenTheNonceDidntChange() async throws {
        let challenge = HttpStatusError(
            status: 401,
            data: Data(),
            headers: ["WWW-Authenticate": #"DPoP error="use_dpop_nonce""#, "DPoP-Nonce": "nonce-1"]
        )
        let server = FakeServer([.ok(headers: ["DPoP-Nonce": "nonce-1"]), .error(challenge)])
        let interceptor = DPoPInterceptor(proofFactory: factory)
        try await Self.send(through: interceptor, to: server)

        await #expect(throws: HttpStatusError.self) {
            try await Self.send(through: interceptor, to: server)
        }
        #expect(await server.sent.count == 2)
    }

    @Test
    func retriesTheNonceChallengeOnlyOnce() async throws {
        func challenge(_ nonce: String) -> FakeServer.Answer {
            .error(HttpStatusError(
                status: 401,
                data: Data(),
                headers: ["WWW-Authenticate": #"DPoP error="use_dpop_nonce""#, "DPoP-Nonce": nonce]
            ))
        }
        let server = FakeServer([challenge("nonce-1"), challenge("nonce-2")])
        let nonces = DPoPNonceStore()
        let interceptor = DPoPInterceptor(proofFactory: factory, nonceStore: nonces)

        await #expect(throws: HttpStatusError.self) {
            try await Self.send(through: interceptor, to: server)
        }
        #expect(await server.sent.count == 2)
        #expect(await nonces.nonce(for: Self.url) == "nonce-2")
    }

    @Test
    func doesntRetryOtherErrors() async throws {
        let invalidToken = HttpStatusError(
            status: 401,
            data: Data(),
            headers: ["WWW-Authenticate": #"DPoP error="invalid_token", algs="ES256""#, "DPoP-Nonce": "nonce-1"]
        )
        let server = FakeServer([.error(invalidToken)])
        let nonces = DPoPNonceStore()
        let interceptor = DPoPInterceptor(tokenStore: makeTokenStore(), proofFactory: factory, nonceStore: nonces)

        await #expect(throws: HttpStatusError.self) {
            try await Self.send(through: interceptor, to: server)
        }
        #expect(await server.sent.count == 1)
        #expect(await nonces.nonce(for: Self.url) == "nonce-1")
    }

    @Test
    func throwsWhenTheChallengeDoesntAcceptTheKeysAlgorithm() async throws {
        let challenge = HttpStatusError(
            status: 401,
            data: Data(),
            headers: ["WWW-Authenticate": #"DPoP error="invalid_dpop_proof", algs="RS256 PS256""#]
        )
        let server = FakeServer([.error(challenge)])
        let interceptor = DPoPInterceptor(tokenStore: makeTokenStore(), proofFactory: factory)

        await #expect(throws: DPoPError.unsupportedAlgorithm(algorithm: "ES256", serverAlgorithms: ["RS256", "PS256"])) {
            try await Self.send(through: interceptor, to: server)
        }
    }

    @Test(arguments: [
        (#"DPoP realm="api", algs="ES256 RS256", error="invalid_token""#, ["ES256", "RS256"]),
        (#"DPoP algs=ES256"#, ["ES256"]),
        (#"Bearer realm="api", DPoP algs="PS256""#, ["PS256"]),
        (#"DPoP error="invalid_token""#, nil),
        (#"DPoP algs="""#, nil),
    ] as [(String, [String]?)])
    func readsTheChallengesAlgorithms(challenge: String, algorithms: [String]?) {
        let error = HttpStatusError(status: 401, data: Data(), headers: ["WWW-Authenticate": challenge])
        #expect(DPoPInterceptor.acceptedAlgorithms(error) == algorithms)
    }

    @Test
    func refreshedTokenIsSentWithANewProof() async throws {
        let invalidToken = HttpStatusError(
            status: 401,
            data: Data(),
            headers: ["WWW-Authenticate": #"DPoP error="invalid_token""#]
        )
        let server = FakeServer([.error(invalidToken), .ok()])
        let store = makeTokenStore()
        let interceptor = DPoPInterceptor(tokenStore: store, proofFactory: factory)
        let refresh = RefreshTokenInterceptor(
            refresher: MockTokenRefresher(),
            tokenStore: store,
            configuration: .init(refreshTrigger: .invalidTokenChallenge)
        )

        try await Self.sendChained(refresh, interceptor, to: server)

        let sent = await server.sent
        #expect(sent.map { $0.value(forHTTPHeaderField: "Authorization") } == ["DPoP old-token", "DPoP new-token"])
        #expect(try await server.proofs().map(\.ath) == [ath("old-token"), ath("new-token")])
    }

    @concurrent
    private static func sendChained(
        _ outer: some HttpInterceptor & Sendable,
        _ inner: some HttpInterceptor & Sendable,
        to server: FakeServer
    ) async throws {
        let request = HttpRequest(urlRequest: URLRequest(url: url), body: nil)
        _ = try await outer.intercept(request: request) { request in
            try await inner.intercept(request: request) { try await server.respond(to: $0.urlRequest) }
        }
    }
}

// MARK: - OAuth 2.0

struct DPoPOAuth2ClientTests {
    let factory = DPoPProofFactory(key: try! P256DPoPKey.generate(secureEnclave: false))

    private func makeClient(_ server: MockAuthServer, requiresBoundTokens: Bool = true) -> OAuth2Client {
        OAuth2Client(
            configuration: OAuth2Configuration(
                clientId: MockAuthServer.clientId,
                appScheme: "valensio",
                dpop: DPoPOptions(proofFactory: factory, requiresBoundTokens: requiresBoundTokens)
            ),
            metadata: .discovery(issuer: .httpbin),
            interceptors: [DPoPInterceptor(proofFactory: factory), server]
        )
    }

    @Test
    func authorizationRequestCarriesTheKeyThumbprint() async throws {
        let request = try await makeClient(MockAuthServer()).makeAuthorizationRequest()
        #expect(queryParameters(request.url)["dpop_jkt"] == (try await factory.publicJWK().thumbprint)) // §10
    }

    @Test
    func tokenRequestsCarryAProofAndAcceptBoundTokens() async throws {
        let server = MockAuthServer()
        server.tokenType = "DPoP"
        let client = makeClient(server)
        let request = try await client.makeAuthorizationRequest()
        let token = try await client.handleCallback(
            callbackURL(["code": "authorization-code", "state": request.state]),
            for: request
        )
        _ = try await client.refresh(token)

        let tokenRequests = server.requests(to: "/token")
        #expect(tokenRequests.count == 2)
        for request in tokenRequests {
            let proof = try DecodedProof(request.headers["DPoP"] ?? "")
            #expect(proof.claims["htm"] as? String == "POST")
            #expect(proof.claims["htu"] as? String == URL.httpbin.appendingPathComponent("token").absoluteString)
            #expect(proof.ath == nil)
        }
    }

    @Test
    func discardsTokensThatArentBound() async throws {
        let server = MockAuthServer() // issues `Bearer` tokens
        let client = makeClient(server)
        await #expect(throws: DPoPError.tokenNotBound(tokenType: "Bearer")) {
            _ = try await client.refresh(refreshToken: "refresh-1", as: OAuth2Token.self)
        }
    }

    @Test
    func refusesAServerThatDoesntAcceptTheKeysAlgorithm() async throws {
        let server = MockAuthServer()
        server.tokenType = "DPoP"
        server.dpopAlgorithms = ["RS256", "PS256"] // RFC 9449 §5.1
        let client = makeClient(server)
        let unsupported = DPoPError.unsupportedAlgorithm(algorithm: "ES256", serverAlgorithms: ["RS256", "PS256"])

        await #expect(throws: unsupported) {
            _ = try await client.makeAuthorizationRequest()
        }
        await #expect(throws: unsupported) {
            _ = try await client.refresh(refreshToken: "refresh-1", as: OAuth2Token.self)
        }
        #expect(server.requests(to: "/token").isEmpty)
    }

    @Test
    func acceptsAServerListingTheKeysAlgorithm() async throws {
        let server = MockAuthServer()
        server.tokenType = "DPoP"
        server.dpopAlgorithms = ["RS256", "ES256"]
        let token: OAuth2Token = try await makeClient(server).refresh(refreshToken: "refresh-1")
        #expect(token.tokenType == "DPoP")
    }

    @Test
    func keepsUnboundTokensWhenAllowed() async throws {
        let client = makeClient(MockAuthServer(), requiresBoundTokens: false)
        let token: OAuth2Token = try await client.refresh(refreshToken: "refresh-1")
        #expect(token.tokenType == "Bearer")
    }
}
