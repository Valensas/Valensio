# Valensio

A lightweight, async/await HTTP client for Apple platforms, built on `URLSession`.

Valensio provides a small, composable API with a request pipeline, interceptors, pluggable body encoding and decoding, and OAuth 2.0 and OpenID Connect (OIDC) clients.

## Features

- **`HttpClient`** — An async `URLSession`-based client with request and response body encoding and decoding.
- **`UrlHttpClient`** — A convenience subclass that binds requests to a base URL and relative paths.
- **Interceptors** — A composable `HttpInterceptor` chain for cross-cutting concerns, including:
  - `BasicAuthInterceptor` — Adds HTTP Basic authentication.
  - `BearerTokenInterceptor` — Attaches bearer tokens from a token store.
  - `RefreshTokenInterceptor` — Automatically refreshes expired tokens on `401` responses and retries the request, signing out on failure. Requests failing together share one refresh, and a refresh token is never sent twice. When to refresh, when to sign out and whether to retry the refresh are configurable, and a token about to expire can be refreshed before the request is sent (see [Token refresh](#token-refresh)).
  - `DPoPInterceptor` — Sends DPoP-bound tokens with a proof of possession per request, and handles server nonces (see [DPoP](#dpop)).
  - `SingleTokenStore` — An in-memory `TokenStore` holding one credential, shared between the bearer and refresh interceptors.
- **OAuth 2.0** — `OAuth2Client`: authorization code grant with PKCE and `state`, refresh, revocation, public or confidential clients, and authorization server metadata discovery.
- **OIDC** — `OIDCClient`, built on `OAuth2Client`: discovery, `openid` scope, `nonce`, ID token, and RP-initiated logout. Sign-in uses `WebAuthenticationSession`.
- **Token expiry** — `TokenExpiry` inspects the `exp` claim of PASETO/JWT tokens.
- **Body encoding** — Supports JSON, `application/x-www-form-urlencoded` (`URLFormEncoder`), and streamed `multipart/form-data` (`MultipartFormDataEncoder`), including file uploads.

## Requirements

- iOS 15+, macOS 13+, watchOS 9+, tvOS 15+, visionOS 1+, and DriverKit 19+
- Swift 6.1 or later (Xcode 16.3+)
- Can be used from apps and modules in either Swift 5 or Swift 6 language mode.

## Installation

Valensio is distributed through Swift Package Manager (SPM).

### Using Xcode

1. Open your project in Xcode.
2. Select **File → Add Package Dependencies...**
3. Enter the repository URL: `https://github.com/Valensas/Valensio.git`
4. Select the desired version or version range.
5. Add the `Valensio` package product to your application target.

### Using Package.swift

Add Valensio to the `dependencies` array in your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/Valensas/Valensio.git", from: "1.0.0")
]
```

Then add `Valensio` to the dependencies of your target:

```swift
.target(
    name: "YourApp",
    dependencies: ["Valensio"]
)
```

## Usage

```swift
import Valensio

let client = UrlHttpClient(
    baseUrl: URL(string: "https://api.example.com")!,
    decoder: JSONDecoder(),
    encoder: JSONEncoder()
)

// GET with a decoded response
let user: User = try await client.request(method: .get, path: "/me")

// POST with an encoded body
let created: Item = try await client.request(
    method: .post,
    path: "/items",
    body: NewItem(name: "Widget")
)
```

### OAuth 2.0 and OpenID Connect

`OAuth2Client` implements plain OAuth 2.0. `OIDCClient` wraps an `OAuth2Client` and adds the OpenID Connect layer on top. Both conform to `TokenRefresher`, so either can drive `RefreshTokenInterceptor`.

| Layer | Type | Specs |
| --- | --- | --- |
| Bearer auth | `BearerTokenInterceptor`, `RefreshTokenInterceptor` | RFC 6750 |
| DPoP | `DPoPInterceptor`, `DPoPProofFactory`, `DPoPKeyStore`, `DPoPNonceStore` | RFC 9449, 7638 (thumbprint) |
| OAuth 2.0 | `OAuth2Client`, `OAuth2Token` | RFC 6749, 7636 (PKCE), 7009 (revocation), 8414 (metadata) |
| OIDC | `OIDCClient`, `OIDCToken` | OIDC Core, Discovery, RP-Initiated Logout |

#### OAuth2Client

Use `OAuth2Client` with an OAuth 2.0 server that is not an OpenID Provider, or when you don't need an ID token.

```swift
import SwiftUI
import Valensio

let oauth2 = OAuth2Client(
    configuration: OAuth2Configuration(
        clientId: "ios-app",
        clientAuthentication: .none,              // public client; .clientSecretBasic / .clientSecretPost also available
        appScheme: "myapp",                       // redirect URI: myapp:/login
        scopes: ["read", "write"]
    ),
    metadata: .discovery(issuer: URL(string: "https://auth.example.com")!)
    // or a server without discovery:
    // metadata: .fixed(AuthorizationServerMetadata(
    //     authorizationEndpoint: URL(string: "https://auth.example.com/authorize")!,
    //     tokenEndpoint: URL(string: "https://auth.example.com/token")!,
    //     revocationEndpoint: URL(string: "https://auth.example.com/revoke")!
    // ))
)

struct SignInButton: View {
    @Environment(\.webAuthenticationSession) private var webAuthenticationSession
    let store: SingleTokenStore<OAuth2Token>

    var body: some View {
        Button("Sign in") {
            Task {
                // Opens the authorization page, checks `state`, and exchanges the code with the PKCE verifier.
                await store.set(try await oauth2.authorize(using: webAuthenticationSession))
            }
        }
    }
}
```

To present the authorization page yourself, build the request first and pass the redirect URL back:

```swift
let request = try await oauth2.makeAuthorizationRequest()
// Open request.url, then wait for the redirect to myapp:/login?code=...&state=...
let token = try await oauth2.handleCallback(redirectURL, for: request)
```

Call your API with the token, refreshing it automatically on `401`. `SingleTokenStore` keeps one credential in memory; pass the same store instance to both interceptors, so the refreshed token is the one sent:

```swift
let store = SingleTokenStore<OAuth2Token>()
let api = UrlHttpClient(
    baseUrl: URL(string: "https://api.example.com")!,
    decoder: JSONDecoder(),
    encoder: JSONEncoder(),
    interceptors: [
        RefreshTokenInterceptor(refresher: oauth2, tokenStore: store),
        BearerTokenInterceptor(tokenStore: store), // sends the access token
    ]
)
```

To persist the credential, implement `TokenStore` yourself. Stores are `Sendable` and async, so they are typically actors:

```swift
actor KeychainTokenStore: TokenStore {
    var token: OAuth2Token? { /* read the Keychain */ }
    func set(_ token: OAuth2Token?) { /* write the Keychain */ }

    func replace(_ stale: OAuth2Token, with refreshed: OAuth2Token) {
        guard token?.bearerToken == stale.bearerToken else { return } // a credential stored meanwhile wins
        set(refreshed)
    }
    func remove(_ credential: OAuth2Token) {
        guard token?.bearerToken == credential.bearerToken else { return }
        set(nil)
    }
}
```

> [!IMPORTANT]
> Keep `replace` and `remove` free of `await` (Keychain calls are synchronous), so each check-and-write is one step. An `await` in between is a suspension point where a login or logout could run in the gap and be overwritten.

On sign-out, revoke the refresh token (this needs a `revocation_endpoint`) and clear the store:

```swift
if let refreshToken = await store.token?.refreshToken {
    try await oauth2.revoke(refreshToken, hint: .refreshToken)
}
await store.set(nil)
```

#### OIDCClient

```swift
let oidc = OIDCClient(
    issuer: URL(string: "https://id.example.com/realms/app")!,
    configuration: OIDCConfiguration(
        oauth2: OAuth2Configuration(
            clientId: "ios-app",
            clientAuthentication: .none,          // public client; .clientSecretBasic / .clientSecretPost also available
            appScheme: "myapp",                   // redirect URI: myapp:/login
            scopes: ["email", "profile"]          // "openid" is always added
        ),
        bearerSource: .accessToken                // or .idToken if your API expects the ID token
    )
)

let token = try await oidc.signIn(using: webAuthenticationSession)
try await oidc.signOut(token: token)            // revokes the refresh token, then ends the session
```

`OIDCClient` also offers `makeAuthorizationRequest()` and `handleCallback(_:for:)`, and works with the interceptors in the same way, using an `OIDCToken` store.

#### ID token validation

`OIDCClient` checks the ID token as OIDC Core §3.1.3.7 requires for the authorization code flow, and throws an `OIDCError` when a check fails:

| Claim | Check | Error |
|---|---|---|
| `iss` | Exactly equals the discovered issuer (step 2) | `issuerMismatch` |
| `aud`, `azp` | `aud` contains the client ID; `azp`, when present, is the client ID (steps 3–5) | `audienceMismatch` |
| `exp` | Not expired, allowing `idTokenClockSkew` (default 60 seconds) (step 9) | `expiredIDToken` |
| `nonce` | Equals the nonce sent in the authentication request (step 11) | `nonceMismatch` |
| `sub` | Present (§2) | `malformedIDToken` |

On refresh, a new ID token gets the same checks except `nonce`, and its `sub` must equal the previous token's (§12.2, `subjectMismatch`). When the refresh response has no ID token, the previous one is kept.

#### Not checked

- **Signature** (step 6) and **`at_hash`** (§3.1.3.8): the ID token comes straight from the token endpoint over TLS, and for the code flow the spec lets the client rely on TLS server validation instead. Add them if ID tokens ever reach the app another way.
- **`iat`** (step 10): the spec leaves rejecting old tokens to the client; `exp` already bounds the token's lifetime.

The OAuth 2.0 steps that `OIDCClient` delegates to `OAuth2Client` are tested in `OAuth2ClientTests` and not repeated in `OIDCClientTests`.

### Token refresh

`RefreshTokenInterceptor` takes a `RefreshTokenConfiguration`. Every option defaults to the original behaviour: refresh on any `401`, sign out on any refresh error or on a `401` after the refresh, and no retry.

```swift
let store = SingleTokenStore<MyCredential>()
let interceptors: [any HttpInterceptor] = [
    RefreshTokenInterceptor(
        refresher: MyTokenRefresher(),
        tokenStore: store,
        configuration: .init(
            refreshTrigger: .invalidTokenChallenge,        // only `WWW-Authenticate: Bearer error="invalid_token"`
            signOutPolicy: .onInvalidGrant,                // only `400 {"error": "invalid_grant"}` ends the session
            signOutOnUnauthorizedAfterRefresh: false,      // rethrow the 401, keep the tokens
            retryPolicy: RetryPolicy(maxRetries: 2, initialDelay: 1) // 503 → retry after 1s, then 2s
        )
    ),
    BearerTokenInterceptor(tokenStore: store),
]
```

When the sign-out policy keeps the session, the refresh error (for example a `URLError`) is rethrown to the caller. Share one `RefreshTokenInterceptor` instance between all clients that use the same tokens, so they also share its refresh. `TokenStore` is `Sendable` and async, typically an actor such as `SingleTokenStore`: pass the same store instance to `RefreshTokenInterceptor` and `BearerTokenInterceptor`, so a refreshed token is the one sent. `HttpStatusError.headers` gives access to the response headers.

#### Refreshing before expiry

By default a token is refreshed only after the server rejects it, so an expired token costs one failed request. Set `proactiveRefresh` to refresh a token about to expire before the request is sent. It goes through the same shared refresh as a `401`.

```swift
configuration: .init(
    signOutPolicy: .onInvalidGrant,
    proactiveRefresh: .expiresAt(leeway: 30) // refresh when the token expires within 30s
)
```

- `.expiresAt(leeway:)` reads `expiresAt` from a credential conforming to `ExpiringCredential`. Set it to the time the token was received plus `expires_in`: it is counted on the device's clock only, so the device's clock being off from the server's doesn't matter. This is the recommended policy.
- `.tokenClaims(format:leeway:)` reads the token's `exp` claim (PASETO `v4.public` or JWT). It compares the server's time with the device's clock, so a wrong device clock refreshes too early or too late.
- `.custom { credential in … }` decides itself.

A credential whose expiry is unknown, or that has no refresh token, is sent as it is. If the refresh fails and the sign-out policy keeps the session (for example no connection), the request is sent with the current token, and a `401` tries the refresh again. If the sign-out policy ends the session, the request is sent with the credential the store holds next, or fails with `AuthError.signedOut` when there is none.

#### Stores holding several sessions

The interceptor hands a refresh's result to `TokenStore.replace(_:with:)` and ends a session through `TokenStore.remove(_:)`, both with the credential concerned. `SingleTokenStore` acts on them only while `token` is still that credential, so a credential stored meanwhile (for example a new login) wins. A store that holds several sessions (for example a logged-in token and a weaker one used before login, sending the strongest) implements them to update or end that credential's own session, as an actor with no `await` inside them so each check-and-write is one step. Refresh tokens are single use, so dropping a refresh's result would leave its session unable to refresh again.

### DPoP

DPoP (RFC 9449) binds tokens to a key the client holds, so a leaked token is useless without the key. Every request carries a new proof: a JWT signed with the key, covering the request's method and URL (and the access token, when one is sent).

```swift
let keyStore = DPoPKeyStore(keychainService: "com.example.app.dpop") // P-256, in the Secure Enclave when there is one
let proofs = DPoPProofFactory(keyStore: keyStore)
let nonces = DPoPNonceStore()

// Token requests: a proof, no access token.
let authClient = HttpClient(decoder: decoder, encoder: URLFormEncoder(), interceptors: [
    DPoPInterceptor(proofFactory: proofs, nonceStore: nonces),
])

// API requests: `Authorization: DPoP <token>` and a proof bound to it, in place of `BearerTokenInterceptor`.
let interceptors: [any HttpInterceptor] = [
    RefreshTokenInterceptor(refresher: MyTokenRefresher(client: authClient), tokenStore: store, configuration: config),
    DPoPInterceptor(tokenStore: store, proofFactory: proofs, nonceStore: nonces, appliesTo: { $0.url?.host == "api.example.com" }),
]
```

- **One key.** `DPoPKeyStore` makes the key once and keeps it in the Keychain (this device only, readable after first unlock); keep it across sign-outs. A public client's refresh token is bound to the key it was requested with, so its refresh requests must be signed with the same key: use one `DPoPProofFactory` for token and API requests. `reset()` makes a new key, which ends every session bound to the old one.
- **Token type.** A token response whose `token_type` isn't `DPoP` means the server didn't bind the token. Check it where the response is read: `try DPoPError.requireBoundToken(tokenType:)`. `OAuth2Client` does it for you when its configuration has `dpop`.
- **Nonces.** The newest `DPoP-Nonce` a server sends, on any response, goes in the next proofs to that origin. A `use_dpop_nonce` answer (`400` from the authorization server, or a `401` `WWW-Authenticate: DPoP` challenge from a resource server) sends the request once more with the new nonce. Share one `DPoPNonceStore` between the interceptors.
- **Placement.** Put `DPoPInterceptor` inside `RefreshTokenInterceptor`, so the request sent with a refreshed token gets a new proof. Use `appliesTo` to send the token and proofs only to the servers they are for.
- **Algorithm.** Proofs are signed with ES256, the only algorithm the Secure Enclave can hold a key for. When the server lists the algorithms it accepts, in its metadata's `dpop_signing_alg_values_supported` or a challenge's `algs`, and ES256 isn't one of them, `DPoPError.unsupportedAlgorithm(algorithm:serverAlgorithms:)` is thrown instead of a rejected request.
- **`iat`.** The server checks the proof's `iat` against its own clock, unless it uses nonces. Pass `now:` to `DPoPProofFactory` to correct a known clock offset.

With `OAuth2Client` (and so `OIDCClient`), set `dpop` on the configuration and add the interceptor to its client:

```swift
let oauth = OAuth2Client(
    configuration: OAuth2Configuration(clientId: "app", appScheme: "myapp", dpop: DPoPOptions(proofFactory: proofs)),
    metadata: .discovery(issuer: issuer),
    interceptors: [DPoPInterceptor(proofFactory: proofs, nonceStore: nonces)]
)
```

Authorization requests then carry `dpop_jkt` (the key's RFC 7638 thumbprint), and token responses that aren't `DPoP` throw `DPoPError.tokenNotBound`.

Request bodies built from data (JSON, form) are sent again when an interceptor retries a request. A `multipart/form-data` body is written while it is sent, so a retry throws `ClientError.bodyCannotBeResent`.

## Testing

> [!IMPORTANT]
> **Run the tests on iOS 17+ / macOS 14+ (e.g. "My Mac" or an iOS 17+ simulator).**

The networked test suites (`HttpClientTests`, `UrlHttpClientTests`) run against an **embedded, httpbin-style HTTP server** instead of a real network service. The server is implemented with [Hummingbird](https://github.com/hummingbird-project/hummingbird), added as a **test-only** dependency. It is never resolved or built for consumers of the `Valensio` library.

Hummingbird 2.x gates its API behind a custom availability macro (`macOS 14.0, iOS 17.0, tvOS 17.0, visionOS 1.0`). Even though the package links against lower deployment targets, the embedded server can only run on those newer OS versions.

On an **older destination** (such as the iOS 16 simulator), the networked suites fall back to a placeholder URL and fail with "Could not connect to the server."

The server starts lazily on a random free port the first time a test needs it and is shared across suites. Running a single networked suite therefore behaves the same as running the full target — there is no ordering dependency.

Run the tests with:

```sh
swift test
```

## Technical debt

Items to revisit. For the ID token checks that are skipped on purpose, see [Not checked](#not-checked).

### Deprecated `WebAuthenticationSession` API

`UIAuthenticator` mirrors the SwiftUI `WebAuthenticationSession.authenticate(using:callbackURLScheme:preferredBrowserSession:)` method, which is deprecated. Its replacement, `authenticate(using:callback:preferredBrowserSession:additionalHeaderFields:)`, needs iOS 17.4, macOS 14.4, watchOS 10.4, tvOS 17.4 or visionOS 1.1. The package currently supports iOS 15 and macOS 13, and sign-in needs iOS 16.4 / macOS 13.3.

The replacement adds two things the current protocol can't express:

- **`ASWebAuthenticationSession.Callback`** accepts `.https(host:path:)` redirects, not only custom URL schemes. Claimed HTTPS redirects are safer than custom schemes, which another app can register too (RFC 8252 §7.2, §8.1).
- **`additionalHeaderFields`** sends extra headers with the authorization request.

Options:

1. Change `UIAuthenticator` to take a `Callback` and header fields, and raise the sign-in availability to iOS 17.4 / macOS 14.4.
2. Keep both: use the new method on iOS 17.4+ and fall back to the deprecated one on older systems, using `#available` in the `WebAuthenticationSession` conformance.
3. Wait until the minimum deployment target reaches iOS 17.4 / macOS 14.4, then switch outright.

Whichever is chosen, `OAuth2Configuration.redirectURI` would also need to allow HTTPS redirect URIs. Today `present(_:using:)` uses only the redirect URI's scheme.

## License

Valensio is available under the Apache License, Version 2.0. See the [LICENSE](LICENSE) file for the full text.
