//
//  DPoPNonceStore.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.12.2026.
//

import Foundation

/// The last `DPoP-Nonce` each server sent (RFC 9449 §8, §9), by origin (scheme, host and port), so an authorization
/// server's nonce isn't sent to a resource server on another host.
///
/// Nonces are opaque, and the newest one replaces the one before (§8.2): a server can send a new one on any response,
/// a successful one included. Share one store between the ``DPoPInterceptor``s of the clients talking to the same
/// servers.
public actor DPoPNonceStore {
    private var nonces: [String: String] = [:]

    public init() {}

    public func nonce(for url: URL) -> String? {
        Self.origin(of: url).flatMap { nonces[$0] }
    }

    public func store(_ nonce: String, for url: URL) {
        guard let origin = Self.origin(of: url) else { return }
        nonces[origin] = nonce
    }

    static func origin(of url: URL) -> String? {
        guard let scheme = url.scheme?.lowercased(), let host = url.host?.lowercased() else { return nil }
        let port = url.port ?? (scheme == "https" ? 443 : scheme == "http" ? 80 : -1)
        return "\(scheme)://\(host):\(port)"
    }
}
