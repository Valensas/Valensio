//
//  MetadataCache.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

/// Loads a value once and shares it, letting concurrent callers wait for the same load. A failed load is not cached.
actor MetadataCache<Value: Sendable> {
    private var cached: Value?
    private var inFlight: Task<Value, any Error>?

    func value(load: @escaping @Sendable () async throws -> Value) async throws -> Value {
        if let cached { return cached }
        if let inFlight { return try await inFlight.value }

        let task = Task { try await load() }
        inFlight = task
        defer { inFlight = nil }

        let value = try await task.value
        cached = value
        return value
    }
}
