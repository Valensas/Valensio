//
//  AuthError.swift
//  Valensio
//
//  Created by Ahmet Geymen on 25.11.2026.
//

import Foundation

public enum AuthError: Error, Equatable {
    case signedOut
    case missingRefreshToken
}
