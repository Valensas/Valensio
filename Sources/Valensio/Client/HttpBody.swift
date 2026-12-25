//
//  HttpBody.swift
//  Valensio
//
//  Created by Moray Baruh on 7.05.2025.
//


import OSLog
import Foundation

@preconcurrency
public class HttpBody {
    public let stream: InputStream
    public let contentType: String
    public let write: (() throws -> Void)?

    /// Makes a new stream over the same bytes, so the body can be sent again when an interceptor retries the request;
    /// `nil` when the body can be read only once (e.g. a multipart body written while it is sent).
    private let makeStream: (() -> InputStream)?
    private var sent = false

    public init(stream: InputStream, contentType: String, write: (() throws -> Void)?) {
        self.stream = stream
        self.contentType = contentType
        self.write = write
        self.makeStream = nil
    }

    /// A body of `data`, which is sent again whenever an interceptor retries the request.
    public init(data: Data, contentType: String) {
        self.stream = InputStream(data: data)
        self.contentType = contentType
        self.write = nil
        self.makeStream = { InputStream(data: data) }
    }

    /// The stream to send the body with: ``stream`` the first time, a new stream over the same bytes after that.
    ///
    /// - Throws: ``ClientError/bodyCannotBeResent`` when the body was already sent and can be read only once.
    func streamForSending() throws -> InputStream {
        defer { sent = true }
        guard sent else { return stream }
        guard let makeStream else { throw ClientError.bodyCannotBeResent }
        return makeStream()
    }

    public func terminate() {
        if stream.streamStatus != .closed {
            stream.close()
        }
    }
}
