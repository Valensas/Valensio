//
//  RefreshTokenInterceptorTests.swift
//  ValensioTests
//
//  Created by Moray Baruh on 6.05.2025.
//

import Foundation
import Valensio
import Testing

class RefreshTokenInterceptorTests {
    @Test
    func doesNotDoAnythingOnSuccess() async throws {
        let refresher = MockTokenRefresher()
        let tokenStore = makeTokenStore()

        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: tokenStore)

        let request = HttpRequest(urlRequest: URLRequest(url: URL.httpbin), body: nil)
        let _ = try await interceptor.intercept(request: request) { request in
            return HttpResponse(urlResponse: URLResponse(), data: Data())
        }
        #expect(await refresher.called == false)
    }

    @Test
    func refreshesTokenAndRetriesOnUnauthorized() async throws {
        let refresher = MockTokenRefresher()
        let tokenStore = makeTokenStore()

        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: tokenStore)

        let request = HttpRequest(urlRequest: URLRequest(url: URL.httpbin), body: nil)
        let _ = try await interceptor.intercept(request: request) { request in
            if await refresher.called {
                return HttpResponse(urlResponse: URLResponse(), data: Data())
            } else {
                throw HttpStatusError(status: 401, data: Data())
            }
        }

        #expect(await refresher.called)
        #expect(await tokenStore.token == MockTokens.newToken)
    }

    @Test
    func signsOutOnFailedRefresh() async throws {
        let refresher = MockTokenRefresher(error: true)
        let tokenStore = makeTokenStore()

        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: tokenStore)

        var chainCalled = 0
        await #expect(throws: AuthError.signedOut) {
            let request = HttpRequest(urlRequest: URLRequest(url: URL.httpbin), body: nil)
            let _ = try await interceptor.intercept(request: request) { _ in
                chainCalled += 1
                if chainCalled == 1 {
                    throw HttpStatusError(status: 401, data: Data())
                }
                return HttpResponse(urlResponse: URLResponse(), data: Data())
            }
        }

        #expect(chainCalled == 1)
        #expect(await refresher.called)
        #expect(await tokenStore.token == nil)
    }

    @Test
    func signsOutAfterSuccessfulRefreshAndUnauthorized() async throws {
        let refresher = MockTokenRefresher()
        let tokenStore = makeTokenStore()

        let interceptor = RefreshTokenInterceptor(refresher: refresher, tokenStore: tokenStore)

        var chainCalled = 0
        await #expect(throws: AuthError.signedOut) {
            let request = HttpRequest(urlRequest: URLRequest(url: URL.httpbin), body: nil)
            let _ = try await interceptor.intercept(request: request) { _ in
                chainCalled += 1
                throw HttpStatusError(status: 401, data: Data())
            }
        }

        #expect(chainCalled == 2)
        #expect(await refresher.called)
        #expect(await tokenStore.token == nil)
    }
}
