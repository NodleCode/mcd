import Foundation

/// The one HTTP surface the library needs, so apps can supply their own stack and tests a fake.
///
/// A custom transport must meet what `URLSessionTransport` does, because the rendezvous is the
/// adversary Privacy Pass exists for, and any per-device handle lets it cluster that device's
/// writes (architecture section 5.4): send no cookies and store none, cache nothing, attach no
/// stored credentials, refuse redirects (hand the 3xx back as the status), refuse any URL that is
/// not `https`, and throw on a response body above a fixed cap instead of buffering it. Throw
/// only when no response arrived. Never log bodies, URLs or the `Authorization` header: they
/// carry bearer tokens, Privacy Pass tokens, blinded elements and `idx`.
public protocol HTTPTransport: Sendable {
    func send(method: String, url: URL, headers: [String: String], body: Data?) async throws -> (status: Int, body: Data)
}

/// `HTTPTransport` over `URLSession`, holding the contract above whatever session it is given.
public struct URLSessionTransport: HTTPTransport {
    /// The largest body read. The largest response is one L1 partition, 3 MiB at the builder's
    /// defaults (docs/03 section 4); every other body is small JSON. The Kotlin transport's cap.
    public static let defaultMaxResponseBytes = 16 * 1024 * 1024

    let session: URLSession
    let maxResponseBytes: Int
    let allowsPlainHTTP: Bool

    /// A session of its own: ephemeral, with no cookie store, URL cache or credential store, and
    /// fixed timeouts. Never `URLSession.shared`, whose cookie jar would link a device's requests.
    public init(maxResponseBytes: Int = defaultMaxResponseBytes) {
        self.init(session: URLSession(configuration: Self.configuration()), maxResponseBytes: maxResponseBytes)
    }

    /// An app's own session. Redirects, plain HTTP, cookies, caching and oversized bodies are still
    /// refused per request; the session must not add credentials or identifying headers itself.
    public init(session: URLSession, maxResponseBytes: Int = defaultMaxResponseBytes) {
        self.init(session: session, maxResponseBytes: maxResponseBytes, allowsPlainHTTP: false)
    }

    /// Tests only: their local listener speaks plain HTTP.
    init(session: URLSession, maxResponseBytes: Int, allowsPlainHTTP: Bool) {
        self.session = session
        self.maxResponseBytes = maxResponseBytes
        self.allowsPlainHTTP = allowsPlainHTTP
    }

    static func configuration() -> URLSessionConfiguration {
        let c = URLSessionConfiguration.ephemeral
        c.httpCookieStorage = nil
        c.httpCookieAcceptPolicy = .never
        c.httpShouldSetCookies = false
        c.urlCache = nil
        c.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        c.urlCredentialStorage = nil
        c.timeoutIntervalForRequest = 15
        c.timeoutIntervalForResource = 120
        return c
    }

    public func send(method: String, url: URL, headers: [String: String], body: Data?) async throws -> (status: Int, body: Data) {
        guard url.scheme?.lowercased() == "https" || allowsPlainHTTP else {
            throw URLError(.appTransportSecurityRequiresSecureConnection)
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpBody = body
        request.httpShouldHandleCookies = false
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        for (k, v) in headers { request.setValue(v, forHTTPHeaderField: k) }
        let exchange = Exchange(maxResponseBytes: maxResponseBytes)
        let task = session.dataTask(with: request)
        task.delegate = exchange
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                exchange.start(task, continuation)
            }
        } onCancel: {
            task.cancel()
        }
    }
}

/// One request's delegate: refuses every redirect, so the task completes with the 3xx and nothing
/// is re-sent (a followed `307` would re-post an enrollment body, phone number and grant included,
/// to another host), refuses every cache write, and collects the body in chunks, cancelling past
/// the cap. A task cancelled before `start` may complete first; its result waits for `start`.
private final class Exchange: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    typealias Response = (status: Int, body: Data)

    private let lock = NSLock()
    private let maxResponseBytes: Int
    private var continuation: CheckedContinuation<Response, Error>?
    private var finished: Result<Response, Error>?
    private var status: Int?
    private var body = Data()
    private var tooLarge = false

    init(maxResponseBytes: Int) { self.maxResponseBytes = maxResponseBytes }

    func start(_ task: URLSessionTask, _ continuation: CheckedContinuation<Response, Error>) {
        let early = lock.withLock {
            if finished == nil { self.continuation = continuation }
            return finished
        }
        if let early { continuation.resume(with: early) } else { task.resume() }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, willCacheResponse proposedResponse: CachedURLResponse,
                    completionHandler: @escaping (CachedURLResponse?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        let allow = lock.withLock {
            status = (response as? HTTPURLResponse)?.statusCode
            tooLarge = response.expectedContentLength > Int64(maxResponseBytes)
            return status != nil && !tooLarge
        }
        completionHandler(allow ? .allow : .cancel)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let over = lock.withLock {
            if body.count + data.count > maxResponseBytes { tooLarge = true } else { body.append(data) }
            return tooLarge
        }
        if over { dataTask.cancel() }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let (continuation, result) = lock.withLock { () -> (CheckedContinuation<Response, Error>?, Result<Response, Error>) in
            let result: Result<Response, Error>
            if tooLarge {
                result = .failure(URLError(.dataLengthExceedsMaximum))
            } else if let error {
                result = .failure(error)
            } else if let status {
                result = .success((status, body))
            } else {
                result = .failure(URLError(.badServerResponse))
            }
            defer { self.continuation = nil }
            if self.continuation == nil { finished = result }
            return (self.continuation, result)
        }
        continuation?.resume(with: result)
    }
}

/// base64url without padding, the encoding of every binary field on the directory's JSON API.
enum Base64URL {
    static func encode(_ b: [UInt8]) -> String {
        Data(b).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ s: String) -> [UInt8]? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard !t.contains("=") else { return nil }
        t += String(repeating: "=", count: (4 - t.count % 4) % 4)
        return Data(base64Encoded: t).map { [UInt8]($0) }
    }
}

/// A trust-relay error body, `{"error": code}`, plus the fields the directory adds. Only a short
/// reason code survives (lowercase letters and underscores, at most 40): a refusal's text ends up
/// in errors apps display, and a server could echo a number or a token.
struct ErrorBody: Decodable {
    let error: String?
    let remaining: UInt64?
    let max: Int?

    enum CodingKeys: String, CodingKey { case error, remaining, max }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let raw = try? c.decodeIfPresent(String.self, forKey: .error)
        error = raw.flatMap { s in
            (1...40).contains(s.count) && s.unicodeScalars.allSatisfy { ("a"..."z").contains($0) || $0 == "_" } ? s : nil
        }
        remaining = try? c.decodeIfPresent(UInt64.self, forKey: .remaining)
        max = try? c.decodeIfPresent(Int.self, forKey: .max)
    }
}
