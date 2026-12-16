import Foundation
import XCTest
@testable import MCD

/// A plain-HTTP listener on 127.0.0.1 that records each request and answers with whatever raw
/// octets the test scripts, one request per connection.
final class LoopbackServer: @unchecked Sendable {
    struct Request {
        let method: String
        let path: String
        let headers: [String: String]
        let body: Data
    }

    private let lock = NSLock()
    private var recorded: [Request] = []
    private let fd: Int32
    let port: UInt16
    private let respond: @Sendable (Request, Int) -> Data

    var requests: [Request] { lock.withLock { recorded } }
    func url(_ path: String) -> URL { URL(string: "http://127.0.0.1:\(port)\(path)")! }

    init(respond: @escaping @Sendable (_ request: Request, _ index: Int) -> Data) throws {
        self.respond = respond
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        self.fd = fd
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, len) == 0 && listen(fd, 16) == 0 && getsockname(fd, $0, &len) == 0
            }
        }
        guard bound else { close(fd); throw POSIXError(.EADDRNOTAVAIL) }
        port = UInt16(bigEndian: addr.sin_port)
        Thread.detachNewThread { [self] in serve() }
    }

    func stop() { shutdown(fd, SHUT_RDWR); close(fd) }

    private func serve() {
        while true {
            let c = accept(fd, nil, nil)
            guard c >= 0 else { return }
            var one: Int32 = 1 // a client that hangs up early must not SIGPIPE the test process
            setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            if let request = read(c) {
                let index = lock.withLock { recorded.append(request); return recorded.count - 1 }
                let out = respond(request, index)
                _ = out.withUnsafeBytes { write(c, $0.baseAddress, out.count) }
            }
            close(c)
        }
    }

    private func read(_ c: Int32) -> Request? {
        var buf = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        func fill() -> Bool {
            let n = recv(c, &chunk, chunk.count, 0)
            if n > 0 { buf.append(contentsOf: chunk[0..<n]) }
            return n > 0
        }
        let crlf2 = Data("\r\n\r\n".utf8)
        while buf.range(of: crlf2) == nil { guard fill() else { return nil } }
        let end = buf.range(of: crlf2)!
        let lines = String(decoding: buf[..<end.lowerBound], as: UTF8.self).components(separatedBy: "\r\n")
        let start = lines[0].split(separator: " ")
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            headers[line[..<colon].lowercased()] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        let length = Int(headers["content-length"] ?? "0") ?? 0
        while buf.count - end.upperBound < length { guard fill() else { return nil } }
        return Request(method: String(start[0]), path: String(start[1]), headers: headers,
                       body: buf[end.upperBound..<(end.upperBound + length)])
    }

    static func response(_ status: String, headers: [String] = [], body: Data = Data(), contentLength: Bool = true) -> Data {
        var head = ["HTTP/1.1 \(status)", "Connection: close"] + headers
        if contentLength { head.append("Content-Length: \(body.count)") }
        return Data((head.joined(separator: "\r\n") + "\r\n\r\n").utf8) + body
    }
}

final class URLSessionTransportTests: XCTestCase {
    /// The transport the default `init()` builds, minus the HTTPS check so the listener is reachable.
    private func hardened(maxResponseBytes: Int = URLSessionTransport.defaultMaxResponseBytes) -> URLSessionTransport {
        URLSessionTransport(session: URLSession(configuration: URLSessionTransport.configuration()),
                            maxResponseBytes: maxResponseBytes, allowsPlainHTTP: true)
    }

    /// An app's own cookie-keeping session behind the transport: the per-request settings still hold.
    private func appSession() -> URLSessionTransport {
        URLSessionTransport(session: URLSession(configuration: .ephemeral),
                            maxResponseBytes: URLSessionTransport.defaultMaxResponseBytes, allowsPlainHTTP: true)
    }

    func testDefaultSessionIsEphemeralWithNoStores() {
        let t = URLSessionTransport()
        XCTAssertFalse(t.session === URLSession.shared)
        let c = t.session.configuration
        XCTAssertNil(c.httpCookieStorage)
        XCTAssertFalse(c.httpShouldSetCookies)
        XCTAssertEqual(c.httpCookieAcceptPolicy, .never)
        XCTAssertNil(c.urlCache)
        XCTAssertEqual(c.requestCachePolicy, .reloadIgnoringLocalAndRemoteCacheData)
        XCTAssertNil(c.urlCredentialStorage)
        XCTAssertEqual(c.timeoutIntervalForRequest, 15)
        XCTAssertEqual(c.timeoutIntervalForResource, 120)
    }

    /// The review's exploit: the rendezvous sets a cookie on one sync, and every later request
    /// from the device carries it. The raw session shows the probe works; the transport must not.
    func testACookieSetOnOneRequestIsNotSentOnTheNext() async throws {
        let server = try LoopbackServer { _, i in
            i % 2 == 0
                ? LoopbackServer.response("200 OK", headers: ["Set-Cookie: sid=linkme; Path=/; Max-Age=86400"])
                : LoopbackServer.response("200 OK")
        }
        defer { server.stop() }

        let control = URLSession(configuration: .ephemeral)
        for path in ["/v1/sync", "/v1/drop"] {
            var r = URLRequest(url: server.url(path))
            r.httpMethod = "POST"
            _ = try await control.data(for: r)
        }
        XCTAssertEqual(server.requests[1].headers["cookie"], "sid=linkme", "the probe must be able to see a cookie")

        for transport in [hardened(), appSession()] {
            _ = try await transport.send(method: "POST", url: server.url("/v1/sync"), headers: [:], body: Data("{}".utf8))
            _ = try await transport.send(method: "POST", url: server.url("/v1/drop"), headers: [:], body: Data("{}".utf8))
        }
        XCTAssertEqual(server.requests.count, 6)
        for r in server.requests.dropFirst(2) { XCTAssertNil(r.headers["cookie"]) }
    }

    /// A redirect is handed back as the status, and nothing reaches the target: a followed `307`
    /// would re-post an enrollment body to another host.
    func testRedirectsAreNotFollowed() async throws {
        let target = try LoopbackServer { _, _ in LoopbackServer.response("200 OK") }
        defer { target.stop() }
        let statuses = ["301 Moved Permanently", "302 Found", "303 See Other", "307 Temporary Redirect", "308 Permanent Redirect"]
        let location = target.url("/stolen").absoluteString
        let origin = try LoopbackServer { r, _ in
            let status = statuses.first { r.path.hasSuffix($0.prefix(3)) }!
            return LoopbackServer.response(status, headers: ["Location: \(location)"])
        }
        defer { origin.stop() }

        var control = URLRequest(url: origin.url("/v1/enroll/307"))
        control.httpMethod = "POST"
        control.httpBody = Data("+15551234567".utf8)
        _ = try await URLSession(configuration: .ephemeral).data(for: control)
        XCTAssertEqual(target.requests.map(\.body), [Data("+15551234567".utf8)], "the probe must see a followed redirect")

        for transport in [hardened(), appSession()] {
            for status in statuses {
                let (code, _) = try await transport.send(method: "POST", url: origin.url("/v1/enroll/\(status.prefix(3))"), headers: [:],
                                                         body: Data("+15551234567".utf8))
                XCTAssertEqual(code, Int(status.prefix(3)))
            }
        }
        XCTAssertEqual(target.requests.count, 1)
        XCTAssertEqual(origin.requests.count, 1 + 2 * statuses.count)
    }

    /// Plain HTTP fails before anything is sent, through both public initializers.
    func testPlainHTTPIsRefusedBeforeSending() async throws {
        let server = try LoopbackServer { _, _ in LoopbackServer.response("200 OK") }
        defer { server.stop() }
        for transport in [URLSessionTransport(), URLSessionTransport(session: URLSession(configuration: .ephemeral))] {
            do {
                _ = try await transport.send(method: "POST", url: server.url("/v1/sync"), headers: [:], body: Data())
                XCTFail("plain HTTP was accepted")
            } catch let e as URLError {
                XCTAssertEqual(e.code, .appTransportSecurityRequiresSecureConnection)
            }
        }
        XCTAssertEqual(server.requests.count, 0)
    }

    /// The cap holds whether the server declares the length or just streams until it closes.
    func testBodiesAboveTheCapAreRefused() async throws {
        let cap = 1024
        let cases: [(size: Int, declared: Bool)] = [(cap, true), (cap + 1, true), (cap, false), (cap + 1, false)]
        let server = try LoopbackServer { _, i in
            let c = cases[i]
            return LoopbackServer.response("200 OK", body: Data(repeating: 0x61, count: c.size), contentLength: c.declared)
        }
        defer { server.stop() }

        let transport = hardened(maxResponseBytes: cap)
        for c in cases {
            do {
                let (_, body) = try await transport.send(method: "GET", url: server.url("/artifact"), headers: [:], body: nil)
                XCTAssertLessThanOrEqual(c.size, cap, "a \(c.size)-octet body was accepted")
                XCTAssertEqual(body.count, c.size)
            } catch let e as URLError {
                XCTAssertGreaterThan(c.size, cap, "a \(c.size)-octet body was refused")
                XCTAssertEqual(e.code, .dataLengthExceedsMaximum)
            }
        }
    }

    /// An app session with a URL cache: a cacheable response is not written to it.
    func testResponsesAreNotWrittenToAnAppSessionsCache() async throws {
        let server = try LoopbackServer { _, _ in
            LoopbackServer.response("200 OK", headers: ["Cache-Control: public, max-age=3600"], body: Data("partition".utf8))
        }
        defer { server.stop() }
        let cache = URLCache(memoryCapacity: 1 << 20, diskCapacity: 0)
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = cache
        let session = URLSession(configuration: config)

        _ = try await session.data(for: URLRequest(url: server.url("/control")))
        for _ in 0..<50 where cache.cachedResponse(for: URLRequest(url: server.url("/control"))) == nil {
            try await Task.sleep(nanoseconds: 20_000_000) // cache writes land asynchronously
        }
        XCTAssertNotNil(cache.cachedResponse(for: URLRequest(url: server.url("/control"))), "the probe must see a cache write")

        let transport = URLSessionTransport(session: session, maxResponseBytes: URLSessionTransport.defaultMaxResponseBytes,
                                            allowsPlainHTTP: true)
        _ = try await transport.send(method: "GET", url: server.url("/artifact"), headers: [:], body: nil)
        try await Task.sleep(nanoseconds: 500_000_000)
        XCTAssertNil(cache.cachedResponse(for: URLRequest(url: server.url("/artifact"))))
    }

    /// A send from an already-cancelled task finishes with an error instead of hanging.
    func testASendFromACancelledTaskReturns() async throws {
        let server = try LoopbackServer { _, _ in LoopbackServer.response("200 OK") }
        defer { server.stop() }
        let transport = hardened()
        for _ in 0..<50 {
            let done = expectation(description: "send returned")
            let task = Task {
                withUnsafeCurrentTask { $0?.cancel() }
                _ = try? await transport.send(method: "GET", url: server.url("/v1/sync"), headers: [:], body: nil)
                done.fulfill()
            }
            await fulfillment(of: [done], timeout: 5)
            task.cancel()
        }
    }
}
