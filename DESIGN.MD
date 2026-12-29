# DESIGN

## Current Architecture
The project currently consists of a simple HTTP client implemented in C++:
- **`Socket` Class (`socket.h`):** Wraps standard POSIX sockets and integrates OpenSSL to handle both plain TCP and TLS connections. It handles `connect`, `send`, and `receive` operations. Callers can set a socket send/receive timeout and opt-in TCP connection and TLS handshake timeouts; DNS lookup remains unbounded. Socket construction and TLS connection setup obtain the shared client context under one mutex. Independent sockets can start concurrently. The lock is released before network I/O. A failed allocation can be retried by another constructor or TLS connection attempt. If the context is still unavailable, TLS connection setup returns `-1` with no open descriptor.
- **`httprequest` Struct (`httprequest.h`):** Stores a method, body, and caller-supplied request headers. It provides a `ToString` method to serialize an HTTP/1.1 request. The existing two-argument constructor still creates a POST request with content type and length.
- **`main.cpp`:** Contains a demonstration of creating sockets, connecting to Google (which redirects), extracting an absolute `Location` response header, and following the redirect to the HTTPS endpoint. It releases the shared `Socket::ssl_ctx` after the socket objects have been destroyed.
- **`http_response.h`:** Provides the currently narrow, offline-tested `Location` header extractor. It searches only a complete CRLF-delimited header section, recognizes the field name case-insensitively, and permits spaces or tabs after the colon; it is not a complete HTTP response parser.

## Class Responsibilities
1. **`Socket`:**
   - Destruction, move assignment and reconnect use the same cleanup routine. It frees the TLS session before closing its descriptor. Reconnect keeps the configured timeouts and verification settings. Move assignment takes the source settings and connection together. Self-move leaves the connection intact.
   - Resolution of hostnames to IP addresses using `getaddrinfo`.
   - Establishing connections with an explicit caller-selected TLS mode, rather than inferring TLS from a port string.
   - Callers may opt into TLS peer verification with an expected DNS hostname or IP address and either a PEM CA file or OpenSSL's default CA paths. The per-connection trust store and DNS or IP certificate identity are checked during the handshake; SNI is sent for DNS names. The legacy default remains unverified for API compatibility.
   - Each address attempt owns its descriptor until TCP and any requested TLS handshake succeed. Scoped OpenSSL deleters manage the session and temporary trust store. The session retains a reference to the configured store. On failure or exception, TLS resources are released before the descriptor closes. Ordinary setup failures advance to the next address. Exceptions propagate with the Socket disconnected.
   - Reading and writing data to/from the socket; callers can set the maximum receive length, and a zero length returns an empty result without reading. Connected TLS sockets route application data through OpenSSL. TLS receives support ordinary reads and `MSG_PEEK`; other TLS send/receive flags are rejected because OpenSSL does not provide equivalent semantics.
   - `SetIoTimeout` sets the socket's send and receive timeouts before or after `Connect`. On a live descriptor it updates the send timeout first. If the receive update fails, it restores the previous send timeout and throws. If restoration also fails, a distinct error reports that the send timeout may have changed. Retry the setter or reconnect to restore consistent settings. The receive timeout and the configuration used for reconnect stay unchanged on failure.
   - Optional TCP and TLS handshake timeouts use separate steady-clock deadlines for each resolved address. Neither bounds DNS lookup. Both retry interrupted polls against the original deadline and reject late readiness. Positive remaining time rounds up to the next whole millisecond for `poll`, so a wait may extend less than one millisecond past the deadline plus scheduling delay.
   - `Connect` owns the resolver list through a scoped `freeaddrinfo` deleter. It closes and invalidates a failed TCP descriptor before reporting the saved error. If the diagnostic stream throws, the exception propagates, the list is released and the same Socket can reconnect.
   - The TCP deadline starts just before nonblocking `connect`. After immediate success or completion via `SO_ERROR`, the client restores the descriptor flags and checks the deadline again. At or after the deadline it closes the attempt and tries the next address, even if the kernel completed the connection.
   - Late TLS readiness ends the attempt without another handshake call. The deadline cannot preempt an OpenSSL call already in progress. After restoring the descriptor flags, the client rejects even a successful handshake at or beyond its deadline, frees the session and closes the attempt before trying another address. A zero handshake timeout retains blocking behavior.
   - `ReceiveWithStatus(flags, max_length)` returns a `ReceiveResult` with a status and an owning string. Only `Data` includes bytes, which may contain NULs or form a short read. A zero length returns `NoOp` without reading. `Receive` keeps its string interface and returns an empty string for all outcomes other than `Data`. Both methods use the same flag rules.
   - `Timeout` indicates that a blocking socket with a configured I/O timeout reported `EAGAIN` or `EWOULDBLOCK` during a retryable read or peek. The timeout applies per socket operation, not to an entire TLS exchange. `Retry` covers a plaintext nonblocking would-block result, an interrupted plaintext read, or a TLS request for more I/O without a timeout.
   - `Eof` indicates a zero-byte TCP read or an orderly TLS shutdown (`close_notify` with the default OpenSSL settings). Other failures, including an abrupt TLS disconnect, return `Error`. TLS reads clear the thread's OpenSSL error queue before I/O to classify the current call. No status changes descriptor ownership.

2. **`httprequest`:**
   - Storing the request method, arbitrary headers, and body.
   - Formatting an HTTP/1.1 request string, with a default `Connection: close` unless the caller supplies that header in any case spelling. A nonempty body gets a computed `Content-Length` unless the caller supplies length or transfer framing. The serializer owns the single `Host` header and rejects caller-supplied duplicates, empty hosts, and host whitespace. Request methods and header names must be tokens; control characters in header values, host, and request target are rejected to prevent line injection. The serializer rejects stale, duplicate or invalid content lengths and conflicting length and transfer framing. A caller that selects transfer encoding supplies the encoded bytes.
   - [Cloud Storage requests](STORAGE.md) use this serializer for bounded media uploads with a required generation match, metadata reads and optional generation checks on downloads. The calling application owns verified HTTPS transport.

## Future Design Goals
1. **Separation of Concerns:**
   - Extract the SSL logic from the base `Socket` class. Consider creating an interface (e.g., `ISocket`) with `TCPSocket` and `TLSSocket` implementations.
   - Decouple the HTTP protocol logic (request formatting, response parsing) from the main application flow. Create an `HttpClient` class.

2. **Robust HTTP Handling:**
   - Implement a proper HTTP response parser to handle status codes, headers (case-insensitively), and chunked transfer encoding.

3. **Configuration and Error Handling:**
   - Introduce custom exceptions or a robust error-code returning mechanism instead of relying solely on `-1` and printing to `std::cerr`.
   - Add bounded DNS resolution.

4. **Resource Management:**
   - `Socket` instances own their file descriptors and `SSL*` connections; `main` owns final cleanup of the shared `Socket::ssl_ctx` after all sockets are out of scope and worker threads have stopped. Freeing or resetting the public context concurrently, or sharing a single Socket across threads without external synchronization, is unsupported.

## Tested lifecycle recovery (2026-09-07)

`Connect` now checks TLS setup and handshake results and closes the attempted descriptor on failure. Offline tests exercise a plaintext peer, opt-in certificate and hostname verification, and encrypted data I/O. These tests do not establish broader production TLS acceptance.

Socket moves now transfer SSL ownership; reconnect closes previous resources and failed connection attempts clear the descriptor. Offline request, move/destruction, loopback, and TLS tests are registered with CTest. See WORKFLOW.md.
