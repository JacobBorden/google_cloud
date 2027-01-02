# TODO

## Bugs
1. ~~**Uninitialized `ssl` pointer in `Socket` class:**~~
   - ~~The `ssl` member variable in `Socket` is not initialized to `nullptr` in the default constructor, leading to a conditional jump depending on uninitialized values in `~Socket()`.~~
   - ~~**Fix:** Initialize `ssl` to `nullptr` in the constructor initializer list or in the class definition.~~

2. ~~**Move constructor does not transfer `ssl`:**~~
   - ~~The move constructor transfers `sockfd` but neglects `ssl`. This leaves the moved-from object with a potentially dangling `ssl` pointer (if it were initialized) and the moved-to object with a default (likely uninitialized) `ssl`.~~
   - ~~**Fix:** Transfer the `ssl` pointer in the move constructor and move assignment operator, and set the moved-from object's `ssl` to `nullptr`.~~

3. ~~**Move assignment operator logic issues:**~~
   - ~~`sockfd` is correctly transferred and closed if already open, but `ssl` is ignored. If `this->ssl` is not null, it needs to be freed before taking ownership of the `other.ssl`.~~
   - ~~**Fix:** Add `SSL_free(ssl)` if it exists, take `other.ssl`, and set `other.ssl = nullptr`.~~

4. ~~**Missing field initializers warning:**~~
   - ~~The `addrinfo hints` struct initialization in `Connect` does not initialize all fields, which can trigger compiler warnings (`-Wmissing-field-initializers`).~~
   - ~~**Fix:** Add `, 0` or similar for remaining fields or zero out the structure first using `memset` or `{}` initialization correctly.~~

5. ~~**Resource Leak on GetAddrInfo failure:**~~
   - ~~If `getaddrinfo` fails, an error is printed, but if it somehow left allocated data in `res` (rare if it fails, but good practice), it's not freed. More importantly, memory allocated by `SSL_new` is correctly handled, but `ssl_ctx` is never cleaned up upon program exit (though it's a static pointer, so it's a one-time leak).~~

## Architectural / Design Issues
1. ~~**Hardcoded logic:**~~
   - ~~Hardcoded protocol string comparison (`if (service == "443")`) instead of a robust mechanism to determine whether to use SSL or not based on configuration or URL schema.~~
   - ~~Buffer size for `Receive` is fixed at 4096.~~

2. ~~**HTTP parsing:**~~
   - ~~Finding headers like `Location: ` uses raw string parsing (`std::string::find`) which is error-prone (e.g. if case differs, or whitespace differs).~~

3. **Single responsibility principle:**
   - The `Socket` class is doing too much: it's handling both low-level socket operations AND SSL connection logic.
   - It would be better to abstract the SSL layer or create a specialized `SSLSocket` class.

4. **Missing features:**
   - `SetConnectTimeout` bounds each TCP address attempt, including interrupted readiness waits. `SetTlsHandshakeTimeout` bounds the subsequent TLS handshake when enabled. Both preserve the final fraction of a millisecond when waiting for readiness. Both retry interrupted polls and reject late readiness. Loopback tests delay results from `connect`, `poll` and `getsockopt(SO_ERROR)` past the TCP deadline and check peer EOF, descriptor cleanup and reconnect. The TLS loopback test also delays a successful handshake past its deadline and checks descriptor cleanup and encrypted reconnect on the same Socket. DNS lookup remains unbounded. `SetIoTimeout` covers socket send/receive. Callers can use `ReceiveWithStatus` to distinguish socket timeout from EOF on TCP and TLS. The original `Receive` retains its empty-string behavior.
   - The `httprequest` struct is minimal and doesn't handle headers robustly.
   - TLS peer certificate and DNS/IP identity verification are opt-in through `SetTlsPeerVerification`, using either an explicit CA file or OpenSSL's default CA paths. Offline trusted-host, wrong-host, IP SAN match/mismatch, missing-CA, untrusted-chain and default-path tests cover these choices. Production TLS acceptance remains open.

## I/O timeout recovery

Before TCP connection, the Linux loopback test forces receive and send timeout setup failures separately. It checks that the failed descriptor closes before the next allocation, only the second listener receives a connection, and the new socket retains both timeouts and receives data.

The Linux loopback test rejects each step of a timeout update and checks the kernel options, receive status and reuse of the connection. It also covers a failed send timeout rollback followed by a successful retry.

## TCP failure cleanup

The Linux loopback test forces blocking-mode restoration to fail after a timed TCP connection succeeds. It checks that the first descriptor closes before the next allocation, the first peer sees EOF and the second connection transfers data in blocking mode.

The Linux loopback test forces a diagnostic exception after a refused connection. It checks that the resolver list and failed descriptor are released, then reconnects the same Socket and transfers a byte.

## Live TLS cleanup

The Linux loopback test counts client session releases during destruction, move assignment, self-move and reconnect. Each retired session must be freed once while its descriptor is open. Self-move must preserve the session.

## TLS address fallback

The Linux loopback test forces blocking-mode restoration to fail after a successful TLS handshake. It checks that the client rejects the connection, frees the session once before closing its descriptor and reconnects in blocking mode for encrypted I/O.

The Linux loopback test checks that a timed-out handshake releases its session before closing the descriptor and that the descriptor is closed before the next socket allocation. A hostname mismatch on the second address releases a second session. A successful retry keeps that session live for encrypted I/O.

## TLS setup recovery

Linux loopback tests force session, trust store, CA loading, hostname and descriptor attachment failures. A test wrapper also throws a C++ exception after successful descriptor attachment. Each path checks TLS cleanup before descriptor closure, peer EOF without handshake bytes and reuse of the same Socket with matching and mismatched hostnames.

## Shared TLS context

Concurrent Socket construction now serializes client context initialization. The Linux lifecycle test checks one allocation across eight constructors, descriptor cleanup and retry after an allocation failure. The caller still owns final cleanup after all workers stop.

## Tested lifecycle recovery (2026-09-07)

Failed TLS handshakes now make `Connect` fail and release the attempted connection; a loopback plaintext peer covers this failure path. TLS peer verification and encrypted send/receive remain pending.

Socket moves now transfer SSL ownership; reconnect closes previous resources and failed connection attempts clear the descriptor. Offline request, move/destruction, and loopback tests are registered with CTest. TLS peer verification and use of SSL_read/SSL_write remain pending. See WORKFLOW.md.
