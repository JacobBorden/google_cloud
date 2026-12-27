#ifndef SOCKET_H
#define SOCKET_H
#include <unistd.h>
#include <algorithm>
#include <chrono>
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <string>
#include <utility>
#include <cstring>
#include <cerrno>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <iostream>

namespace google_cloud::detail
{
// poll uses whole milliseconds. A positive fraction still needs a wait.
constexpr int PollTimeoutMs(std::chrono::steady_clock::duration remaining)
{
    if (remaining <= std::chrono::steady_clock::duration::zero()) return 0;
    // The remaining time cannot exceed the original int timeout.
    return static_cast<int>(std::chrono::ceil<std::chrono::milliseconds>(remaining).count());
}
}

class Socket
{
public:
    Socket()
    {
        ClientContext();
        sockfd = socket(AF_INET, SOCK_STREAM, 0);
    }
    Socket(const Socket &) = delete;
    Socket(Socket &&other) noexcept : sockfd(other.sockfd), ssl(other.ssl), io_timeout_ms(other.io_timeout_ms), connect_timeout_ms(other.connect_timeout_ms), tls_handshake_timeout_ms(other.tls_handshake_timeout_ms), tls_host(std::move(other.tls_host)), tls_ca_file(std::move(other.tls_ca_file))
    {
        other.sockfd = -1;
        other.ssl = nullptr;
        other.io_timeout_ms = 0;
        other.connect_timeout_ms = 0;
        other.tls_handshake_timeout_ms = 0;
    }
    Socket &operator=(const Socket &) = delete;
    Socket &operator=(Socket &&other) noexcept
    {
        if (this != &other)
        {
            if (ssl != nullptr)
            {
                SSL_free(ssl);
            }
            if (sockfd != -1)
            {
                close(sockfd);
            }
            sockfd = other.sockfd;
            other.sockfd = -1;
            ssl = other.ssl;
            other.ssl = nullptr;
            io_timeout_ms = other.io_timeout_ms;
            other.io_timeout_ms = 0;
            connect_timeout_ms = other.connect_timeout_ms;
            other.connect_timeout_ms = 0;
            tls_handshake_timeout_ms = other.tls_handshake_timeout_ms;
            other.tls_handshake_timeout_ms = 0;
            tls_host = std::move(other.tls_host);
            tls_ca_file = std::move(other.tls_ca_file);
        }
        return *this;
    }
    ~Socket()
    {
        if (ssl != nullptr)
        {
            SSL_free(ssl);
        }
        if (sockfd != -1)
        {
            close(sockfd);
        }
    }
    bool isValid() const
    {
        return sockfd != -1;
    }
    // Enables certificate chain and hostname checks for subsequent TLS connections.
    // The CA file is an explicit trust anchor; existing callers remain unverified.
    void SetTlsPeerVerification(std::string expected_host, std::string ca_file)
    {
        if (expected_host.empty() || ca_file.empty() ||
            expected_host.find('\0') != std::string::npos ||
            ca_file.find('\0') != std::string::npos)
            throw std::invalid_argument("TLS host and CA file must be nonempty");
        tls_host = std::move(expected_host);
        tls_ca_file = std::move(ca_file);
    }
    // Uses OpenSSL's configured default CA paths, including SSL_CERT_FILE.
    void SetTlsPeerVerification(std::string expected_host)
    {
        if (expected_host.empty() || expected_host.find('\0') != std::string::npos)
            throw std::invalid_argument("TLS host must be nonempty");
        tls_host = std::move(expected_host);
        tls_ca_file.clear();
    }
    int Connect(const std::string &address, const std::string &service, bool use_tls)
    {
        if (ssl != nullptr) { SSL_free(ssl); ssl = nullptr; }
        if (sockfd != -1) { close(sockfd); sockfd = -1; }
        SSL_CTX *context = use_tls ? ClientContext() : nullptr;
        if (use_tls && context == nullptr) return -1;
        struct addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        struct addrinfo *res = nullptr;
        const int connected = getaddrinfo(address.c_str(), service.c_str(), &hints, &res);
        const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> addresses(res, freeaddrinfo);
        if (connected != 0)
        {
            std::cerr << "Getaddrinfo error: " << gai_strerror(connected) << std::endl;
            return connected; // getaddrinfo failed
        }
        for (auto *p = addresses.get(); p != nullptr; p = p->ai_next)
        {
            PendingDescriptor attempt(socket(p->ai_family, p->ai_socktype, p->ai_protocol));
            const int fd = attempt.get();
            if (fd == -1) continue;

            if (io_timeout_ms > 0 &&
                (!SetTimeoutOption(fd, SO_RCVTIMEO, io_timeout_ms) ||
                 !SetTimeoutOption(fd, SO_SNDTIMEO, io_timeout_ms)))
                continue;

            const int result = ConnectTcp(fd, p->ai_addr, p->ai_addrlen, connect_timeout_ms);
            if (result != 0)
            {
                // Release the failed attempt before a diagnostic can throw.
                const int connect_error = errno;
                attempt.reset();
                if (result == -1)
                    std::cerr << "Connect error: " << strerror(connect_error) << std::endl;
                continue;
            }
            if (use_tls)
            {
                auto session = StartTls(context, fd);
                if (!session) continue;
                ssl = session.release();
            }
            sockfd = attempt.release();
            return 0;
        }
        return -1;
    }
    // Applies to send and receive. Name resolution and connect remain blocking.
    void SetIoTimeout(int timeout_ms)
    {
        if (timeout_ms < 0)
        {
            throw std::invalid_argument("I/O timeout must be nonnegative");
        }
        if (sockfd != -1)
        {
            // Commit the receive option last so RetryStatus always matches the socket.
            if (!SetTimeoutOption(sockfd, SO_SNDTIMEO, timeout_ms))
                throw std::runtime_error("Failed to set socket I/O timeout");
            if (!SetTimeoutOption(sockfd, SO_RCVTIMEO, timeout_ms))
            {
                if (!SetTimeoutOption(sockfd, SO_SNDTIMEO, io_timeout_ms))
                    throw std::runtime_error("Failed to set receive timeout and restore send timeout");
                throw std::runtime_error("Failed to set socket I/O timeout");
            }
        }
        io_timeout_ms = timeout_ms;
    }

    // Bounds TCP establishment per resolved address; DNS and TLS handshake remain separate.
    void SetConnectTimeout(int timeout_ms)
    {
        if (timeout_ms < 0)
            throw std::invalid_argument("Connect timeout must be nonnegative");
        connect_timeout_ms = timeout_ms;
    }

    // Bounds the TLS handshake after TCP connects; zero preserves blocking behavior.
    void SetTlsHandshakeTimeout(int timeout_ms)
    {
        if (timeout_ms < 0)
            throw std::invalid_argument("TLS handshake timeout must be nonnegative");
        tls_handshake_timeout_ms = timeout_ms;
    }

    ssize_t Send(const std::string &buf, int flags = 0)
    {
        if (ssl != nullptr)
        {
            if (flags != 0)
            {
                throw std::invalid_argument("TLS Send does not support flags");
            }
            const size_t length = std::min(buf.size(),
                                           static_cast<size_t>(std::numeric_limits<int>::max()));
            return SSL_write(ssl, buf.data(), static_cast<int>(length));
        }
        ssize_t bytes_sent = send(sockfd, buf.c_str(), buf.length(), flags);
        return bytes_sent;
    }

    enum class ReceiveStatus { Data, Timeout, Eof, Retry, Error, NoOp };

    struct ReceiveResult
    {
        ReceiveStatus status;
        std::string data;
    };

    // A zero-length request does no I/O. Only Data contains bytes.
    [[nodiscard]] ReceiveResult ReceiveWithStatus(int flags = 0, size_t max_length = 4096)
    {
        if (max_length == 0) return {ReceiveStatus::NoOp, {}};
        if (ssl != nullptr && flags != 0 && flags != MSG_PEEK)
            throw std::invalid_argument("TLS Receive supports only MSG_PEEK");

        std::string buffer(max_length, '\0');
        ssize_t bytes_received;
        if (ssl != nullptr)
        {
            const int length = static_cast<int>(std::min(
                buffer.size(), static_cast<size_t>(std::numeric_limits<int>::max())));
            // SSL_get_error must see only this operation's error queue.
            ERR_clear_error();
            errno = 0;
            const int result = flags == MSG_PEEK ? SSL_peek(ssl, buffer.data(), length)
                                                 : SSL_read(ssl, buffer.data(), length);
            if (result <= 0)
            {
                const int saved_errno = errno;
                const int error = SSL_get_error(ssl, result);
                errno = saved_errno;
                if (error == SSL_ERROR_ZERO_RETURN) return {ReceiveStatus::Eof, {}};
                if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)
                    return {RetryStatus(saved_errno, flags), {}};
                return {ReceiveStatus::Error, {}};
            }
            bytes_received = result;
        }
        else
        {
            bytes_received = recv(sockfd, buffer.data(), buffer.size(), flags);
            if (bytes_received == 0) return {ReceiveStatus::Eof, {}};
            if (bytes_received < 0)
            {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                    return {RetryStatus(errno, flags), {}};
                return {ReceiveStatus::Error, {}};
            }
        }
        buffer.resize(bytes_received);
        return {ReceiveStatus::Data, std::move(buffer)};
    }

    std::string Receive(int flags = 0, size_t max_length = 4096)
    {
        return ReceiveWithStatus(flags, max_length).data;
    }
    // The caller may free and reset this only after all Socket users have stopped.
    static SSL_CTX *ssl_ctx;
private:
    // An address attempt owns its descriptor until TCP and optional TLS succeed.
    class PendingDescriptor
    {
    public:
        explicit PendingDescriptor(int fd) noexcept : fd_(fd) {}
        PendingDescriptor(const PendingDescriptor &) = delete;
        PendingDescriptor &operator=(const PendingDescriptor &) = delete;
        PendingDescriptor(PendingDescriptor &&) = delete;
        PendingDescriptor &operator=(PendingDescriptor &&) = delete;
        ~PendingDescriptor() { reset(); }

        int get() const noexcept { return fd_; }
        int release() noexcept { return std::exchange(fd_, -1); }
        void reset() noexcept
        {
            if (fd_ != -1) close(release());
        }
    private:
        int fd_;
    };

    static SSL_CTX *ClientContext()
    {
        // A failed allocation or a caller reset must allow another attempt.
        static std::mutex mutex;
        const std::lock_guard lock(mutex);
        if (ssl_ctx == nullptr)
        {
            SSL_library_init();
            OpenSSL_add_all_algorithms();
            SSL_load_error_strings();
            ssl_ctx = SSL_CTX_new(TLS_client_method());
        }
        return ssl_ctx;
    }

    ReceiveStatus RetryStatus(int error, int flags) const
    {
        if (io_timeout_ms > 0 && !(flags & MSG_DONTWAIT) &&
            (error == EAGAIN || error == EWOULDBLOCK))
            return ReceiveStatus::Timeout;
        return ReceiveStatus::Retry;
    }

    static bool WaitForReady(int fd, short events, std::chrono::steady_clock::time_point deadline)
    {
        using Clock = std::chrono::steady_clock;
        pollfd ready{fd, events, 0};
        while (true)
        {
            const int remaining = google_cloud::detail::PollTimeoutMs(deadline - Clock::now());
            if (remaining == 0) break;
            const int polled = poll(&ready, 1, remaining);
            if (polled < 0)
            {
                if (errno == EINTR) continue;
                return false;
            }
            // A readiness event may be delivered after the caller's budget expires.
            if (polled == 0 || Clock::now() >= deadline) break;
            return true;
        }
        errno = ETIMEDOUT;
        return false;
    }

    using TlsSession = std::unique_ptr<SSL, decltype(&SSL_free)>;

    // Keep the attempt local until setup and the handshake have both succeeded.
    TlsSession StartTls(SSL_CTX *context, int fd) const
    {
        TlsSession session(SSL_new(context), SSL_free);
        if (!session) return session;
        if (!tls_host.empty())
        {
            std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> store(
                X509_STORE_new(), X509_STORE_free);
            if (!store) return {nullptr, SSL_free};
            const int loaded = tls_ca_file.empty() ? X509_STORE_set_default_paths(store.get()) :
                                                     X509_STORE_load_file(store.get(), tls_ca_file.c_str());
            if (loaded != 1 || SSL_set1_verify_cert_store(session.get(), store.get()) != 1)
                return {nullptr, SSL_free};

            in_addr ipv4{};
            in6_addr ipv6{};
            const char *host = tls_host.c_str();
            if (inet_pton(AF_INET, host, &ipv4) == 1 || inet_pton(AF_INET6, host, &ipv6) == 1)
            {
                if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(session.get()), host) != 1)
                    return {nullptr, SSL_free};
            }
            else if (SSL_set1_host(session.get(), host) != 1 ||
                     SSL_set_tlsext_host_name(session.get(), host) != 1)
                return {nullptr, SSL_free};
            SSL_set_verify(session.get(), SSL_VERIFY_PEER, nullptr);
        }
        if (SSL_set_fd(session.get(), fd) != 1 ||
            ConnectTls(session.get(), fd, tls_handshake_timeout_ms) != 1)
            return {nullptr, SSL_free};
        return session;
    }

    static int ConnectTls(SSL *connection, int fd, int timeout_ms)
    {
        if (timeout_ms == 0) return SSL_connect(connection);
        const int original_flags = fcntl(fd, F_GETFL);
        if (original_flags == -1 || fcntl(fd, F_SETFL, original_flags | O_NONBLOCK) == -1)
            return -1;
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(timeout_ms);
        int result = -1;
        while (true)
        {
            result = SSL_connect(connection);
            if (result == 1) break;
            const int error = SSL_get_error(connection, result);
            if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) break;
            const short events = error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
            if (!WaitForReady(fd, events, deadline)) break;
        }
        const int saved_errno = errno;
        if (fcntl(fd, F_SETFL, original_flags) == -1) return -1;
        // SSL_connect itself can finish after the last timely readiness event.
        if (result == 1 && std::chrono::steady_clock::now() >= deadline)
        {
            errno = ETIMEDOUT;
            return -1;
        }
        errno = saved_errno;
        return result;
    }
    static int ConnectTcp(int fd, const sockaddr *address, socklen_t length, int timeout_ms)
    {
        if (timeout_ms == 0) return connect(fd, address, length);
        const int original_flags = fcntl(fd, F_GETFL);
        if (original_flags == -1 || fcntl(fd, F_SETFL, original_flags | O_NONBLOCK) == -1)
            return -1;
        using Clock = std::chrono::steady_clock;
        const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
        int result = connect(fd, address, length);
        if (result == -1 && errno == EINPROGRESS)
        {
            if (WaitForReady(fd, POLLOUT, deadline))
            {
                int socket_error = 0;
                socklen_t error_length = sizeof(socket_error);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &error_length) == -1)
                    result = -1;
                else if (socket_error != 0) { errno = socket_error; result = -1; }
                else result = 0;
            }
            else result = -1;
        }
        const int saved_errno = errno;
        if (fcntl(fd, F_SETFL, original_flags) == -1) return -1;
        // Both immediate success and SO_ERROR completion must fit the same budget.
        if (result == 0 && Clock::now() >= deadline)
        {
            errno = ETIMEDOUT;
            return -1;
        }
        errno = saved_errno;
        return result;
    }
    static bool SetTimeoutOption(int fd, int option, int timeout_ms)
    {
        const struct timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
        return setsockopt(fd, SOL_SOCKET, option, &tv, sizeof(tv)) == 0;
    }
    int sockfd = -1;
    
    SSL *ssl = nullptr;
    int io_timeout_ms = 0;
    int connect_timeout_ms = 0;
    int tls_handshake_timeout_ms = 0;
    std::string tls_host;
    std::string tls_ca_file;
};

#endif // SOCKET_H
