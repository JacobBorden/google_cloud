#include "httprequest.h"
#include "http_response.h"
#include "socket.h"
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <barrier>
#include <chrono>
#include <cerrno>
#include <csignal>
#include <cstdarg>
#include <cstdlib>
#include <dirent.h>
#include <limits>
#include <memory>
#include <pthread.h>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <utility>
SSL_CTX *Socket::ssl_ctx = nullptr;
void Check(bool ok) {
  if (!ok)
    throw std::runtime_error("check failed");
}
using Status = Socket::ReceiveStatus;
void CheckReceive(Socket::ReceiveResult result, Status status, const std::string &data = {}) {
  if (result.status != status || result.data != data)
    throw std::runtime_error("unexpected receive status or payload");
}
int Fds() {
  auto d = opendir("/proc/self/fd");
  if (!d)
    throw std::runtime_error("fd inspection failed");
  int n = 0;
  while (readdir(d))
    ++n;
  closedir(d);
  return n;
}
struct Fd {
  int value;
  ~Fd() {
    if (value >= 0)
      close(value);
  }
};
#ifdef TEST_WRAP_POLL
// Count client allocations independently of the shared pointer being tested.
std::atomic<int> context_attempts{0};
bool observe_client_context = false;
bool fail_client_context = false;
extern "C" SSL_CTX *__real_SSL_CTX_new(const SSL_METHOD *);
extern "C" SSL_CTX *__wrap_SSL_CTX_new(const SSL_METHOD *method) {
  if (observe_client_context && method == TLS_client_method()) {
    const int attempt = ++context_attempts;
    if (fail_client_context)
      return nullptr;
    // Keep the first initialization in progress while other constructors start.
    if (attempt == 1)
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  return __real_SSL_CTX_new(method);
}

enum class LateReturn { None, InProgress, Connected, Poll, SocketError, TlsHandshake };

struct ConnectPoll {
  bool simulate_timeout = false;
  int timeout_limit_ms = 0;
  short events = POLLOUT;
  bool within_timeout_limit = true;
  int poll_result = -1;
  int expired_waits = 0;
  int socket_error_reads = 0;
  int refused_attempts = 0;
  int first_socket_error = 0;
  int calls = 0;
  int fd = -1;
  int first_timeout = 0;
  int retry_timeout = 0;
  bool retried_same_fd = false;
  LateReturn delay = LateReturn::None;
  int handshake_calls = 0;
};
thread_local ConnectPoll *connect_poll = nullptr;

enum class TlsFault { None, Allocate, Store, LoadCa, Host, Attach, ThrowAfterAttach };
struct TlsSetupException {};

struct TlsSetupProbe {
  TlsFault fault;
  int fd = -1;
  int sessions_freed = 0;
  int stores_freed = 0;
  bool released_before_close = true;

  bool fail(TlsFault step) {
    if (fault != step) return false;
    fault = TlsFault::None;
    return true;
  }

  void observe_release() {
    if (fcntl(fd, F_GETFD) == -1)
      released_before_close = false;
  }
};
thread_local TlsSetupProbe *tls_setup = nullptr;

extern "C" SSL *__real_SSL_new(SSL_CTX *);
extern "C" SSL *__wrap_SSL_new(SSL_CTX *context) {
  if (tls_setup && tls_setup->fail(TlsFault::Allocate)) return nullptr;
  return __real_SSL_new(context);
}

// Observe only the client thread. Moving a session can change which Socket
// owns it, so inspect the descriptor attached to the actual session.
struct TlsReleases {
  int count = 0;
  bool all_open = true;
  int last_fd = -1;
  bool closed_before_fallback = false;

  void check_fallback(int expected_releases) const {
    if (!all_open || count != expected_releases)
      throw std::runtime_error("each failed handshake must release one session before close");
    if (!closed_before_fallback)
      throw std::runtime_error("timed-out TLS descriptor still open at address fallback");
  }
};
thread_local TlsReleases *tls_releases = nullptr;

extern "C" void __real_SSL_free(SSL *);
extern "C" void __wrap_SSL_free(SSL *session) {
  if (tls_setup && session) {
    ++tls_setup->sessions_freed;
    tls_setup->observe_release();
  }
  if (tls_releases && session) {
    ++tls_releases->count;
    tls_releases->last_fd = SSL_get_fd(session);
    if (fcntl(tls_releases->last_fd, F_GETFD) == -1)
      tls_releases->all_open = false;
  }
  __real_SSL_free(session);
}

extern "C" X509_STORE *__real_X509_STORE_new();
extern "C" X509_STORE *__wrap_X509_STORE_new() {
  if (tls_setup && tls_setup->fail(TlsFault::Store)) return nullptr;
  return __real_X509_STORE_new();
}

// Count the caller's store reference. OpenSSL owns any extra reference
// retained by the session after SSL_set1_verify_cert_store succeeds.
extern "C" void __real_X509_STORE_free(X509_STORE *);
extern "C" void __wrap_X509_STORE_free(X509_STORE *store) {
  if (tls_setup && store) {
    ++tls_setup->stores_freed;
    tls_setup->observe_release();
  }
  __real_X509_STORE_free(store);
}

extern "C" int __real_X509_STORE_load_file(X509_STORE *, const char *);
extern "C" int __wrap_X509_STORE_load_file(X509_STORE *store, const char *path) {
  if (tls_setup && tls_setup->fail(TlsFault::LoadCa)) return 0;
  return __real_X509_STORE_load_file(store, path);
}

extern "C" int __real_SSL_set1_host(SSL *, const char *);
extern "C" int __wrap_SSL_set1_host(SSL *session, const char *host) {
  if (tls_setup && tls_setup->fail(TlsFault::Host)) return 0;
  return __real_SSL_set1_host(session, host);
}

extern "C" int __real_SSL_set_fd(SSL *, int);
extern "C" int __wrap_SSL_set_fd(SSL *session, int fd) {
  if (tls_setup && tls_setup->fail(TlsFault::Attach)) return 0;
  const int result = __real_SSL_set_fd(session, fd);
  // Inject C++ unwinding after real attachment, before any handshake bytes.
  if (result == 1 && tls_setup && tls_setup->fail(TlsFault::ThrowAfterAttach))
    throw TlsSetupException{};
  return result;
}

struct TlsRestoreProbe {
  bool fail_restore;
  int connected_fd = -1;
  bool injected = false;
};
thread_local TlsRestoreProbe *tls_restore = nullptr;

struct TcpRestoreProbe {
  int failed_fd = -1;
  int retry_fd = -1;
  bool closed_before_fallback = false;
};
thread_local TcpRestoreProbe *tcp_restore = nullptr;

// Each probe targets the return to blocking mode in its own test.
// The getters used by Socket and the descriptor checks take no third argument.
extern "C" int __real_fcntl(int, int, ...);
extern "C" int __wrap_fcntl(int fd, int command, ...) {
  if (command == F_GETFL || command == F_GETFD)
    return __real_fcntl(fd, command);
  if (command != F_SETFL)
    throw std::runtime_error("unexpected fcntl command in socket test");
  va_list args;
  va_start(args, command);
  const int flags = va_arg(args, int);
  va_end(args);
  if (tcp_restore && !(flags & O_NONBLOCK)) {
    if (tcp_restore->failed_fd < 0) {
      sockaddr_in peer{};
      socklen_t length = sizeof(peer);
      Check(getpeername(fd, reinterpret_cast<sockaddr *>(&peer), &length) == 0);
      tcp_restore->failed_fd = fd;
      errno = EIO;
      return -1;
    }
    tcp_restore->retry_fd = fd;
  }
  if (tls_restore && tls_restore->fail_restore && tls_restore->connected_fd == fd &&
      !(flags & O_NONBLOCK)) {
    tls_restore->injected = true;
    errno = EIO;
    return -1;
  }
  return __real_fcntl(fd, command, flags);
}

// With _FILE_OFFSET_BITS=64 glibc redirects fcntl to fcntl64. The flag
// commands above have identical arguments and no file offsets on either ABI.
extern "C" int __wrap_fcntl64(int, int, ...) __attribute__((alias("__wrap_fcntl")));

extern "C" int __real_SSL_connect(SSL *);
extern "C" int __wrap_SSL_connect(SSL *connection) {
  if (connect_poll != nullptr)
    ++connect_poll->handshake_calls;
  const int result = __real_SSL_connect(connection);
  if (result == 1 && tls_restore)
    tls_restore->connected_fd = SSL_get_fd(connection);
  if (result == 1 && connect_poll && connect_poll->delay == LateReturn::TlsHandshake) {
    // Delay only the successful return, after the real handshake completed.
    const int saved_errno = errno;
    connect_poll->fd = SSL_get_fd(connection);
    std::this_thread::sleep_for(std::chrono::milliseconds(connect_poll->timeout_limit_ms + 5));
    errno = saved_errno;
  }
  return result;
}

// Fail a selected timeout update while applying all other options to the real socket.
struct TimeoutFault {
  int fail_on;
  bool fail_rollback = false;
  int calls = 0;
  int fd = -1;
  int fail_option = 0;
  int failed_fd = -1;
  bool closed_before_fallback = false;
};
thread_local TimeoutFault *timeout_fault = nullptr;

extern "C" int __real_setsockopt(int, int, int, const void *, socklen_t);
extern "C" int __wrap_setsockopt(int fd, int level, int option, const void *value,
                                 socklen_t length) {
  if (timeout_fault && level == SOL_SOCKET &&
      (option == SO_RCVTIMEO || option == SO_SNDTIMEO)) {
    auto &fault = *timeout_fault;
    fault.fd = fd;
    ++fault.calls;
    if (fault.calls == fault.fail_on || (fault.fail_rollback && fault.calls == 3) ||
        (option == fault.fail_option && fault.failed_fd == -1)) {
      fault.failed_fd = fd;
      errno = EINVAL;
      return -1;
    }
  }
  return __real_setsockopt(fd, level, option, value, length);
}

extern "C" int __real_poll(pollfd *, nfds_t, int);
extern "C" int __real_getsockopt(int, int, int, void *, socklen_t *);
extern "C" int __real_connect(int, const sockaddr *, socklen_t);
extern "C" int __wrap_connect(int fd, const sockaddr *address, socklen_t length) {
  if (tls_setup) tls_setup->fd = fd;
  const int result = __real_connect(fd, address, length);
  if (!connect_poll || (connect_poll->delay != LateReturn::InProgress &&
                        connect_poll->delay != LateReturn::Connected))
    return result;

  const int saved_errno = errno;
  if (connect_poll->delay == LateReturn::InProgress)
    Check(result == -1 && saved_errno == EINPROGRESS);
  // Linux normally returns EINPROGRESS. Model synchronous success only after
  // the real loopback connection has completed.
  if (connect_poll->delay == LateReturn::Connected && result != 0) {
    pollfd ready{fd, POLLOUT, 0};
    int error = -1;
    socklen_t size = sizeof(error);
    Check(saved_errno == EINPROGRESS && __real_poll(&ready, 1, 2000) == 1);
    Check(__real_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0);
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(connect_poll->timeout_limit_ms + 5));
  errno = saved_errno;
  return connect_poll->delay == LateReturn::Connected ? 0 : result;
}

extern "C" int __wrap_poll(pollfd *fds, nfds_t count, int timeout) {
  if (connect_poll != nullptr && count == 1 && fds[0].events == connect_poll->events) {
    auto &wait = *connect_poll;
    if (wait.timeout_limit_ms > 0) {
      wait.within_timeout_limit =
          wait.within_timeout_limit && timeout > 0 && timeout <= wait.timeout_limit_ms;
      wait.poll_result = __real_poll(fds, count, timeout);
      // Delay delivery of a real event to model a descheduled caller.
      if (wait.delay == LateReturn::Poll && wait.poll_result > 0)
        std::this_thread::sleep_for(std::chrono::milliseconds(timeout + 5));
      if (wait.poll_result == 0)
        ++wait.expired_waits;
      return wait.poll_result;
    }
    if (++wait.calls == 1) {
      wait.fd = fds[0].fd;
      wait.first_timeout = timeout;
      if (wait.delay == LateReturn::Poll) {
        // Model a thread resuming after its deadline with readiness reported.
        std::this_thread::sleep_for(std::chrono::milliseconds(timeout + 5));
        fds[0].revents = POLLIN;
        return 1;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(25));
      errno = EINTR;
      return -1;
    }
    wait.retry_timeout = timeout;
    wait.retried_same_fd = fds[0].fd == wait.fd;
    if (wait.simulate_timeout) {
      fds[0].revents = 0;
      return 0;
    }
  }
  return __real_poll(fds, count, timeout);
}

extern "C" int __wrap_getsockopt(int fd, int level, int option, void *value,
                                 socklen_t *length) {
  const int result = __real_getsockopt(fd, level, option, value, length);
  if (result == 0 && connect_poll != nullptr && level == SOL_SOCKET &&
      option == SO_ERROR && *length == sizeof(int)) {
    auto &wait = *connect_poll;
    const int socket_error = *static_cast<int *>(value);
    if (++wait.socket_error_reads == 1)
      wait.first_socket_error = socket_error;
    if (wait.delay == LateReturn::SocketError && socket_error == 0)
      std::this_thread::sleep_for(std::chrono::milliseconds(wait.timeout_limit_ms + 5));
    if (socket_error == ECONNREFUSED)
      ++wait.refused_attempts;
  }
  return result;
}

void BindLoopback(const Fd &socket) {
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  Check(bind(socket.value, reinterpret_cast<sockaddr *>(&address),
             sizeof(address)) == 0);
}

sockaddr_in LoopbackAddress(const Fd &socket) {
  sockaddr_in address{};
  socklen_t length = sizeof(address);
  Check(getsockname(socket.value, reinterpret_cast<sockaddr *>(&address), &length) == 0);
  return address;
}

addrinfo LoopbackAddrInfo(sockaddr_in &address) {
  addrinfo entry{};
  entry.ai_family = AF_INET;
  entry.ai_socktype = SOCK_STREAM;
  entry.ai_addrlen = sizeof(address);
  entry.ai_addr = reinterpret_cast<sockaddr *>(&address);
  return entry;
}

std::string ListenOnLoopback(const Fd &listener, int backlog) {
  BindLoopback(listener);
  Check(listen(listener.value, backlog) == 0);
  return std::to_string(ntohs(LoopbackAddress(listener).sin_port));
}

void CheckTlsSetupFailure(Socket &client, const Fd &listener, TlsFault fault) {
  const int expected_fds = Fds() - (client.isValid() ? 1 : 0);
  const auto service = std::to_string(ntohs(LoopbackAddress(listener).sin_port));
  ConnectPoll wait;
  TlsSetupProbe probe{fault};
  tls_setup = &probe;
  connect_poll = &wait;
  int result = -1;
  bool threw = false;
  try {
    result = client.Connect("127.0.0.1", service, true);
  } catch (const TlsSetupException &) {
    threw = true;
  }
  connect_poll = nullptr;
  tls_setup = nullptr;
  Check(threw == (fault == TlsFault::ThrowAfterAttach));
  Check(probe.fault == TlsFault::None && probe.fd >= 0);
  const int expected_sessions = fault == TlsFault::Allocate ? 0 : 1;
  const int expected_stores = fault == TlsFault::Store ? 0 : expected_sessions;
  if (!probe.released_before_close || probe.sessions_freed != expected_sessions ||
      probe.stores_freed != expected_stores)
    throw std::runtime_error("TLS setup must release each acquired reference before close");
  if (fcntl(probe.fd, F_GETFD) != -1 || errno != EBADF)
    throw std::runtime_error("TLS setup failure retained the attempted descriptor");
  Check(result == -1 && !client.isValid() && wait.handshake_calls == 0);
  Check(Fds() == expected_fds);

  // TCP succeeded, but the peer must see EOF without a ClientHello.
  Fd peer{accept(listener.value, nullptr, nullptr)};
  pollfd ready{peer.value, POLLIN, 0};
  Check(peer.value >= 0 && poll(&ready, 1, 1000) == 1);
  char byte;
  Check(recv(peer.value, &byte, 1, MSG_DONTWAIT) == 0);
}

void CheckTimeoutUpdateFailure(int fail_on, bool fail_rollback = false) {
  Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
  const auto port = ListenOnLoopback(listener, 1);
  Socket client;
  client.SetIoTimeout(100);
  Check(client.Connect("127.0.0.1", port, false) == 0);
  Fd peer{accept(listener.value, nullptr, nullptr)};
  Check(peer.value >= 0);

  // A rejected attempt to disable timeouts must not leave reads blocking indefinitely.
  TimeoutFault fault{fail_on, fail_rollback};
  timeout_fault = &fault;
  bool rejected = false;
  bool rollback_error = false;
  try {
    client.SetIoTimeout(0);
  } catch (const std::runtime_error &error) {
    rejected = true;
    rollback_error = std::string(error.what()).find("restore send timeout") != std::string::npos;
  }
  timeout_fault = nullptr;
  Check(rejected && client.isValid() && fault.calls >= fail_on);
  Check(rollback_error == fail_rollback);
  auto has_timeout = [&](int option) {
    timeval value{};
    socklen_t length = sizeof(value);
    Check(getsockopt(fault.fd, SOL_SOCKET, option, &value, &length) == 0);
    return value.tv_sec != 0 || value.tv_usec != 0;
  };
  if (!has_timeout(SO_RCVTIMEO))
    throw std::runtime_error("failed timeout update disabled the receive deadline");
  Check(has_timeout(SO_SNDTIMEO) == !fail_rollback);
  CheckReceive(client.ReceiveWithStatus(), Status::Timeout);
  client.SetIoTimeout(0);
  Check(!has_timeout(SO_RCVTIMEO) && !has_timeout(SO_SNDTIMEO));
  Check(send(peer.value, "x", 1, 0) == 1);
  CheckReceive(client.ReceiveWithStatus(), Status::Data, "x");
}

void CheckSharedContext() {
  const int count = Fds();
  Check(Socket::ssl_ctx == nullptr);
  observe_client_context = true;
  constexpr int workers = 8;
  std::barrier start(workers);
  std::array<bool, workers> valid{};
  {
    std::array<std::jthread, workers> threads;
    for (int i = 0; i < workers; ++i) {
      threads[i] = std::jthread([&, i] {
        start.arrive_and_wait();
        Socket client;
        valid[i] = client.isValid();
      });
    }
  }
  for (bool ok : valid)
    Check(ok);
  if (context_attempts != 1 || Socket::ssl_ctx == nullptr)
    throw std::runtime_error("expected one shared client context, attempts: " +
                             std::to_string(context_attempts.load()));
  Check(Fds() == count);

  // Only the caller frees the context, after all sockets are gone.
  SSL_CTX_free(Socket::ssl_ctx);
  Socket::ssl_ctx = nullptr;
  {
    fail_client_context = true;
    Socket first;
    Check(first.isValid() && Socket::ssl_ctx == nullptr && context_attempts == 2);
    Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
    const auto service = ListenOnLoopback(listener, 1);
    first.SetTlsHandshakeTimeout(250);
    Check(first.Connect("127.0.0.1", service, true) == -1);
    Check(!first.isValid() && Socket::ssl_ctx == nullptr && context_attempts == 3);
    pollfd pending{listener.value, POLLIN, 0};
    Check(poll(&pending, 1, 0) == 0);

    fail_client_context = false;
    Socket retry;
    Check(retry.isValid() && Socket::ssl_ctx != nullptr && context_attempts == 4);
  }
  observe_client_context = false;
  Check(Fds() == count);
}

// Inject only the address list. Both TCP attempts still use real sockets and poll.
thread_local addrinfo *loopback_addresses = nullptr;

// Check before socket() can recycle the first attempt's descriptor number.
bool DescriptorClosed(int fd) {
  const int saved_errno = errno;
  const bool closed = fd >= 0 && fcntl(fd, F_GETFD) == -1 && errno == EBADF;
  errno = saved_errno;
  return closed;
}

extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int domain, int type, int protocol) {
  if (loopback_addresses && tcp_restore && tcp_restore->failed_fd >= 0)
    tcp_restore->closed_before_fallback = DescriptorClosed(tcp_restore->failed_fd);
  if (loopback_addresses && tls_releases && tls_releases->count == 1)
    tls_releases->closed_before_fallback = DescriptorClosed(tls_releases->last_fd);
  if (loopback_addresses && timeout_fault && timeout_fault->failed_fd >= 0)
    timeout_fault->closed_before_fallback = DescriptorClosed(timeout_fault->failed_fd);
  return __real_socket(domain, type, protocol);
}

extern "C" int __real_getaddrinfo(const char *, const char *, const addrinfo *, addrinfo **);
extern "C" void __real_freeaddrinfo(addrinfo *);

extern "C" int __wrap_getaddrinfo(const char *host, const char *service,
                                  const addrinfo *hints, addrinfo **result) {
  if (loopback_addresses == nullptr)
    return __real_getaddrinfo(host, service, hints, result);
  *result = loopback_addresses;
  return 0;
}

extern "C" void __wrap_freeaddrinfo(addrinfo *addresses) {
  if (addresses == loopback_addresses && addresses != nullptr) {
    loopback_addresses = nullptr;
    return;
  }
  __real_freeaddrinfo(addresses);
}

void CheckTimeoutSetupFallback(int option_to_fail) {
  Fd first{socket(AF_INET, SOCK_STREAM, 0)};
  Fd second{socket(AF_INET, SOCK_STREAM, 0)};
  ListenOnLoopback(first, 1);
  ListenOnLoopback(second, 1);
  sockaddr_in endpoints[]{LoopbackAddress(first), LoopbackAddress(second)};
  addrinfo addresses[]{LoopbackAddrInfo(endpoints[0]), LoopbackAddrInfo(endpoints[1])};
  addresses[0].ai_next = &addresses[1];

  Socket client;
  client.SetIoTimeout(1000);
  TimeoutFault fault{.fail_on = 0, .fail_option = option_to_fail};
  loopback_addresses = addresses;
  timeout_fault = &fault;
  const int result = client.Connect("127.0.0.1", "0", false);
  timeout_fault = nullptr;
  const bool released = std::exchange(loopback_addresses, nullptr) == nullptr;
  if (!fault.closed_before_fallback)
    throw std::runtime_error("timeout setup failure must close the descriptor before fallback");
  Check(result == 0 && client.isValid() && released);

  // Only the second listener should see a connection, even if the first fd was reused.
  pollfd pending[]{{first.value, POLLIN, 0}, {second.value, POLLIN, 0}};
  if (poll(pending, 2, 1000) != 1 || !(pending[1].revents & POLLIN))
    throw std::runtime_error("only the fully configured address should receive a connection");
  for (int option : {SO_RCVTIMEO, SO_SNDTIMEO}) {
    timeval value{};
    socklen_t length = sizeof(value);
    Check(getsockopt(fault.fd, SOL_SOCKET, option, &value, &length) == 0);
    if (value.tv_sec != 1 || value.tv_usec != 0)
      throw std::runtime_error("fallback must retain both configured I/O timeouts");
  }
  Fd peer{accept(second.value, nullptr, nullptr)};
  Check(peer.value >= 0 && send(peer.value, "x", 1, 0) == 1);
  CheckReceive(client.ReceiveWithStatus(), Status::Data, "x");
}

void CheckTcpRestoreFallback() {
  Fd first{socket(AF_INET, SOCK_STREAM, 0)};
  Fd second{socket(AF_INET, SOCK_STREAM, 0)};
  ListenOnLoopback(first, 1);
  ListenOnLoopback(second, 1);
  sockaddr_in endpoints[]{LoopbackAddress(first), LoopbackAddress(second)};
  addrinfo addresses[]{LoopbackAddrInfo(endpoints[0]), LoopbackAddrInfo(endpoints[1])};
  addresses[0].ai_next = &addresses[1];

  Socket client;
  client.SetConnectTimeout(2000);
  TcpRestoreProbe restore;
  loopback_addresses = addresses;
  tcp_restore = &restore;
  const int result = client.Connect("127.0.0.1", "0", false);
  tcp_restore = nullptr;
  const bool released = std::exchange(loopback_addresses, nullptr) == nullptr;
  if (!restore.closed_before_fallback)
    throw std::runtime_error("TCP restore failure must close the descriptor before fallback");
  Check(result == 0 && client.isValid() && released);
  const int flags = fcntl(restore.retry_fd, F_GETFL);
  if (flags == -1 || (flags & O_NONBLOCK))
    throw std::runtime_error("TCP fallback must restore blocking mode");

  // Both connections reached the kernel. Only the second can carry client data.
  const auto readable = [](int fd) {
    pollfd pending{fd, POLLIN, 0};
    return poll(&pending, 1, 1000) == 1 && (pending.revents & POLLIN);
  };
  Check(readable(first.value) && readable(second.value));
  Fd abandoned{accept(first.value, nullptr, nullptr)};
  Fd peer{accept(second.value, nullptr, nullptr)};
  char byte = 0;
  Check(readable(abandoned.value) && recv(abandoned.value, &byte, 1, 0) == 0);
  Check(client.Send("x") == 1 && readable(peer.value));
  Check(recv(peer.value, &byte, 1, 0) == 1 && byte == 'x');
}

void CheckConnectFallback(const Fd &first_endpoint, int timeout_ms, int first_error) {
  const int count = Fds();
  {
    Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
    Check(listener.value >= 0);
    ListenOnLoopback(listener, 1);

    sockaddr_in endpoints[2]{LoopbackAddress(first_endpoint), LoopbackAddress(listener)};
    addrinfo addresses[2]{LoopbackAddrInfo(endpoints[0]), LoopbackAddrInfo(endpoints[1])};
    addresses[0].ai_next = &addresses[1];

    Socket client;
    client.SetConnectTimeout(timeout_ms);
    ConnectPoll wait{.timeout_limit_ms = timeout_ms};
    loopback_addresses = addresses;
    connect_poll = &wait;
    const int result = client.Connect("127.0.0.1", "0", false);
    connect_poll = nullptr;
    const bool released_addresses = std::exchange(loopback_addresses, nullptr) == nullptr;
    const bool first_attempt_failed = first_error == 0
        ? wait.expired_waits == 1 && wait.socket_error_reads == 1
        : wait.expired_waits == 0 && wait.socket_error_reads == 2 &&
          wait.first_socket_error == first_error;
    if (result != 0 || !client.isValid() || !released_addresses ||
        !wait.within_timeout_limit || !first_attempt_failed || wait.poll_result <= 0) {
      throw std::runtime_error(first_error == 0
          ? "expected a TCP deadline followed by successful address fallback"
          : "expected TCP refusal followed by successful address fallback");
    }
    Check(Fds() == count + 2); // Only the new listener and successful client were added.

    Fd peer{accept(listener.value, nullptr, nullptr)};
    Check(peer.value >= 0 && client.Send("x") == 1);
    char received = '\0';
    Check(recv(peer.value, &received, 1, 0) == 1 && received == 'x');
  }
  Check(Fds() == count);
}

void CheckConnectDiagnosticFailure() {
  const int count = Fds();
  {
    Fd endpoint{socket(AF_INET, SOCK_STREAM, 0)};
    Check(endpoint.value >= 0);
    BindLoopback(endpoint);
    auto address = LoopbackAddress(endpoint);
    auto entry = LoopbackAddrInfo(address);

    Socket client;
    client.SetConnectTimeout(2000);
    ConnectPoll wait{.timeout_limit_ms = 2000};
    bool threw = false;
    {
      // A streambuf without a put area rejects the diagnostic on a real refusal.
      struct RejectOutput : std::streambuf {
        std::streambuf *previous = std::cerr.rdbuf(this);
        std::ios_base::iostate mask = std::cerr.exceptions();
        ~RejectOutput() override {
          std::cerr.rdbuf(previous);
          std::cerr.exceptions(mask);
        }
      } reject;
      std::cerr.exceptions(std::ios::badbit);
      loopback_addresses = &entry;
      connect_poll = &wait;
      try {
        client.Connect("127.0.0.1", "0", false);
      } catch (const std::ios_base::failure &) {
        threw = true;
      }
    }
    connect_poll = nullptr;
    const bool released = std::exchange(loopback_addresses, nullptr) == nullptr;
    Check(threw && wait.refused_attempts == 1);
    if (!released || client.isValid() || Fds() != count + 1)
      throw std::runtime_error("TCP refusal retained resources after diagnostic exception");

    Check(listen(endpoint.value, 1) == 0);
    const auto port = std::to_string(ntohs(address.sin_port));
    Check(client.Connect("127.0.0.1", port, false) == 0 && client.isValid());
    Fd peer{accept(endpoint.value, nullptr, nullptr)};
    Check(peer.value >= 0 && client.Send("x") == 1);
    char received = '\0';
    Check(recv(peer.value, &received, 1, 0) == 1 && received == 'x');
  }
  Check(Fds() == count);
}

void CheckConnectExhaustion() {
  const int count = Fds();
  {
    Fd first{socket(AF_INET, SOCK_STREAM, 0)};
    Fd second{socket(AF_INET, SOCK_STREAM, 0)};
    Check(first.value >= 0 && second.value >= 0);
    BindLoopback(first);
    BindLoopback(second);

    sockaddr_in endpoints[2]{LoopbackAddress(first), LoopbackAddress(second)};
    addrinfo addresses[2]{LoopbackAddrInfo(endpoints[0]), LoopbackAddrInfo(endpoints[1])};
    addresses[0].ai_next = &addresses[1];

    constexpr int timeout_ms = 2000;
    Socket client;
    client.SetConnectTimeout(timeout_ms);
    ConnectPoll wait{.timeout_limit_ms = timeout_ms};
    loopback_addresses = addresses;
    connect_poll = &wait;
    const int result = client.Connect("127.0.0.1", "0", false);
    connect_poll = nullptr;
    const bool released_addresses = std::exchange(loopback_addresses, nullptr) == nullptr;
    if (result != -1 || client.isValid() || !released_addresses ||
        wait.socket_error_reads != 2 || wait.refused_attempts != 2 ||
        wait.expired_waits != 0 || !wait.within_timeout_limit || Fds() != count + 2) {
      throw std::runtime_error("expected two refused TCP attempts and complete cleanup");
    }

    Check(listen(second.value, 1) == 0);
    const auto port = std::to_string(ntohs(endpoints[1].sin_port));
    Check(client.Connect("127.0.0.1", port, false) == 0 && client.isValid());
    Fd peer{accept(second.value, nullptr, nullptr)};
    Check(peer.value >= 0 && client.Send("x") == 1);
    char received = '\0';
    Check(recv(peer.value, &received, 1, 0) == 1 && received == 'x');
  }
  Check(Fds() == count);
}

void CheckPollTimeoutRounding() {
  using namespace std::chrono_literals;
  using google_cloud::detail::PollTimeoutMs;
  // Test the shared TCP/TLS conversion without relying on scheduler timing.
  Check(PollTimeoutMs(-1us) == 0);
  Check(PollTimeoutMs(0ms) == 0);
  Check(PollTimeoutMs(1us) == 1);
  Check(PollTimeoutMs(999us) == 1);
  Check(PollTimeoutMs(1ms) == 1);
  Check(PollTimeoutMs(1001us) == 2);
  constexpr int maximum = std::numeric_limits<int>::max();
  Check(PollTimeoutMs(std::chrono::milliseconds(maximum)) == maximum);
}

void CheckLateTcpCompletion(LateReturn delay) {
  const int count = Fds();
  {
    Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
    Check(listener.value >= 0);
    const auto port = ListenOnLoopback(listener, 1);
    Socket client;
    constexpr int timeout_ms = 150;
    client.SetConnectTimeout(timeout_ms);
    ConnectPoll wait{.timeout_limit_ms = timeout_ms, .delay = delay};
    connect_poll = &wait;
    const int result = client.Connect("127.0.0.1", port, false);
    connect_poll = nullptr;
    if (result != -1 || client.isValid())
      throw std::runtime_error("TCP accepted a connection after its deadline");
    const bool expect_poll = delay == LateReturn::Poll || delay == LateReturn::SocketError;
    Check(wait.within_timeout_limit && (expect_poll ? wait.poll_result > 0 : wait.poll_result == -1));
    Check(wait.socket_error_reads == (delay == LateReturn::SocketError ? 1 : 0));
    Check(Fds() == count + 1);

    // TCP completed in the kernel. The peer must see the abandoned attempt close.
    Fd abandoned{accept(listener.value, nullptr, nullptr)};
    char byte = 0;
    Check(abandoned.value >= 0 && recv(abandoned.value, &byte, 1, 0) == 0);
    client.SetConnectTimeout(2000);
    Check(client.Connect("127.0.0.1", port, false) == 0 && client.isValid());
    Fd peer{accept(listener.value, nullptr, nullptr)};
    Check(peer.value >= 0 && client.Send("x") == 1);
    Check(recv(peer.value, &byte, 1, 0) == 1 && byte == 'x');
  }
  Check(Fds() == count);
}

void CheckConnectTimeout() {
  using namespace std::chrono;
  const int count = Fds();
  {
    Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
    Check(listener.value >= 0);
    // Linux admits one pending connection with backlog zero. Keep it queued
    // so the next connection cannot complete under the default overflow policy.
    const auto port = ListenOnLoopback(listener, 0);
    Socket queued;
    queued.SetConnectTimeout(2000);
    Check(queued.Connect("127.0.0.1", port, false) == 0);

    Socket client;
    constexpr auto timeout = milliseconds(150);
    client.SetConnectTimeout(timeout.count());
    ConnectPoll wait{.timeout_limit_ms = static_cast<int>(timeout.count())};
    connect_poll = &wait;
    const auto start = steady_clock::now();
    const int result = client.Connect("127.0.0.1", port, false);
    const auto elapsed = steady_clock::now() - start;
    connect_poll = nullptr;
    if (!wait.within_timeout_limit || wait.poll_result != 0) {
      throw std::runtime_error("expected a real TCP poll timeout within the configured wait budget");
    }
    if (result != -1 || client.isValid() || elapsed < timeout - milliseconds(5) ||
        elapsed >= seconds(2)) {
      throw std::runtime_error("full loopback accept queue: connect returned " +
                               std::to_string(result) + " after " +
                               std::to_string(duration_cast<milliseconds>(elapsed).count()) +
                               " ms (expected deadline at 150 ms)");
    }
    Check(Fds() == count + 2); // Only the listener and queued client remain open.

    CheckConnectFallback(listener, timeout.count(), 0);

    Fd peer{accept(listener.value, nullptr, nullptr)};
    Check(peer.value >= 0);
    client.SetConnectTimeout(2000);
    Check(client.Connect("127.0.0.1", port, false) == 0 && client.isValid());
  }
  Check(Fds() == count);
}

void CheckTlsRestoreFailure(Socket &client, const Fd &listener, SSL_CTX *context) {
  bool accepted_tls = false;
  std::jthread peer([&] {
    pollfd pending{listener.value, POLLIN, 0};
    if (poll(&pending, 1, 3000) != 1) return;
    Fd accepted{accept(listener.value, nullptr, nullptr)};
    std::unique_ptr<SSL, decltype(&SSL_free)> session(SSL_new(context), SSL_free);
    // The client closes immediately on failure. Avoid post-handshake ticket writes.
    accepted_tls = accepted.value >= 0 && session &&
                   SSL_set_num_tickets(session.get(), 0) == 1 &&
                   SSL_set_fd(session.get(), accepted.value) == 1 &&
                   SSL_accept(session.get()) == 1;
  });

  const auto port = std::to_string(ntohs(LoopbackAddress(listener).sin_port));
  TlsRestoreProbe restore{true};
  TlsReleases releases;
  tls_restore = &restore;
  tls_releases = &releases;
  const int result = client.Connect("127.0.0.1", port, true);
  tls_releases = nullptr;
  tls_restore = nullptr;
  peer.join();
  if (!accepted_tls || !restore.injected)
    throw std::runtime_error("expected blocking-mode restore failure after TLS handshake");
  if (result != -1 || client.isValid())
    throw std::runtime_error("TLS accepted a socket after blocking-mode restore failed");
  if (releases.count != 1 || !releases.all_open || releases.last_fd != restore.connected_fd ||
      !DescriptorClosed(restore.connected_fd))
    throw std::runtime_error("TLS restore failure must release the session before close");
}

// A timeout must not turn off peer verification for the next address.
void CheckVerifiedFallback(Socket &client, const Fd &listener, SSL_CTX *context,
                           const std::string &ca, int handshake_ms) {
  Fd silent{socket(AF_INET, SOCK_STREAM, 0)};
  ListenOnLoopback(silent, 1);
  sockaddr_in endpoints[]{LoopbackAddress(silent), LoopbackAddress(listener)};
  addrinfo addresses[]{LoopbackAddrInfo(endpoints[0]), LoopbackAddrInfo(endpoints[1])};
  addresses[0].ai_next = &addresses[1];

  // Observe the actual verification result before Connect frees the failed session.
  static thread_local long verification;
  verification = X509_V_OK;
  const auto previous = SSL_CTX_get_info_callback(Socket::ssl_ctx);
  SSL_CTX_set_info_callback(Socket::ssl_ctx, [](const SSL *session, int where, int) {
    if (where == SSL_CB_CONNECT_EXIT)
      verification = SSL_get_verify_result(session);
  });
  bool peer_rejected = false;
  std::jthread peer([&] {
    pollfd pending{listener.value, POLLIN, 0};
    if (poll(&pending, 1, 3 * handshake_ms) != 1) return;
    Fd accepted{accept(listener.value, nullptr, nullptr)};
    std::unique_ptr<SSL, decltype(&SSL_free)> session(SSL_new(context), SSL_free);
    peer_rejected = accepted.value >= 0 && session &&
                    SSL_set_fd(session.get(), accepted.value) == 1 &&
                    SSL_accept(session.get()) <= 0;
  });

  client.SetTlsPeerVerification("wrong.example", ca);
  ConnectPoll wait{.timeout_limit_ms = handshake_ms, .events = POLLIN};
  TlsReleases releases;
  loopback_addresses = addresses;
  connect_poll = &wait;
  tls_releases = &releases;
  const int result = client.Connect("127.0.0.1", "0", true);
  tls_releases = nullptr;
  connect_poll = nullptr;
  SSL_CTX_set_info_callback(Socket::ssl_ctx, previous);
  const bool released = std::exchange(loopback_addresses, nullptr) == nullptr;
  peer.join();
  if (!wait.within_timeout_limit || wait.expired_waits != 1 || !peer_rejected ||
      verification != X509_V_ERR_HOSTNAME_MISMATCH)
    throw std::runtime_error("expected TLS timeout followed by hostname mismatch");
  releases.check_fallback(2); // Timeout, then hostname mismatch.
  Check(result == -1 && !client.isValid() && released);
}

void CheckTlsHandshakeWait(bool late_readiness) {
  const int count = Fds();
  {
    Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
    const auto port = ListenOnLoopback(listener, 1);
    // Leave the TCP connection queued. No peer will answer the ClientHello.
    Socket client;
    client.SetTlsHandshakeTimeout(late_readiness ? 500 : 2000);
    ConnectPoll wait{.simulate_timeout = true, .events = POLLIN,
                     .delay = late_readiness ? LateReturn::Poll : LateReturn::None};
    connect_poll = &wait;
    const int result = client.Connect("127.0.0.1", port, true);
    connect_poll = nullptr;
    Check(result == -1 && !client.isValid());
    Check(Fds() == count + 1);
    Check(wait.first_timeout > 0);
    if (late_readiness) {
      Check(wait.calls == 1);
    } else {
      Check(wait.calls == 2 && wait.retried_same_fd);
      Check(wait.retry_timeout > 0 && wait.retry_timeout <= wait.first_timeout - 20);
    }
    if (wait.handshake_calls != 1)
      throw std::runtime_error(late_readiness ? "TLS retried after deadline" :
                                                "TLS retried on interrupted poll");
  }
  Check(Fds() == count);
}

void CheckInterruptedConnect(bool simulate_timeout) {
  const int count = Fds();
  {
    Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
    Check(listener.value >= 0);
    const auto port = ListenOnLoopback(listener, 1);

    Socket client;
    client.SetConnectTimeout(2000);
    ConnectPoll wait{simulate_timeout};
    connect_poll = &wait;
    const int result = client.Connect("127.0.0.1", port, false);
    connect_poll = nullptr;
    Check(wait.calls == 2 && wait.retried_same_fd);
    Check(wait.retry_timeout > 0 && wait.retry_timeout <= wait.first_timeout - 20);
    if (simulate_timeout) {
      Check(result == -1 && !client.isValid());
      Check(Fds() == count + 1); // Only the listener remains open.
    } else {
      Check(result == 0 && client.isValid());
      const int flags = fcntl(wait.fd, F_GETFL);
      Check(flags >= 0 && (flags & O_NONBLOCK) == 0);
      Fd peer{accept(listener.value, nullptr, nullptr)};
      Check(peer.value >= 0 && client.Send("x") == 1);
      char received = '\0';
      Check(recv(peer.value, &received, 1, 0) == 1 && received == 'x');
    }
  }
  Check(Fds() == count);
}
#endif
volatile std::sig_atomic_t handshake_signals = 0;
void MarkHandshakeSignal(int) { handshake_signals = 1; }
int main(int argc, char **argv) {
  int result = 0;
  try {
    static_assert(!std::is_copy_constructible_v<Socket>);
    static_assert(std::is_nothrow_move_constructible_v<Socket>);
    std::string group = argc > 1 ? argv[1] : "";
    if (group == "request") {
      httprequest r("text/plain", std::string("a\0b", 3));
      auto wire = r.ToString("localhost", "/test");
      Check(
          wire ==
          std::string(
              "POST /test HTTP/1.1\r\nHost: localhost\r\nContent-Type: "
              "text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\n") +
              std::string("a\0b", 3));
      httprequest custom;
      custom.method = "PUT";
      custom.body = "payload";
      custom.AddHeader("cOnNeCtIoN", "keep-alive");
      custom.AddHeader("X-Trace", "test");
      Check(custom.ToString("localhost", "/resource") ==
            "PUT /resource HTTP/1.1\r\nHost: localhost\r\n"
            "cOnNeCtIoN: keep-alive\r\nX-Trace: test\r\n"
            "Content-Length: 7\r\n\r\npayload");
      custom.AddHeader("content-length", "7");
      Check(custom.ToString("localhost", "/resource").find(
                "Content-Length: 7\r\n") == std::string::npos);
      custom.headers.pop_back();
      custom.AddHeader("transfer-encoding", "chunked");
      custom.body = "7\r\npayload\r\n0\r\n\r\n";
      Check(custom.ToString("localhost", "/resource").find(
                "Content-Length:") == std::string::npos);
      auto rejects_request = [](auto action) {
        try {
          action();
        } catch (const std::invalid_argument &) {
          return true;
        }
        return false;
      };
      Check(rejects_request([&] { custom.AddHeader("X-Bad\r\nInjected", "x"); }));
      Check(rejects_request([&] { custom.AddHeader("X-Bad", "x\r\nInjected: y"); }));
      Check(rejects_request([&] { custom.AddHeader("hOsT", "other.example"); }));
      custom.headers.push_back({"HOST", "other.example"});
      Check(rejects_request([&] { custom.ToString("localhost", "/resource"); }));
      custom.headers.pop_back();
      custom.headers.push_back({"X-Direct", "x\nInjected: y"});
      Check(rejects_request([&] { custom.ToString("localhost", "/resource"); }));
      custom.headers.pop_back();
      Check(rejects_request([&] { custom.ToString("host\r\nInjected: y", "/resource"); }));
      Check(rejects_request([&] { custom.ToString("", "/resource"); }));
      Check(rejects_request([&] { custom.ToString("local\thost", "/resource"); }));
      Check(rejects_request([&] { custom.ToString("localhost", "/resource\r\nInjected: y"); }));
      custom.method = "GET\r\nInjected";
      Check(rejects_request([&] { custom.ToString("localhost", "/resource"); }));
      custom.method = "PUT";
      const auto location = http::ExtractLocationHeader(
          "HTTP/1.1 302 Found\r\n"
          "lOcAtIoN:\thttps://example.test/next\r\n\r\n");
      Check(location && *location == "https://example.test/next");
      const auto trimmed_location = http::ExtractLocationHeader(
          "HTTP/1.1 302 Found\r\n"
          "Location: https://example.test/next \t\r\n\r\n");
      Check(trimmed_location && *trimmed_location == "https://example.test/next");
      Check(!http::ExtractLocationHeader(
          "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"));
      Check(!http::ExtractLocationHeader(
          "HTTP/1.1 302 Found\r\nLocation: \r\n\r\n"));
      Check(!http::ExtractLocationHeader(
          "HTTP/1.1 302 Found\nLocation: https://example.test/next\n\n"));
      Check(!http::ExtractLocationHeader(
          "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
          "body\r\nLocation: https://example.test/forged\r\n"));
      Check(!http::ExtractLocationHeader(
          "HTTP/1.1 302 Found\r\nLocation: https://example.test/partial"));
    } else if (group == "lifecycle") {
#ifdef TEST_WRAP_POLL
      CheckSharedContext();
#endif
      int count = Fds();
      {
        Socket a;
        Check(a.isValid());
        Socket b(std::move(a));
        Check(!a.isValid() && b.isValid());
        Socket c;
        c = std::move(b);
        Check(!b.isValid() && c.isValid());
        Socket &same = c;
        c = std::move(same);
        Check(c.isValid());
      }
      Check(Fds() == count);
    } else if (group == "loopback") {
      int count = Fds();
#ifdef TEST_WRAP_POLL
      CheckTimeoutSetupFallback(SO_RCVTIMEO);
      CheckTimeoutSetupFallback(SO_SNDTIMEO);
      CheckTimeoutUpdateFailure(2);
      CheckTimeoutUpdateFailure(1);
      CheckTimeoutUpdateFailure(2, true);
      Check(Fds() == count);
#endif
      {
        Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
        Check(listener.value >= 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        Check(bind(listener.value, reinterpret_cast<sockaddr *>(&address),
                   sizeof(address)) == 0);
        Check(listen(listener.value, 2) == 0);
        socklen_t length = sizeof(address);
        Check(getsockname(listener.value,
                          reinterpret_cast<sockaddr *>(&address),
                          &length) == 0);
        Socket client;
        client.SetConnectTimeout(1000);
        Check(client.Connect("127.0.0.1",
                             std::to_string(ntohs(address.sin_port)), false) == 0);
        Fd peer{accept(listener.value, nullptr, nullptr)};
        Check(peer.value >= 0);
        Check(client.Send("ping") == 4);
        char buffer[4];
        Check(recv(peer.value, buffer, 4, MSG_WAITALL) == 4);
        Check(std::string(buffer, 4) == "ping");
        Check(send(peer.value, "pong", 4, 0) == 4);
        Check(shutdown(peer.value, SHUT_WR) == 0);
        Check(client.Receive(0, 0).empty());
        CheckReceive(client.ReceiveWithStatus(0, 0), Status::NoOp);
        CheckReceive(client.ReceiveWithStatus(MSG_PEEK, 2), Status::Data, "po");
        Check(client.Receive(MSG_WAITALL) == "pong");
        CheckReceive(client.ReceiveWithStatus(), Status::Eof);
        Check(client.Receive().empty());
      }
      Check(Fds() == count);
      {
        Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
        Check(listener.value >= 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        Check(bind(listener.value, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0);
        socklen_t length = sizeof(address);
        Check(getsockname(listener.value, reinterpret_cast<sockaddr *>(&address), &length) == 0);
        Socket client;
        client.SetConnectTimeout(100);
        Socket moved(std::move(client));
        Check(moved.Connect("127.0.0.1", std::to_string(ntohs(address.sin_port)), false) != 0);
        Check(!moved.isValid());
        bool rejected = false;
        try { moved.SetConnectTimeout(-1); }
        catch (const std::invalid_argument &) { rejected = true; }
        Check(rejected);
      }
      Check(Fds() == count);
      {
        Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
        Check(listener.value >= 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        Check(bind(listener.value, reinterpret_cast<sockaddr *>(&address),
                   sizeof(address)) == 0);
        Check(listen(listener.value, 1) == 0);
        socklen_t length = sizeof(address);
        Check(getsockname(listener.value,
                          reinterpret_cast<sockaddr *>(&address),
                          &length) == 0);
        Socket client;
        client.SetIoTimeout(150);
        Socket moved(std::move(client));
        Check(!client.isValid());
        Check(moved.Connect("127.0.0.1",
                             std::to_string(ntohs(address.sin_port)), false) == 0);
        Fd peer{accept(listener.value, nullptr, nullptr)};
        Check(peer.value >= 0);
        auto receive_timeout = [](Socket &socket) {
          const auto start = std::chrono::steady_clock::now();
          Check(socket.Receive().empty());
          Check(errno == EAGAIN || errno == EWOULDBLOCK);
          return std::chrono::steady_clock::now() - start;
        };
        const auto before_connect = receive_timeout(moved);
        Check(before_connect >= std::chrono::milliseconds(75));
        Check(before_connect < std::chrono::seconds(2));
        Socket assigned;
        assigned = std::move(moved);
        Check(!moved.isValid());
        CheckReceive(moved.ReceiveWithStatus(), Status::Error);
        assigned.SetIoTimeout(75);
        CheckReceive(assigned.ReceiveWithStatus(MSG_DONTWAIT), Status::Retry);
        CheckReceive(assigned.ReceiveWithStatus(), Status::Timeout);
        const auto after_connect = receive_timeout(assigned);
        Check(send(peer.value, "ok", 2, 0) == 2);
        Check(shutdown(peer.value, SHUT_WR) == 0);
        CheckReceive(assigned.ReceiveWithStatus(MSG_WAITALL, 2), Status::Data, "ok");
        CheckReceive(assigned.ReceiveWithStatus(), Status::Eof);
        Check(after_connect >= std::chrono::milliseconds(35));
        Check(after_connect < std::chrono::seconds(2));
        bool rejected_negative = false;
        try {
          assigned.SetIoTimeout(-1);
        } catch (const std::invalid_argument &) {
          rejected_negative = true;
        }
        Check(rejected_negative);
      }
      Check(Fds() == count);
#ifdef TEST_WRAP_POLL
    } else if (group == "connect_interrupt") {
      CheckInterruptedConnect(false);
      CheckInterruptedConnect(true);
      CheckTlsHandshakeWait(false);
      CheckTlsHandshakeWait(true);
    } else if (group == "connect_timeout") {
      CheckPollTimeoutRounding();
      CheckTcpRestoreFallback();
      CheckConnectTimeout();
      CheckLateTcpCompletion(LateReturn::Poll);
      CheckLateTcpCompletion(LateReturn::InProgress);
      CheckLateTcpCompletion(LateReturn::Connected);
      CheckLateTcpCompletion(LateReturn::SocketError);
      Fd bound_socket{socket(AF_INET, SOCK_STREAM, 0)};
      Check(bound_socket.value >= 0);
      // Reserve the port without listening, so no other listener can take it.
      BindLoopback(bound_socket);
      CheckConnectFallback(bound_socket, 2000, ECONNREFUSED);
      CheckConnectExhaustion();
      CheckConnectDiagnosticFailure();
#endif
    } else if (group == "tls_timeout") {
      struct sigaction action{};
      action.sa_handler = MarkHandshakeSignal;
      struct sigaction old_action{};
      Check(sigaction(SIGUSR1, &action, &old_action) == 0);
      const pthread_t client_thread = pthread_self();
      const int count = Fds();
      Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
      Check(listener.value >= 0);
      sockaddr_in address{};
      address.sin_family = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      Check(bind(listener.value, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0);
      Check(listen(listener.value, 1) == 0);
      socklen_t length = sizeof(address);
      Check(getsockname(listener.value, reinterpret_cast<sockaddr *>(&address), &length) == 0);
      std::thread peer([&] {
        Fd accepted{accept(listener.value, nullptr, nullptr)};
        Check(accepted.value >= 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        Check(pthread_kill(client_thread, SIGUSR1) == 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(375));
      });
      Socket client;
      client.SetTlsHandshakeTimeout(100);
      Socket moved(std::move(client));
      const auto start = std::chrono::steady_clock::now();
      const int connected = moved.Connect("127.0.0.1", std::to_string(ntohs(address.sin_port)), true);
      const auto elapsed = std::chrono::steady_clock::now() - start;
      Check(connected != 0 && !moved.isValid());
      Check(elapsed >= std::chrono::milliseconds(75));
      Check(elapsed < std::chrono::milliseconds(1500));
      peer.join();
      Check(sigaction(SIGUSR1, &old_action, nullptr) == 0);
      Check(handshake_signals == 1);
      Check(Fds() == count + 1);
      Fd recovery_listener{socket(AF_INET, SOCK_STREAM, 0)};
      Check(recovery_listener.value >= 0);
      sockaddr_in recovery_address{};
      recovery_address.sin_family = AF_INET;
      recovery_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      Check(bind(recovery_listener.value,
                 reinterpret_cast<sockaddr *>(&recovery_address),
                 sizeof(recovery_address)) == 0);
      Check(listen(recovery_listener.value, 1) == 0);
      socklen_t recovery_length = sizeof(recovery_address);
      Check(getsockname(recovery_listener.value,
                        reinterpret_cast<sockaddr *>(&recovery_address),
                        &recovery_length) == 0);
      Check(moved.Connect("127.0.0.1",
                          std::to_string(ntohs(recovery_address.sin_port)), false) == 0);
      Fd recovery_peer{accept(recovery_listener.value, nullptr, nullptr)};
      Check(recovery_peer.value >= 0);
      Check(moved.Send("ok") == 2);
      char recovery_buffer[2];
      Check(recv(recovery_peer.value, recovery_buffer, sizeof(recovery_buffer),
                 MSG_WAITALL) == 2);
      Check(std::string(recovery_buffer, sizeof(recovery_buffer)) == "ok");
      Check(moved.isValid());
      // A timed-out handshake must also leave the Socket reusable for TLS.
      constexpr int handshake_ms = 1000;
      moved.SetTlsHandshakeTimeout(handshake_ms);
      Fd tls_listener{socket(AF_INET, SOCK_STREAM, 0)};
      Check(tls_listener.value >= 0);
      sockaddr_in tls_address{};
      tls_address.sin_family = AF_INET;
      tls_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      Check(bind(tls_listener.value, reinterpret_cast<sockaddr *>(&tls_address),
                 sizeof(tls_address)) == 0);
      Check(listen(tls_listener.value, 1) == 0);
      socklen_t tls_length = sizeof(tls_address);
      Check(getsockname(tls_listener.value,
                        reinterpret_cast<sockaddr *>(&tls_address), &tls_length) == 0);
      // Prepare the peer before starting the client's handshake deadline.
      std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(
          SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
      Check(context != nullptr);
      const std::string cert = std::string(TEST_SOURCE_DIR) + "/tests/server.crt";
      const std::string key = std::string(TEST_SOURCE_DIR) + "/tests/server.key";
      Check(SSL_CTX_use_certificate_file(context.get(), cert.c_str(), SSL_FILETYPE_PEM) == 1);
      Check(SSL_CTX_use_PrivateKey_file(context.get(), key.c_str(), SSL_FILETYPE_PEM) == 1);
      std::unique_ptr<SSL, decltype(&SSL_free)> connection(SSL_new(context.get()), SSL_free);
      Check(connection != nullptr);
#ifdef TEST_WRAP_POLL
      const int before_fallback = Fds();
      // Replace the live plaintext socket with a TLS attempt that finishes late.
      bool accepted_tls = false;
      std::thread late_peer([&] {
        Fd accepted{accept(tls_listener.value, nullptr, nullptr)};
        std::unique_ptr<SSL, decltype(&SSL_free)> session(SSL_new(context.get()), SSL_free);
        accepted_tls = accepted.value >= 0 && session &&
                       SSL_set_fd(session.get(), accepted.value) == 1 &&
                       SSL_accept(session.get()) == 1;
      });
      ConnectPoll late{.timeout_limit_ms = handshake_ms, .events = POLLIN,
                       .delay = LateReturn::TlsHandshake};
      connect_poll = &late;
      const int late_result =
          moved.Connect("127.0.0.1", std::to_string(ntohs(tls_address.sin_port)), true);
      connect_poll = nullptr;
      late_peer.join();
      Check(accepted_tls && late.fd >= 0);
      if (late_result != -1 || moved.isValid())
        throw std::runtime_error("TLS accepted a successful handshake after its deadline");
      Check(fcntl(late.fd, F_GETFD) == -1 && errno == EBADF);
      Check(Fds() == before_fallback - 1);

      const std::string ca = std::string(TEST_SOURCE_DIR) + "/tests/ca.crt";
      CheckVerifiedFallback(moved, tls_listener, context.get(), ca, handshake_ms);
      Check(Fds() == before_fallback - 1);
      // Retry on the same Socket with the identity in the peer certificate.
      moved.SetTlsPeerVerification("localhost", ca);
      CheckTlsRestoreFailure(moved, tls_listener, context.get());
      Check(Fds() == before_fallback - 1);
#endif
      std::thread tls_peer([&] {
        Fd accepted{accept(tls_listener.value, nullptr, nullptr)};
        Check(accepted.value >= 0);
        Check(SSL_set_fd(connection.get(), accepted.value) == 1);
        Check(SSL_accept(connection.get()) == 1);
        char request[2];
        Check(SSL_read(connection.get(), request, sizeof(request)) == 2);
        Check(std::string(request, sizeof(request)) == "ok");
      });
#ifdef TEST_WRAP_POLL
      // Reuse the first listener without accepting again. TCP connects, but
      // only the second address can complete a TLS handshake.
      addrinfo addresses[2]{LoopbackAddrInfo(address), LoopbackAddrInfo(tls_address)};
      addresses[0].ai_next = &addresses[1];
      ConnectPoll wait{.timeout_limit_ms = handshake_ms, .events = POLLIN};
      TlsReleases releases;
      loopback_addresses = addresses;
      connect_poll = &wait;
      tls_releases = &releases;
      TlsRestoreProbe retry{false};
      tls_restore = &retry;
      const auto fallback_start = std::chrono::steady_clock::now();
#endif
      Check(moved.Connect("127.0.0.1", std::to_string(ntohs(tls_address.sin_port)), true) == 0);
      Check(moved.Send("ok") == 2);
      tls_peer.join();
      Check(moved.isValid());
#ifdef TEST_WRAP_POLL
      tls_releases = nullptr;
      connect_poll = nullptr;
      tls_restore = nullptr;
      Check(std::exchange(loopback_addresses, nullptr) == nullptr);
      const int flags = fcntl(retry.connected_fd, F_GETFL);
      if (flags == -1 || (flags & O_NONBLOCK))
        throw std::runtime_error("TLS retry must restore blocking mode");
      releases.check_fallback(1); // The second session is still live.
      if (!wait.within_timeout_limit || wait.expired_waits != 1 ||
          std::chrono::steady_clock::now() - fallback_start <
              std::chrono::milliseconds(handshake_ms - 5))
        throw std::runtime_error("expected one TLS read deadline before address fallback");
      Check(Fds() == before_fallback); // The same Socket recovered with a live TLS session.
#endif
      bool rejected = false;
      try { client.SetTlsHandshakeTimeout(-1); }
      catch (const std::invalid_argument &) { rejected = true; }
      Check(rejected);
    } else if (group == "tls_failure") {
      const int count = Fds();
      Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
      Check(listener.value >= 0);
      sockaddr_in address{};
      address.sin_family = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      Check(bind(listener.value, reinterpret_cast<sockaddr *>(&address),
                 sizeof(address)) == 0);
      Check(listen(listener.value, 1) == 0);
      socklen_t length = sizeof(address);
      Check(getsockname(listener.value, reinterpret_cast<sockaddr *>(&address),
                        &length) == 0);
      std::thread peer([&] {
        Fd accepted{accept(listener.value, nullptr, nullptr)};
        if (accepted.value >= 0)
          send(accepted.value, "not TLS", 7, 0);
      });
      Socket client;
      client.SetIoTimeout(1000);
      const int result = client.Connect("127.0.0.1",
                                        std::to_string(ntohs(address.sin_port)), true);
      peer.join();
      Check(result != 0);
      Check(!client.isValid());
      Check(Fds() == count + 1); // listener is still open
    } else if (group == "tls_verify") {
      const int count = Fds();
      const std::string cert = std::string(TEST_SOURCE_DIR) + "/tests/server.crt";
      const std::string key = std::string(TEST_SOURCE_DIR) + "/tests/server.key";
      const std::string ca = std::string(TEST_SOURCE_DIR) + "/tests/ca.crt";
      constexpr int moved_trusted_peer = 8;
      constexpr int moved_wrong_host = 9;
      for (int case_index = 0; case_index <= moved_wrong_host; ++case_index) {
        Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
        Check(listener.value >= 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        Check(bind(listener.value, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0);
        Check(listen(listener.value, 1) == 0);
        socklen_t length = sizeof(address);
        Check(getsockname(listener.value, reinterpret_cast<sockaddr *>(&address), &length) == 0);
        Socket client;
        client.SetIoTimeout(1000);
        if (case_index >= moved_trusted_peer) {
          const bool wrong_host = case_index == moved_wrong_host;
          // Give the destination a conflicting policy, then destroy the
          // moved-from source before attempting the handshake.
          client.SetTlsPeerVerification("localhost", wrong_host ? ca : cert);
          Socket source;
          source.SetIoTimeout(1000);
          source.SetTlsPeerVerification(wrong_host ? "wrong.example" : "localhost", ca);
          client = std::move(source);
        } else if (case_index == 6 || case_index == 7) {
          client.SetTlsPeerVerification("127.0.0.1", case_index == 6 ?
              std::string(TEST_SOURCE_DIR) + "/tests/ip-server.crt" : ca);
        } else if (case_index >= 4) {
          Check(setenv("SSL_CERT_FILE", case_index == 4 ? ca.c_str() :
                       (ca + ".missing").c_str(), 1) == 0);
          Check(setenv("SSL_CERT_DIR", (ca + ".missing").c_str(), 1) == 0);
          client.SetTlsPeerVerification("localhost");
        } else {
          client.SetTlsPeerVerification(case_index == 1 ? "wrong.example" : "localhost",
                                        case_index == 2 ? ca + ".missing" :
                                        case_index == 3 ? cert : ca);
        }
#ifdef TEST_WRAP_POLL
        // Reuse the same verification policy for the trusted and wrong-host retries.
        if (case_index == 0 || case_index == 1) {
          for (auto fault : {TlsFault::Allocate, TlsFault::Store, TlsFault::LoadCa,
                             TlsFault::Host, TlsFault::Attach, TlsFault::ThrowAfterAttach})
            CheckTlsSetupFailure(client, listener, fault);
        }
#endif
        std::thread peer([&] {
          Fd accepted{accept(listener.value, nullptr, nullptr)};
          SSL_CTX *context = SSL_CTX_new(TLS_server_method());
          const std::string server_cert = case_index == 6 ?
              std::string(TEST_SOURCE_DIR) + "/tests/ip-server.crt" : cert;
          const std::string server_key = case_index == 6 ?
              std::string(TEST_SOURCE_DIR) + "/tests/ip-server.key" : key;
          SSL_CTX_use_certificate_file(context, server_cert.c_str(), SSL_FILETYPE_PEM);
          SSL_CTX_use_PrivateKey_file(context, server_key.c_str(), SSL_FILETYPE_PEM);
          SSL *connection = SSL_new(context);
          SSL_set_fd(connection, accepted.value);
          SSL_accept(connection);
          SSL_free(connection);
          SSL_CTX_free(context);
        });
        const int connected = client.Connect("127.0.0.1", std::to_string(ntohs(address.sin_port)), true);
        peer.join();
        Check((connected == 0) == (case_index == 0 || case_index == 4 ||
                                  case_index == 6 || case_index == moved_trusted_peer));
        if (connected != 0) Check(!client.isValid());
      }
      Check(unsetenv("SSL_CERT_FILE") == 0);
      Check(unsetenv("SSL_CERT_DIR") == 0);
      Check(Fds() == count);
    } else if (group == "tls_io") {
      const int count = Fds();
      Fd listener{socket(AF_INET, SOCK_STREAM, 0)};
      Check(listener.value >= 0);
      sockaddr_in address{};
      address.sin_family = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      Check(bind(listener.value, reinterpret_cast<sockaddr *>(&address),
                 sizeof(address)) == 0);
      Check(listen(listener.value, 1) == 0);
      socklen_t length = sizeof(address);
      Check(getsockname(listener.value, reinterpret_cast<sockaddr *>(&address),
                        &length) == 0);
      const std::string service = std::to_string(ntohs(address.sin_port));
      const std::string reply("p\0ng", 4);
      std::thread peer([&] {
        std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(
            SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
        Check(context != nullptr);
        const std::string cert = std::string(TEST_SOURCE_DIR) + "/tests/server.crt";
        const std::string key = std::string(TEST_SOURCE_DIR) + "/tests/server.key";
        Check(SSL_CTX_use_certificate_file(context.get(), cert.c_str(), SSL_FILETYPE_PEM) == 1);
        Check(SSL_CTX_use_PrivateKey_file(context.get(), key.c_str(), SSL_FILETYPE_PEM) == 1);
        auto accept_tls = [&](const Fd &accepted) {
          Check(accepted.value >= 0);
          std::unique_ptr<SSL, decltype(&SSL_free)> session(
              SSL_new(context.get()), SSL_free);
          Check(session != nullptr);
          Check(SSL_set_fd(session.get(), accepted.value) == 1);
          Check(SSL_accept(session.get()) == 1);
          return session;
        };

        {
          // Break the transport without sending a TLS close_notify.
          Fd truncated_fd{accept(listener.value, nullptr, nullptr)};
          auto truncated = accept_tls(truncated_fd);
          Check(shutdown(truncated_fd.value, SHUT_WR) == 0);
        }

        Fd accepted{accept(listener.value, nullptr, nullptr)};
        auto connection = accept_tls(accepted);
        char request[4];
        Check(SSL_read(connection.get(), request, sizeof(request)) == 4);
        Check(std::string(request, sizeof(request)) == "ping");
        Check(SSL_write(connection.get(), reply.data(), reply.size()) == 4);

        Fd replaced_fd{accept(listener.value, nullptr, nullptr)};
        auto replaced = accept_tls(replaced_fd);
        Check(SSL_read(replaced.get(), request, sizeof(request)) == 4);
        Check(std::string(request, sizeof(request)) == "old?");
        Check(SSL_write(replaced.get(), "yes!", 4) == 4);

        Check(SSL_read(connection.get(), request, sizeof(request)) == 4);
        Check(std::string(request, sizeof(request)) == "next");
        Check(SSL_write(connection.get(), "done", 4) == 4);

        const timeval timeout{2, 0};
        Check(setsockopt(accepted.value, SOL_SOCKET, SO_RCVTIMEO,
                         &timeout, sizeof(timeout)) == 0);
        Check(recv(accepted.value, request, sizeof(request), 0) == 0);

        Fd reconnected_fd{accept(listener.value, nullptr, nullptr)};
        auto reconnected = accept_tls(reconnected_fd);
        Check(SSL_read(reconnected.get(), request, sizeof(request)) == 4);
        Check(std::string(request, sizeof(request)) == "new?");
        Check(SSL_write(reconnected.get(), "yes!", 4) == 4);
        // Send close_notify and leave TCP open until the client replaces its session.
        Check(SSL_shutdown(reconnected.get()) == 0);

        Check(setsockopt(reconnected_fd.value, SOL_SOCKET, SO_RCVTIMEO,
                         &timeout, sizeof(timeout)) == 0);
        Check(recv(reconnected_fd.value, request, sizeof(request), 0) == 0);

        {
          Fd rejected_fd{accept(listener.value, nullptr, nullptr)};
          Check(rejected_fd.value >= 0);
          Check(send(rejected_fd.value, "not TLS", 7, 0) == 7);
        }

        Fd recovered_fd{accept(listener.value, nullptr, nullptr)};
        auto recovered = accept_tls(recovered_fd);
        Check(SSL_read(recovered.get(), request, sizeof(request)) == 4);
        Check(std::string(request, sizeof(request)) == "back");
        Check(SSL_write(recovered.get(), "safe", 4) == 4);

        Check(setsockopt(recovered_fd.value, SOL_SOCKET, SO_RCVTIMEO,
                         &timeout, sizeof(timeout)) == 0);
        Check(recv(recovered_fd.value, request, sizeof(request), 0) == 0);

        {
          Fd stalled_fd{accept(listener.value, nullptr, nullptr)};
          Check(stalled_fd.value >= 0);
          const timeval stall_guard{4, 0};
          Check(setsockopt(stalled_fd.value, SOL_SOCKET, SO_RCVTIMEO,
                           &stall_guard, sizeof(stall_guard)) == 0);
          // Consume the ClientHello without replying, then wait for the client to close.
          char hello[4096];
          auto received = recv(stalled_fd.value, hello, sizeof(hello), 0);
          Check(received > 0);
          do {
            received = recv(stalled_fd.value, hello, sizeof(hello), 0);
          } while (received > 0);
          Check(received == 0);
        }

        Fd resumed_fd{accept(listener.value, nullptr, nullptr)};
        auto resumed = accept_tls(resumed_fd);
        Check(SSL_read(resumed.get(), request, sizeof(request)) == 4);
        Check(std::string(request, sizeof(request)) == "live");
        Check(SSL_write(resumed.get(), "here!", 5) == 5);
        Check(setsockopt(resumed_fd.value, SOL_SOCKET, SO_RCVTIMEO,
                         &timeout, sizeof(timeout)) == 0);
        Check(recv(resumed_fd.value, request, sizeof(request), 0) == 0);
      });
#ifdef TEST_WRAP_POLL
      TlsReleases releases;
      tls_releases = &releases;
#endif
      {
        Socket truncated;
        truncated.SetIoTimeout(1000);
        Check(truncated.Connect("127.0.0.1", service, true) == 0);
        CheckReceive(truncated.ReceiveWithStatus(), Status::Error);
      }
#ifdef TEST_WRAP_POLL
      const int after_destruction = releases.count;
#endif
      Socket client;
      {
        Socket source;
        source.SetIoTimeout(1000);
        Check(source.Connect("127.0.0.1", service, true) == 0);
        // The server waits for ping, so a quiet connection cannot race the reply.
        source.SetIoTimeout(100);
        CheckReceive(source.ReceiveWithStatus(0, 2), Status::Timeout);
        CheckReceive(source.ReceiveWithStatus(MSG_PEEK, 2), Status::Timeout);
        source.SetIoTimeout(1000);
        Check(source.Send("ping") == 4);
        // Buffer a prefix with an embedded NUL before transferring the session.
        CheckReceive(source.ReceiveWithStatus(0, 0), Status::NoOp);
        CheckReceive(source.ReceiveWithStatus(MSG_PEEK, 2), Status::Data, reply.substr(0, 2));
        Socket moved(std::move(source));
        Check(!source.isValid() && moved.isValid());
        Check(moved.Receive(MSG_PEEK, 4) == reply);
        CheckReceive(moved.ReceiveWithStatus(0, 4), Status::Data, reply);

        client.SetIoTimeout(1000);
        Check(client.Connect("127.0.0.1", service, true) == 0);
        Check(client.Send("old?") == 4);
        Check(client.Receive(0, 4) == "yes!");

        // Both peer descriptors stay open until after this count.
        const int before_assignment = Fds();
        client = std::move(moved);
        Check(!moved.isValid() && client.isValid());
        Check(Fds() == before_assignment - 1);
      }
#ifdef TEST_WRAP_POLL
      const int after_assignment = releases.count;
#endif
      // Self-move must retain both the socket descriptor and its live TLS session.
      const int before_self_move = Fds();
      Socket &same = client;
      Socket &assigned = (client = std::move(same));
      Check(&assigned == &client);
      Check(client.isValid() && Fds() == before_self_move);
#ifdef TEST_WRAP_POLL
      const int after_self_move = releases.count;
#endif
      Check(client.Send("next") == 4);
      Check(client.Receive(0, 4) == "done");
      auto rejects_flags = [](auto action) {
        try {
          action();
        } catch (const std::invalid_argument &) {
          return true;
        }
        return false;
      };
      Check(rejects_flags([&] { client.Send("x", MSG_DONTWAIT); }));
      Check(rejects_flags([&] { client.Receive(MSG_WAITALL); }));

      // Replace the live TLS session and exchange data over the new handshake.
      // Disable the I/O timeout so an empty result cannot come from a read timeout.
      client.SetIoTimeout(0);
      Check(client.Connect("127.0.0.1", service, true) == 0);
#ifdef TEST_WRAP_POLL
      tls_releases = nullptr;
#endif
      Check(client.Send("new?") == 4);
      Check(client.Receive(0, 3) == "yes");
      Check(client.Receive(MSG_PEEK, 4) == "!");
      Check(client.Receive(0, 4) == "!");
      CheckReceive(client.ReceiveWithStatus(MSG_PEEK, 4), Status::Eof);
      CheckReceive(client.ReceiveWithStatus(0, 4), Status::Eof);
      Check(client.Receive(MSG_PEEK, 4).empty());
      Check(client.Receive(0, 4).empty());
      Check(client.isValid());
      client.SetIoTimeout(1000);

      // A failed replacement handshake retires the previous session too.
      Check(client.Connect("127.0.0.1", service, true) == -1);
      Check(!client.isValid());
      Check(client.Connect("127.0.0.1", service, true) == 0);
      Check(client.Send("back") == 4);
      Check(client.Receive(0, 4) == "safe");

      // Only the handshake deadline can end this stalled replacement.
      client.SetIoTimeout(0);
      client.SetTlsHandshakeTimeout(250);
      const auto replacement_start = std::chrono::steady_clock::now();
      Check(client.Connect("127.0.0.1", service, true) == -1);
      Check(std::chrono::steady_clock::now() - replacement_start >=
            std::chrono::milliseconds(200));
      Check(!client.isValid());
      client.SetTlsHandshakeTimeout(0);
      client.SetIoTimeout(1000);
      Check(client.Connect("127.0.0.1", service, true) == 0);
      Check(client.Send("live") == 4);
      Check(client.Receive(MSG_PEEK, 5) == "here!");
      // Leave the final byte buffered when replacing the TLS connection.
      Check(client.Receive(0, 4) == "here");

      // Reconnect the same live TLS client in plaintext mode.
      Check(client.Connect("127.0.0.1", service, false) == 0);
      peer.join();
#ifdef TEST_WRAP_POLL
      if (!releases.all_open || after_destruction != 1 || after_assignment != 2 ||
          after_self_move != 2 || releases.count != 3)
        throw std::runtime_error("expected one TLS release before close per retired connection");
#endif
      Check(Fds() == count + 2);
      Fd plain_peer{accept(listener.value, nullptr, nullptr)};
      Check(plain_peer.value >= 0);
      const timeval timeout{2, 0};
      Check(setsockopt(plain_peer.value, SOL_SOCKET, SO_RCVTIMEO,
                       &timeout, sizeof(timeout)) == 0);
      Check(client.Send("raw!") == 4);
      char plaintext[4];
      Check(recv(plain_peer.value, plaintext, sizeof(plaintext), MSG_WAITALL) == 4);
      Check(std::string(plaintext, sizeof(plaintext)) == "raw!");
      Check(send(plain_peer.value, "clear", 5, 0) == 5);
      Check(shutdown(plain_peer.value, SHUT_WR) == 0);
      Check(client.Receive(MSG_WAITALL, 5) == "clear");
    } else
      throw std::runtime_error("unknown group");
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    result = 1;
  }
  SSL_CTX_free(Socket::ssl_ctx);
  Socket::ssl_ctx = nullptr;
  return result;
}
