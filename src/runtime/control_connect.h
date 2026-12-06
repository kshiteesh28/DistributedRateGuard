#pragma once

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <poll.h>
#include <string_view>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

namespace rateguard::runtime {

// Establishment alone may be retried. The returned socket is blocking, and this
// helper never sends a command: callers authenticate the peer before any send.
inline int ConnectControlSocket(
    std::string_view path,
    std::chrono::milliseconds startup_timeout = std::chrono::seconds(3)) {
  sockaddr_un address{};
  if (path.empty() || path.front() != '/' ||
      path.size() >= sizeof(address.sun_path) ||
      path.find('\0') != std::string_view::npos || startup_timeout.count() <= 0) {
    errno = EINVAL;
    return -1;
  }
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, path.data(), path.size());
  const auto deadline = std::chrono::steady_clock::now() + startup_timeout;
  for (;;) {
    if (std::chrono::steady_clock::now() >= deadline) {
      errno = ETIMEDOUT;
      return -1;
    }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    const auto fail = [fd](int error) {
      ::close(fd);
      errno = error;
      return -1;
    };
    const int flags = ::fcntl(fd, F_GETFL);
    if (flags < 0 || ::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return fail(errno);
    int error = 0;
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
      error = errno;
      // Some Unix platforms establish nonblocking local connections through
      // EINPROGRESS. Waiting for that one connection does not resend anything.
      if (error == EINPROGRESS) {
        const auto remaining = deadline - std::chrono::steady_clock::now();
        if (remaining <= std::chrono::steady_clock::duration::zero())
          return fail(ETIMEDOUT);
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>(remaining);
        pollfd pending{fd, POLLOUT, 0};
        const int ready = ::poll(&pending, 1, static_cast<int>(
            std::min<std::int64_t>(wait.count(), std::numeric_limits<int>::max())));
        if (ready <= 0) return fail(ready == 0 ? ETIMEDOUT : errno);
        socklen_t size = sizeof(error);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) != 0)
          return fail(errno);
      }
    }
    if (error == 0) {
      if (::fcntl(fd, F_SETFL, flags) < 0) return fail(errno);
      return fd;
    }
    ::close(fd);
    if (error != ENOENT && error != ECONNREFUSED) {
      errno = error;
      return -1;
    }
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      errno = ETIMEDOUT;
      return -1;
    }
    std::this_thread::sleep_until(std::min(deadline, now + std::chrono::milliseconds(10)));
  }
}

}  // namespace rateguard::runtime
