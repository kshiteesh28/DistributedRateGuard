#include "runtime/control_connect.h"
#include "runtime/diagnostic_code.h"

#include <atomic>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace std::chrono_literals;
void Need(bool condition, const char* message) {
  if (!condition) throw std::runtime_error(message);
}
struct Fd {
  int value;
  ~Fd() { if (value >= 0) ::close(value); }
};
struct Endpoint {
  std::string directory;
  std::string path;
  Endpoint() {
    char name[] = "/tmp/rg-connect-XXXXXX";
    const auto result = ::mkdtemp(name);
    Need(result != nullptr, "mkdtemp");
    directory = result;
    path = directory + "/control.sock";
  }
  ~Endpoint() { ::unlink(path.c_str()); ::rmdir(directory.c_str()); }
  void Bind(int fd) const {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
      throw std::runtime_error(std::string("bind: ") + std::strerror(errno));
  }
};
bool Readable(int fd, int milliseconds) {
  pollfd item{fd, POLLIN, 0};
  const int result = ::poll(&item, 1, milliseconds);
  Need(result >= 0, "poll");
  return result > 0;
}
void DelayedListener(bool bind_before_connect) {
  Endpoint endpoint;
  Fd listener{::socket(AF_UNIX, SOCK_STREAM, 0)};
  Need(listener.value >= 0, "listener_socket");
  if (bind_before_connect) endpoint.Bind(listener.value);
  std::exception_ptr server_error;
  bool silent_before_command = false;
  bool connected_again = false;
  std::string received;
  std::atomic_bool silence_probe_finished{false};
  std::jthread server([&] {
    try {
      std::this_thread::sleep_for(40ms);
      if (!bind_before_connect) endpoint.Bind(listener.value);
      Need(::listen(listener.value, 8) == 0, "listen");
      Need(Readable(listener.value, 2000), "accept_timeout");
      {
        Fd client{::accept(listener.value, nullptr, nullptr)};
        Need(client.value >= 0, "accept");
        silent_before_command = !Readable(client.value, 20);
        silence_probe_finished.store(true, std::memory_order_release);
        Need(Readable(client.value, 2000), "command_timeout");
        char bytes[128];
        const auto size = ::recv(client.value, bytes, sizeof(bytes), 0);
        Need(size > 0, "command_read");
        received.assign(bytes, static_cast<std::size_t>(size));
      }
      // A closed peer must never cause establishment to replay a command.
      connected_again = Readable(listener.value, 100);
    } catch (...) {
      server_error = std::current_exception();
    }
  });
  Fd connection{rateguard::runtime::ConnectControlSocket(endpoint.path, 1000ms)};
  if (connection.value < 0) {
    const int connect_error = errno;
    server.join();
    if (server_error) std::rethrow_exception(server_error);
    throw std::runtime_error(std::string("delayed_connect: ") + std::strerror(connect_error));
  }
  Need((::fcntl(connection.value, F_GETFL) & O_NONBLOCK) == 0, "blocking_restored");
  Need((::fcntl(connection.value, F_GETFD) & FD_CLOEXEC) != 0, "close_on_exec");
  const auto probe_deadline = std::chrono::steady_clock::now() + 2000ms;
  while (!silence_probe_finished.load(std::memory_order_acquire) &&
         std::chrono::steady_clock::now() < probe_deadline)
    std::this_thread::sleep_for(1ms);
  Need(silence_probe_finished.load(std::memory_order_acquire), "silence_probe_timeout");
  const std::string command = "{\"command\":\"PREPARE\"}\n";
  Need(::send(connection.value, command.data(), command.size(), 0) ==
           static_cast<ssize_t>(command.size()), "command_send");
  Need(Readable(connection.value, 2000), "peer_close_timeout");
  char reply;
  Need(::recv(connection.value, &reply, 1, 0) == 0, "peer_closed_without_reply");
  server.join();
  if (server_error) std::rethrow_exception(server_error);
  Need(silent_before_command, "connect_sent_no_command");
  Need(received == command && !connected_again, "command_not_replayed");
}
void AbsenceIsBounded() {
  Endpoint endpoint;
  const auto start = std::chrono::steady_clock::now();
  Fd connection{rateguard::runtime::ConnectControlSocket(endpoint.path, 60ms)};
  const int error = errno;
  const auto elapsed = std::chrono::steady_clock::now() - start;
  Need(connection.value < 0 && error == ETIMEDOUT, "absence_timeout");
  Need(elapsed >= 40ms && elapsed < 1000ms, "bounded_absence");
}
void InvalidPathsFail() {
  for (const auto& path : {std::string{}, std::string("relative.sock"),
       std::string("/nul\0suffix", 11), std::string(200, '/')}) {
    Fd connection{rateguard::runtime::ConnectControlSocket(path, 60ms)};
    Need(connection.value < 0 && errno == EINVAL, "invalid_path");
  }
  // ENOTDIR is permanent; it must not consume the startup retry budget.
  const auto start = std::chrono::steady_clock::now();
  Fd connection{rateguard::runtime::ConnectControlSocket("/dev/null/control.sock", 1000ms)};
  Need(connection.value < 0 && errno == ENOTDIR, "permanent_connect_error");
  Need(std::chrono::steady_clock::now() - start < 500ms, "permanent_error_not_retried");
}
}  // namespace

int main() {
  try {
    Need(rateguard::runtime::DiagnosticCode("witness_journal") == "witness_journal", "fixed_diagnostic");
    for(const auto& text : {"-----BEGIN PRIVATE KEY-----", "[json.exception.parse_error] credential", "/private/key.pem", "secret-token"})
      Need(rateguard::runtime::DiagnosticCode(text) == "runtime_exception", "private_diagnostic_redacted");
    DelayedListener(false);
    DelayedListener(true);
    AbsenceIsBounded();
    InvalidPathsFail();
    std::cout << "control connect tests passed\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "control connect test: " << error.what() << '\n';
    return 1;
  }
}
