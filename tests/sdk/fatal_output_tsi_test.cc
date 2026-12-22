// Test-only fault injection around the actual patched TSI implementation.
// No injected functions enter the installed SDK or production binary.
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
static int injected_handshake_calls = 0;
static int InjectedHandshake(SSL*) { ++injected_handshake_calls; return -1; }
static int InjectedError(const SSL*, int) { return SSL_ERROR_SSL; }
#define SSL_do_handshake InjectedHandshake
#define SSL_get_error InjectedError
#include "src/core/tsi/ssl_transport_security.cc"
#undef SSL_get_error
#undef SSL_do_handshake

namespace {
int failures = 0;
void Check(bool ok, const char* message) {
  if (!ok) { ++failures; std::cerr << "FAIL " << message << '\n'; }
}
void Case(std::size_t pending) {
  SSL_CTX* context = SSL_CTX_new(TLS_method());
  Check(context != nullptr, "SSL context");
  if (!context) return;
  tsi_ssl_handshaker impl{};
  impl.ssl = SSL_new(context);
  BIO* ssl_io = nullptr;
  Check(BIO_new_bio_pair(&ssl_io, 131072, &impl.network_io, 131072) == 1,
        "paired BIO fixture");
  SSL_set_bio(impl.ssl, ssl_io, ssl_io);
  impl.result = TSI_HANDSHAKE_IN_PROGRESS;
  impl.outgoing_bytes_buffer_size = 256;
  impl.outgoing_bytes_buffer = static_cast<unsigned char*>(gpr_malloc(256));
  Check(impl.ssl && impl.network_io, "fault fixture allocation");
  if (!impl.ssl || !impl.network_io) std::abort();
  SSL_set_connect_state(impl.ssl);
  std::string bytes(pending, 'a');
  if (pending) Check(BIO_write(SSL_get_wbio(impl.ssl), bytes.data(), static_cast<int>(pending)) == static_cast<int>(pending), "BIO seed");
  const unsigned char* output = reinterpret_cast<const unsigned char*>(1);
  std::size_t length = 123;
  auto* result = reinterpret_cast<tsi_handshaker_result*>(1);
  const unsigned char input = 0;
  std::string error;
  int before = injected_handshake_calls;
  const auto status = ssl_handshaker_next(&impl.base, &input, 1, &output, &length, &result, nullptr, nullptr, &error);
  Check(status == TSI_PROTOCOL_FAILURE && impl.result == TSI_PROTOCOL_FAILURE, "failure stays fatal");
  Check(result == nullptr, "failure never creates peer result");
  Check(injected_handshake_calls == before + 1, "one handshake attempt");
  if (pending <= 65536) {
    Check(length == pending, "bounded pending bytes preserved");
    if (length) Check(output && std::memcmp(output, bytes.data(), length) == 0, "exact existing bytes");
  } else {
    Check(output == nullptr && length == 0, "over cap never exported");
  }
  output = reinterpret_cast<const unsigned char*>(1); length = 123;
  result = reinterpret_cast<tsi_handshaker_result*>(1);
  before = injected_handshake_calls;
  Check(ssl_handshaker_next(&impl.base, &input, 1, &output, &length, &result, nullptr, nullptr, &error) == TSI_PROTOCOL_FAILURE,
        "repeated fatal call remains failed");
  Check(injected_handshake_calls == before && output == nullptr && length == 0 && result == nullptr,
        "repeated failure neither retries nor exports a result");
  Check(ssl_handshaker_do_handshake(&impl, &error) == TSI_PROTOCOL_FAILURE && injected_handshake_calls == before,
        "direct failed state cannot become TSI_OK");
  SSL_free(impl.ssl); BIO_free(impl.network_io);
  gpr_free(impl.outgoing_bytes_buffer); SSL_CTX_free(context);
}
}
int main() {
  Case(0); Case(1); Case(65535); Case(65536); Case(65537);
  if (failures) return 1;
  std::cout << "PASS fatal-output TSI boundaries and sticky failure\n";
}
