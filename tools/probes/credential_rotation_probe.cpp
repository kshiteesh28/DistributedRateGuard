// Owned-VM test client only. Does not modify production TLS or admission code.
#include "tools/probes/credential_rotation_contract.h"
#include "rateguard/security/tls_certificate_verifier.h"
#include "proto/rateguard/v1/admission.grpc.pb.h"
#include <grpcpp/grpcpp.h>
#include <grpcpp/security/tls_certificate_provider.h>
#include <grpcpp/security/tls_credentials_options.h>
#include <nlohmann/json.hpp>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <array>
#include <chrono>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <iostream>
#include <memory>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
namespace sec = rateguard::security;
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
void Need(bool value) { if (!value) throw std::runtime_error("probe_input_or_dependency"); }
struct Fd {
  int value{-1};
  explicit Fd(int fd):value(fd) { Need(fd >= 0); }
  ~Fd() { if (value >= 0) ::close(value); }
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
};
std::string Read(const std::string& path, bool secret = false) {
  Need(path.size() <= 4096 && !path.empty() && path.front() == '/');
  Fd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
  struct stat st{};
  Need(::fstat(fd.value, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == ::geteuid() &&
       st.st_size > 0 && st.st_size <= 65536 && (!secret || (st.st_mode & 077) == 0));
  std::string result(static_cast<std::size_t>(st.st_size), '\0');
  std::size_t offset = 0;
  while (offset < result.size()) {
    const auto count = ::read(fd.value, result.data() + offset, result.size() - offset);
    if (count < 0 && errno == EINTR) continue;
    Need(count > 0);
    offset += static_cast<std::size_t>(count);
  }
  char extra{};
  Need(::read(fd.value, &extra, 1) == 0);
  return result;
}
using Cert = std::unique_ptr<X509, decltype(&X509_free)>;
Cert Certificate(const std::string& pem) {
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
  Need(bio != nullptr);
  Cert result(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), X509_free);
  Need(result != nullptr);
  return result;
}
sec::Sha256Digest Hash(X509* cert) {
  sec::Sha256Digest result{};
  unsigned length = 0;
  Need(cert != nullptr && X509_digest(cert, EVP_sha256(), result.data(), &length) == 1 && length == result.size());
  return result;
}
std::string Hex(const sec::Sha256Digest& bytes) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string result;
  for (const auto byte : bytes) { result += digits[byte >> 4]; result += digits[byte & 15]; }
  return result;
}
std::uint64_t Now() {
  timespec value{};
  Need(::clock_gettime(CLOCK_MONOTONIC, &value) == 0 && value.tv_sec >= 0 && value.tv_nsec >= 0 &&
       value.tv_nsec < 1'000'000'000 && static_cast<std::uint64_t>(value.tv_sec) <= UINT64_MAX / 1'000'000'000);
  const auto seconds = static_cast<std::uint64_t>(value.tv_sec) * 1'000'000'000;
  Need(seconds <= UINT64_MAX - static_cast<std::uint64_t>(value.tv_nsec));
  return seconds + static_cast<std::uint64_t>(value.tv_nsec);
}
bool Uri(X509* cert, const std::string& expected) {
  auto* raw = static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
  std::unique_ptr<GENERAL_NAMES, decltype(&GENERAL_NAMES_free)> names(raw, GENERAL_NAMES_free);
  if (!names) return false;
  unsigned count = 0;
  bool exact = false;
  for (int i = 0; i < sk_GENERAL_NAME_num(names.get()); ++i) {
    const auto* name = sk_GENERAL_NAME_value(names.get(), i);
    if (name->type != GEN_URI) continue;
    ++count;
    const auto* value = name->d.uniformResourceIdentifier;
    const auto length = ASN1_STRING_length(value);
    exact = length >= 0 && static_cast<std::size_t>(length) == expected.size() &&
        std::string(reinterpret_cast<const char*>(ASN1_STRING_get0_data(value)), static_cast<std::size_t>(length)) == expected;
  }
  return count == 1 && exact;
}
std::string Unhex(const std::string& value, std::size_t length) {
  Need(value.size() == length * 2 && std::regex_match(value, std::regex("[0-9a-f]+")));
  std::string result(length, '\0');
  for (std::size_t i = 0; i < length; ++i) result[i] = static_cast<char>(std::stoul(value.substr(i*2, 2), nullptr, 16));
  return result;
}
struct Inputs {
  std::string target, uri, tenant, operation, epoch, policy, root, cert, key, old_root, old_cert, old_key;
  sec::Sha256Digest server_pin{};
  int port{};
};
Inputs Parse(const Json& j) {
  const std::vector<std::string> keys{"target", "expected_server_uri", "expected_server_certificate_file",
      "tenant_id", "operation_id", "epoch_id", "policy_digest", "root_certificate_file", "local_certificate_file",
      "private_key_file", "old_root_certificate_file", "old_certificate_file", "old_private_key_file"};
  Need(j.is_object() && j.size() == keys.size());
  for (const auto& key : keys) Need(j.contains(key) && j[key].is_string() && j[key].get<std::string>().size() <= 4096);
  Inputs x;
  x.target = j.at("target"); x.uri = j.at("expected_server_uri");
  Need(std::regex_match(x.target, std::regex("127[.]0[.]0[.]1:[1-9][0-9]{3,4}")));
  x.port = std::stoi(x.target.substr(10)); Need(x.port >= 1024 && x.port <= 65535);
  Need(std::regex_match(x.uri, std::regex("spiffe://rateguard[.]local/replica/[0-7]/[0-9a-f]{32}")));
  x.tenant = j.at("tenant_id"); x.operation = j.at("operation_id");
  for (const auto& selector : {x.tenant, x.operation}) Need(selector.size() <= 128 && std::regex_match(selector, std::regex("[A-Za-z0-9_.-]+")));
  x.epoch = Unhex(j.at("epoch_id"), 16); x.policy = Unhex(j.at("policy_digest"), 32);
  x.root = Read(j.at("root_certificate_file")); x.cert = Read(j.at("local_certificate_file"));
  x.key = Read(j.at("private_key_file"), true); x.old_root = Read(j.at("old_root_certificate_file"));
  x.old_cert = Read(j.at("old_certificate_file")); x.old_key = Read(j.at("old_private_key_file"), true);
  const auto server = Certificate(Read(j.at("expected_server_certificate_file")));
  Need(Uri(server.get(), x.uri)); x.server_pin = Hash(server.get());
  return x;
}
int Positive(const Inputs& x, unsigned char ordinal) {
  using grpc::experimental::IdentityKeyCertPair;
  auto provider = std::make_shared<grpc::experimental::StaticDataCertificateProvider>(x.root,
      std::vector<IdentityKeyCertPair>{{x.key, x.cert}});
  auto pins = std::make_shared<const sec::PeerRegistry>(std::vector<sec::RegisteredPeer>{{x.uri, sec::PeerRole::kReplica, x.server_pin}});
  grpc::experimental::TlsChannelCredentialsOptions options;
  options.set_certificate_provider(provider); options.watch_root_certs(); options.watch_identity_key_cert_pairs();
  options.set_verify_server_certs(true); options.set_check_call_host(false);
  options.set_certificate_verifier(grpc::experimental::ExternalCertificateVerifier::Create<sec::PinnedPeerVerifier>(
      pins, sec::ExpectedPeer{x.uri, x.server_pin, sec::PeerRole::kReplica}));
  grpc::ChannelArguments arguments; arguments.SetInt(GRPC_ARG_ENABLE_RETRIES, 0);
  auto channel = grpc::CreateCustomChannel(x.target, grpc::experimental::TlsCredentials(options), arguments);
  auto stub = rateguard::v1::AdmissionService::NewStub(channel);
  rateguard::v1::CheckAdmissionRequest request;
  request.set_tenant_id(x.tenant); request.set_operation_id(x.operation);
  std::array<unsigned char, 16> attempt{};
  Need(ordinal != 0 && RAND_bytes(attempt.data(), static_cast<int>(attempt.size())) == 1);
  // Distinct nonzero controls even if the random prefixes happen to coincide.
  attempt.back() = ordinal;
  request.set_attempt_id(std::string(reinterpret_cast<const char*>(attempt.data()), attempt.size()));
  request.set_epoch_id(x.epoch); request.set_policy_digest(x.policy);
  rateguard::v1::AdmissionDecision response;
  grpc::ClientContext context; context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(2));
  const auto status = stub->CheckAdmission(&context, request, &response);
  return static_cast<int>(status.error_code());
}
struct TlsObservation { int fatal_alert{}; bool certificate_sent{}; };
int NoPassword(char*, int, int, void*) { return 0; }
void Info(const SSL* ssl, int where, int value) {
  auto* observed = static_cast<TlsObservation*>(SSL_get_app_data(ssl));
  if (observed && (where & SSL_CB_READ_ALERT) && ((value >> 8) & 0xff) == SSL3_AL_FATAL)
    observed->fatal_alert = value & 0xff;
}
void Message(int write, int, int content, const void* bytes, std::size_t length, SSL*, void* argument) {
  auto* observed = static_cast<TlsObservation*>(argument);
  if (write && content == SSL3_RT_HANDSHAKE && length > 8 &&
      static_cast<const unsigned char*>(bytes)[0] == SSL3_MT_CERTIFICATE) observed->certificate_sent = true;
}
bool Wait(int fd, short events, Clock::time_point end) {
  while (Clock::now() < end) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(end - Clock::now()).count();
    pollfd item{fd, events, 0};
    const int result = ::poll(&item, 1, static_cast<int>(left > 0 ? left : 1));
    if (result < 0 && errno == EINTR) continue;
    return result > 0 && (item.revents & (events | POLLERR | POLLHUP));
  }
  return false;
}
bool Continue(SSL* ssl, int result, int fd, Clock::time_point end) {
  const int error = SSL_get_error(ssl, result);
  if (error == SSL_ERROR_WANT_READ) return Wait(fd, POLLIN, end);
  if (error == SSL_ERROR_WANT_WRITE) return Wait(fd, POLLOUT, end);
  return false;
}
void Negative(const Inputs& x, rateguard::probe::RotationEvidence& evidence) {
  const auto old_ca = Certificate(x.old_root), new_ca = Certificate(x.root), old_leaf = Certificate(x.old_cert);
  evidence.roots_differ = Hash(old_ca.get()) != Hash(new_ca.get());
  std::unique_ptr<BIO, decltype(&BIO_free)> key_bio(BIO_new_mem_buf(x.old_key.data(), static_cast<int>(x.old_key.size())), BIO_free);
  Need(key_bio != nullptr);
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(PEM_read_bio_PrivateKey(key_bio.get(), nullptr, NoPassword, nullptr), EVP_PKEY_free);
  evidence.old_key_matches = key && X509_check_private_key(old_leaf.get(), key.get()) == 1;
  std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> store(X509_STORE_new(), X509_STORE_free);
  std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> verify(X509_STORE_CTX_new(), X509_STORE_CTX_free);
  Need(store && verify && X509_STORE_add_cert(store.get(), old_ca.get()) == 1 &&
       X509_STORE_CTX_init(verify.get(), store.get(), old_leaf.get(), nullptr) == 1 &&
       X509_STORE_CTX_set_purpose(verify.get(), X509_PURPOSE_SSL_CLIENT) == 1);
  evidence.old_chain_valid = X509_verify_cert(verify.get()) == 1;
  Need(evidence.old_chain_valid && evidence.old_key_matches && evidence.roots_differ);
  std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
  Need(context != nullptr && SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION) == 1 &&
       SSL_CTX_use_certificate(context.get(), old_leaf.get()) == 1 && SSL_CTX_use_PrivateKey(context.get(), key.get()) == 1 &&
       X509_STORE_add_cert(SSL_CTX_get_cert_store(context.get()), new_ca.get()) == 1);
  SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER, nullptr);
  SSL_CTX_set_info_callback(context.get(), Info);
  Fd socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
  sockaddr_in address{}; address.sin_family = AF_INET; address.sin_port = htons(static_cast<std::uint16_t>(x.port));
  Need(::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) == 1);
  const auto end = Clock::now() + std::chrono::seconds(3);
  const int connected = ::connect(socket.value, reinterpret_cast<sockaddr*>(&address), sizeof(address));
  if (connected < 0) { Need(errno == EINPROGRESS && Wait(socket.value, POLLOUT, end)); }
  int error = 0; socklen_t size = sizeof(error);
  Need(::getsockopt(socket.value, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0);
  std::unique_ptr<SSL, decltype(&SSL_free)> ssl(SSL_new(context.get()), SSL_free);
  Need(ssl != nullptr && SSL_set_fd(ssl.get(), socket.value) == 1);
  TlsObservation observed;
  SSL_set_app_data(ssl.get(), &observed); SSL_set_msg_callback(ssl.get(), Message); SSL_set_msg_callback_arg(ssl.get(), &observed);
  const unsigned char alpn[]{2, 'h', '2'}; Need(SSL_set_alpn_protos(ssl.get(), alpn, sizeof(alpn)) == 0);
  int result;
  do { result = SSL_connect(ssl.get()); } while (result != 1 && Continue(ssl.get(), result, socket.value, end));
  if (result == 1) {
    const std::string preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    do { result = SSL_write(ssl.get(), preface.data(), static_cast<int>(preface.size())); }
    while (result <= 0 && Continue(ssl.get(), result, socket.value, end));
    std::array<char, 1024> data{};
    while (Clock::now() < end && !observed.fatal_alert) {
      result = SSL_read(ssl.get(), data.data(), static_cast<int>(data.size()));
      if (result > 0) continue;
      if (!Continue(ssl.get(), result, socket.value, end)) break;
    }
  }
  Cert peer(SSL_get1_peer_certificate(ssl.get()), X509_free);
  evidence.negative_server_chain = peer && SSL_get_verify_result(ssl.get()) == X509_V_OK;
  evidence.negative_server_pin = peer && Hash(peer.get()) == x.server_pin && Uri(peer.get(), x.uri);
  const unsigned char* selected = nullptr; unsigned selected_size = 0;
  SSL_get0_alpn_selected(ssl.get(), &selected, &selected_size);
  evidence.negative_h2 = selected_size == 2 && selected != nullptr && selected[0] == 'h' && selected[1] == '2';
  evidence.fatal_alert = observed.fatal_alert; evidence.old_certificate_sent = observed.certificate_sent;
}
}  // namespace
int main(int argc, char** argv) {
  try {
    Need(argc == 3 && std::string(argv[1]) == "--config" && ::geteuid() != 0);
    std::signal(SIGPIPE, SIG_IGN);
    std::set<std::string> seen;
    const auto x = Parse(Json::parse(Read(argv[2], true), [&seen](int, Json::parse_event_t event, Json& value) {
      if (event == Json::parse_event_t::key) Need(seen.insert(value.get<std::string>()).second);
      return true;
    }));
    const auto started = Now();
    rateguard::probe::RotationEvidence e;
    e.positive_before = Positive(x, 1);
    Need(e.positive_before == 3);
    Negative(x, e);
    e.positive_after = Positive(x, 2);
    const bool accepted = rateguard::probe::RotationAccepted(e);
    std::cout << Json{{"schema_version",1},{"scope","owned_epoch_trust_rotation"},{"verdict",accepted?"PASS":"UNKNOWN"},
        {"positive_before_code",e.positive_before},{"positive_after_code",e.positive_after},{"fatal_certificate_alert",e.fatal_alert},
        {"old_chain_valid",e.old_chain_valid},{"old_key_matches",e.old_key_matches},{"roots_differ",e.roots_differ},
        {"negative_server_chain",e.negative_server_chain},{"negative_server_pin_uri",e.negative_server_pin},
        {"old_certificate_sent",e.old_certificate_sent},{"negative_h2",e.negative_h2},
        {"new_root_sha256",Hex(Hash(Certificate(x.root).get()))},
        {"old_root_sha256",Hex(Hash(Certificate(x.old_root).get()))},
        {"server_leaf_sha256",Hex(x.server_pin)},{"server_uri",x.uri},
        {"started_ns",started},{"finished_ns",Now()}}.dump() << '\n';
    return accepted ? 0 : 1;
  } catch (...) {
    std::cout << "{\"schema_version\":1,\"scope\":\"owned_epoch_trust_rotation\",\"verdict\":\"UNKNOWN\",\"reason\":\"probe_input_or_dependency\"}\n";
    return 1;
  }
}
