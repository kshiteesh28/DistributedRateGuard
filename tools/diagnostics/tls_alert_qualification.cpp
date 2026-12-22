// Diagnostic only: exact owned-VM probe, protocol and write scheduling controls.
#include <openssl/ssl.h>
#include <csignal>
static int fixture_version = 0;
static bool fixture_read_first = false;
static bool fixture_fixed_bounds = false;
static unsigned fixture_minimum_calls = 0;
static int fixture_completed_version = 0;
static void (*fixture_delegate_info)(const SSL*, int, int) = nullptr;
static int FixtureMinimum(SSL_CTX* context, int minimum) {
  const int effective = fixture_version != 0 ? fixture_version : minimum;
  const int result = SSL_CTX_set_min_proto_version(context, effective);
  ++fixture_minimum_calls;
  fixture_fixed_bounds = result == 1 &&
      SSL_CTX_get_min_proto_version(context) == fixture_version &&
      SSL_CTX_get_max_proto_version(context) == fixture_version;
  return result;
}
static void FixtureInfo(const SSL* ssl, int where, int value) {
  // Pure negotiated-version query only after client handshake completion;
  // no SSL I/O or error-queue operation changes SSL_get_error ordering.
  if ((where & SSL_CB_HANDSHAKE_DONE) != 0)
    fixture_completed_version = SSL_version(ssl);
  if (fixture_delegate_info) fixture_delegate_info(ssl, where, value);
}
static void FixtureSetInfo(SSL_CTX* context, void (*callback)(const SSL*, int, int)) {
  fixture_delegate_info = callback;
  SSL_CTX_set_info_callback(context, FixtureInfo);
}
static SSL_CTX* FixtureContext(const SSL_METHOD* method) {
  auto* context = SSL_CTX_new(method);
  if (context && fixture_version != 0 &&
      (SSL_CTX_set_min_proto_version(context, fixture_version) != 1 ||
       SSL_CTX_set_max_proto_version(context, fixture_version) != 1)) {
    SSL_CTX_free(context); return nullptr;
  }
  return context;
}
static int FixtureWrite(SSL* ssl, const void* bytes, int size) {
  // Read-first diagnostic deliberately sends no application preface. It never
  // changes the original probe or supplies certificate-rejection evidence.
  return fixture_read_first ? size : SSL_write(ssl, bytes, size);
}
// The production probe explicitly sets TLS1.2 minimum after SSL_CTX_new.
// Intercept that test-only setter as well, so a TLS1.3 case cannot downgrade.
#pragma push_macro("SSL_CTX_set_min_proto_version")
#undef SSL_CTX_set_min_proto_version
#define SSL_CTX_set_min_proto_version FixtureMinimum
#define SSL_CTX_set_info_callback FixtureSetInfo
#define SSL_CTX_new FixtureContext
#define SSL_write FixtureWrite
#define main owned_vm_probe_entry
#include "tools/probes/credential_rotation_probe.cpp"
#undef main
#undef SSL_write
#undef SSL_CTX_new
#pragma pop_macro("SSL_CTX_set_min_proto_version")
#undef SSL_CTX_set_info_callback
#include "ephemeral_pki.h"
#include <atomic>
namespace {
class FixtureService final : public rateguard::v1::AdmissionService::Service {
 public:
  std::atomic<unsigned> calls{0};
  grpc::Status CheckAdmission(grpc::ServerContext*, const rateguard::v1::CheckAdmissionRequest*,
                             rateguard::v1::AdmissionDecision*) override {
    ++calls; return {grpc::StatusCode::INVALID_ARGUMENT, "diagnostic control"};
  }
};
void CallbackControls() {
  std::unique_ptr<SSL_CTX,decltype(&SSL_CTX_free)> context(SSL_CTX_new(TLS_client_method()),SSL_CTX_free);
  Need(context != nullptr);
  std::unique_ptr<SSL,decltype(&SSL_free)> ssl(SSL_new(context.get()),SSL_free);
  Need(ssl != nullptr);
  TlsObservation observation;
  SSL_set_app_data(ssl.get(), &observation);
  Info(ssl.get(), SSL_CB_WRITE_ALERT, (SSL3_AL_FATAL << 8) | 48);
  Need(observation.fatal_alert == 0);
  Info(ssl.get(), SSL_CB_READ_ALERT, (SSL3_AL_WARNING << 8) | 48);
  Need(observation.fatal_alert == 0);
  Info(ssl.get(), SSL_CB_READ_ALERT, (SSL3_AL_FATAL << 8) | 48);
  Need(observation.fatal_alert == 48);
  observation.fatal_alert=0;
  Info(ssl.get(),0,(SSL3_AL_FATAL<<8)|48);
  Info(ssl.get(),SSL_CB_READ_ALERT,48);
  Need(observation.fatal_alert==0);
}
}
int main() {
  try {
    std::signal(SIGPIPE,SIG_IGN);
    CallbackControls();
    sec::test::EphemeralPki current, retired;
    const auto& server_identity=current.Issue(sec::PeerRole::kReplica,
        "spiffe://rateguard.local/replica/0/0102030405060708090a0b0c0d0e0f10");
    const auto& client=current.Issue(sec::PeerRole::kAdapter,"spiffe://rateguard.local/adapter/probe");
    const auto& old=retired.Issue(sec::PeerRole::kAdapter,client.registered.uri);
    auto provider=std::make_shared<grpc::experimental::StaticDataCertificateProvider>(current.root_certificate_pem(),
      std::vector<grpc::experimental::IdentityKeyCertPair>{{server_identity.private_key_pem,server_identity.certificate_pem}});
    grpc::experimental::TlsServerCredentialsOptions options(provider);
    options.watch_root_certs(); options.watch_identity_key_cert_pairs();
    options.set_cert_request_type(GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_AND_VERIFY);
    options.set_certificate_verifier(grpc::experimental::ExternalCertificateVerifier::Create<sec::PinnedPeerVerifier>(
      std::make_shared<const sec::PeerRegistry>(std::vector<sec::RegisteredPeer>{client.registered})));
    FixtureService service;
    grpc::ServerBuilder builder; int port=0;
    builder.AddListeningPort("127.0.0.1:0",grpc::experimental::TlsServerCredentials(options),&port);
    builder.RegisterService(&service);
    auto server=builder.BuildAndStart(); Need(server != nullptr && port>0);
    Inputs x; x.target="127.0.0.1:"+std::to_string(port); x.port=port;
    x.uri=server_identity.registered.uri; x.server_pin=server_identity.registered.leaf_der_sha256;
    x.root=current.root_certificate_pem();x.cert=client.certificate_pem;x.key=client.private_key_pem;
    x.old_root=retired.root_certificate_pem();x.old_cert=old.certificate_pem;x.old_key=old.private_key_pem;
    x.tenant="probe";x.operation="unknown";x.epoch=std::string(16,'e');x.policy=std::string(32,'p');
    bool controls=true;
    for (const int version : {TLS1_3_VERSION,TLS1_2_VERSION}) {
      for (const bool read_first : {false,true}) {
        fixture_version=version;fixture_read_first=read_first;
        fixture_fixed_bounds=false;fixture_minimum_calls=0;fixture_completed_version=0;
        rateguard::probe::RotationEvidence evidence;
        evidence.positive_before=Positive(x,1);
        const auto before=service.calls.load();
        Negative(x,evidence);
        const auto after=service.calls.load();
        evidence.positive_after=Positive(x,2);
        const bool positive=evidence.positive_before==3 && evidence.positive_after==3;
        controls=controls && fixture_fixed_bounds && fixture_minimum_calls==1 &&
          (fixture_completed_version==0 || fixture_completed_version==version) && positive && before==after && evidence.old_chain_valid &&
          evidence.old_key_matches && evidence.roots_differ && evidence.negative_server_chain &&
          evidence.negative_server_pin && evidence.old_certificate_sent && evidence.negative_h2;
        std::cout<<Json{{"diagnostic_only",true},{"tls_version",version==TLS1_3_VERSION?"1.3":"1.2"},
          {"read_first",read_first},{"fixed_version_bounds",fixture_fixed_bounds},
          {"minimum_set_calls",fixture_minimum_calls},{"completed_handshake_version",fixture_completed_version},
          {"positive_before_code",evidence.positive_before},
          {"positive_after_code",evidence.positive_after},{"old_handler_calls",after-before},
          {"fatal_certificate_alert",evidence.fatal_alert},{"old_chain_valid",evidence.old_chain_valid},
          {"old_key_matches",evidence.old_key_matches},{"roots_differ",evidence.roots_differ},
          {"negative_server_chain",evidence.negative_server_chain},{"negative_server_pin_uri",evidence.negative_server_pin},
          {"old_certificate_sent",evidence.old_certificate_sent},{"negative_h2",evidence.negative_h2},
          {"original_acceptance",rateguard::probe::RotationAccepted(evidence)}}.dump()<<'\n';
      }
    }
    server->Shutdown();return controls?0:1;
  } catch (...) {std::cout<<"{\"diagnostic_only\":true,\"reason\":\"fixture_failed\"}\n";return 2;}
}
