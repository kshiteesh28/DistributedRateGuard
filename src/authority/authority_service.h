#pragma once

#include "authority/authority_engine.h"
#include "platform/clock.h"
#include "rateguard/security/authorization_resolver.h"
#include "rateguard/security/peer_authenticator.h"
#include "proto/rateguard/v1/authority.grpc.pb.h"

#include <grpcpp/server_context.h>

#include <atomic>
#include <memory>
#include <variant>

namespace rateguard::authority {

enum class AuthorityServiceCreateError : std::uint8_t {
  InvalidConfiguration,
  PolicyBindingMismatch,
  AllocationFailure,
};

// Internal authenticated façade only. The engine, registry and clocks are
// borrowed/immutable and must outlive this service. It owns no quota state.
class AuthorityService final : public rateguard::v1::AuthorityService::Service {
 public:
  AuthorityService(const AuthorityService&) = delete;
  AuthorityService& operator=(const AuthorityService&) = delete;
  ~AuthorityService() override;

  [[nodiscard]] static std::variant<std::unique_ptr<AuthorityService>,
                                    AuthorityServiceCreateError> Create(
      std::shared_ptr<const security::CertificateRegistry> registry,
      security::ITrustedWallClock& trusted_wall_clock,
      platform::IClock& monotonic_clock,
      AuthorityEngine& engine) noexcept;

  grpc::Status StrictCheck(
      grpc::ServerContext* context,
      const rateguard::v1::CheckAdmissionRequest* request,
      rateguard::v1::AdmissionDecision* response) override;

  // Release C method is present in the frozen wire service. This Release A
  // façade never allocates credits; valid authenticated calls receive the
  // structured application UNAVAILABLE outcome.
  grpc::Status AcquireCredit(
      grpc::ServerContext* context,
      const rateguard::v1::AcquireCreditRequest* request,
      rateguard::v1::AcquireCreditResponse* response) override;

 private:
  AuthorityService(std::shared_ptr<const security::CertificateRegistry> registry,
                   security::PeerAuthenticator authenticator,
                   security::AuthorizationResolver resolver,
                   platform::IClock& monotonic_clock,
                   AuthorityEngine& engine) noexcept;

  std::shared_ptr<const security::CertificateRegistry> registry_;
  security::PeerAuthenticator authenticator_;
  security::AuthorizationResolver resolver_;
  platform::IClock& monotonic_clock_;
  AuthorityEngine& engine_;
  std::atomic<std::uint32_t> in_flight_{0};
};

}  // namespace rateguard::authority
