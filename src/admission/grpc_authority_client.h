#pragma once

#include "admission/authority_client.h"
#include "rateguard/security/pinned_peer_rpc_client.h"

#include <memory>
#include <string>
#include <variant>

namespace rateguard::admission {

enum class AuthorityClientCreateFailure : std::uint8_t {
  InvalidRegistryBinding,
  InvalidReplicaIdentity,
  InvalidAuthorityIdentity,
  PinnedClientFailure,
  AllocationFailure,
};

class GrpcAuthorityClient final : public IAuthorityClient {
 public:
  GrpcAuthorityClient(const GrpcAuthorityClient&) = delete;
  GrpcAuthorityClient& operator=(const GrpcAuthorityClient&) = delete;
  GrpcAuthorityClient(GrpcAuthorityClient&&) noexcept;
  GrpcAuthorityClient& operator=(GrpcAuthorityClient&&) noexcept;
  ~GrpcAuthorityClient() override;

  [[nodiscard]] static std::variant<GrpcAuthorityClient, AuthorityClientCreateFailure>
  Create(security::PinnedPeerClientConfig config,
         std::shared_ptr<const security::CertificateRegistry> registry,
         security::ITrustedWallClock& trusted_clock,
         platform::IClock& monotonic_clock,
         std::uint32_t replica_slot,
         const policy::Id16& replica_incarnation) noexcept;

  [[nodiscard]] AuthorityClientResult Check(
      const security::AuthorizedOperation& operation,
      platform::MonoNanos monotonic_deadline,
      platform::MonoNanos original_caller_deadline,
      std::chrono::system_clock::time_point transport_deadline,
      const std::atomic_bool& cancelled) noexcept override;

  // Transport preparation only; it never requests or spends quota.
  [[nodiscard]] std::variant<security::ClientCallGuardPassed, security::ClientCallGuardFailure>
  PrepareConnection(std::chrono::system_clock::time_point deadline) const noexcept;

  [[nodiscard]] const std::shared_ptr<const security::CertificateRegistry>& registry() const noexcept override;
  [[nodiscard]] const std::string& local_uri() const noexcept override;
  [[nodiscard]] const std::string& authority_uri() const noexcept override;
  [[nodiscard]] std::uint32_t replica_slot() const noexcept override;
  [[nodiscard]] const policy::Id16& replica_incarnation() const noexcept override;

 private:
  struct Impl;
  explicit GrpcAuthorityClient(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace rateguard::admission
