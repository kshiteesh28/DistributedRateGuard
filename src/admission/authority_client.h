#pragma once

#include "platform/clock.h"
#include "rateguard/security/authorization_resolver.h"
#include "rateguard/v1/error_contract.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <variant>

namespace rateguard::admission {

class GrpcAuthorityClient;

// Validated application decision returned only by the concrete gRPC client.
// It is not an adapter forwarding permit; the service still checks deadline,
// cancellation, epoch phase and event publication before returning it.
class ValidatedAuthorityDecision final {
 public:
  ValidatedAuthorityDecision(const ValidatedAuthorityDecision&) = default;
  ValidatedAuthorityDecision& operator=(const ValidatedAuthorityDecision&) = default;

  [[nodiscard]] v1::contract::DecisionOutcome outcome() const noexcept { return outcome_; }
  [[nodiscard]] const security::AuthorizedOperation& operation() const noexcept {
    return operation_;
  }
  [[nodiscard]] const std::optional<std::uint64_t>& retry_delay_ns() const noexcept {
    return retry_delay_ns_;
  }

 private:
  friend class GrpcAuthorityClient;
  ValidatedAuthorityDecision(security::AuthorizedOperation operation,
                             v1::contract::DecisionOutcome outcome,
                             std::optional<std::uint64_t> retry_delay_ns) noexcept
      : operation_(operation), outcome_(outcome), retry_delay_ns_(retry_delay_ns) {}
  security::AuthorizedOperation operation_;
  v1::contract::DecisionOutcome outcome_;
  std::optional<std::uint64_t> retry_delay_ns_;
};

using AuthorityClientResult =
    std::variant<ValidatedAuthorityDecision, v1::contract::ServiceError>;

class IAuthorityClient {
 public:
  virtual ~IAuthorityClient() = default;
  [[nodiscard]] virtual const std::shared_ptr<const security::CertificateRegistry>& registry() const noexcept = 0;
  [[nodiscard]] virtual const std::string& local_uri() const noexcept = 0;
  [[nodiscard]] virtual const std::string& authority_uri() const noexcept = 0;
  [[nodiscard]] virtual std::uint32_t replica_slot() const noexcept = 0;
  [[nodiscard]] virtual const policy::Id16& replica_incarnation() const noexcept = 0;
  // The effective local wait may be shorter. Propagate the original immutable
  // common-clock bound unchanged so a later transport hop cannot recreate it.
  [[nodiscard]] virtual AuthorityClientResult Check(
      const security::AuthorizedOperation& operation,
      platform::MonoNanos monotonic_deadline,
      platform::MonoNanos original_caller_deadline,
      std::chrono::system_clock::time_point transport_deadline,
      const std::atomic_bool& cancelled) noexcept = 0;
};

}  // namespace rateguard::admission
