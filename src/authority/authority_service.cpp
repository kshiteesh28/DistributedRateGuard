#include "authority/authority_service.h"

#include "rpc/strict_rpc_common.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <new>
#include <string_view>
#include <utility>

namespace rateguard::authority {
namespace {
namespace contract = rateguard::v1::contract;
using security::AuthorizedOperation;

bool BoundToRegistry(std::string_view epoch, std::string_view digest,
                     const security::CertificateRegistry& registry) noexcept {
  return epoch.size() == 16 && digest.size() == 32 &&
      std::equal(epoch.begin(), epoch.end(), registry.epoch_id().begin(),
          [](char actual, std::uint8_t expected) {
            return static_cast<unsigned char>(actual) == expected;
          }) &&
      std::equal(digest.begin(), digest.end(), registry.policy_digest().begin(),
          [](char actual, std::uint8_t expected) {
            return static_cast<unsigned char>(actual) == expected;
          });
}

bool ValidStrictRequestShape(const rateguard::v1::CheckAdmissionRequest& request,
                             const security::CertificateRegistry& registry) noexcept {
  if (request.ByteSizeLong() > static_cast<std::size_t>(rpc::kMaxRpcMessageBytes) ||
      !contract::IsValidIdentifier(request.tenant_id()) ||
      !contract::IsValidIdentifier(request.operation_id()) ||
      request.attempt_id().size() != 16 ||
      !request.has_caller_deadline_mono_ns()||request.caller_deadline_mono_ns()==0||
      !std::any_of(request.attempt_id().begin(), request.attempt_id().end(),
          [](char value) { return static_cast<unsigned char>(value) != 0; }))
    return false;
  return BoundToRegistry(request.epoch_id(), request.policy_digest(), registry);
}

class InFlightLease final {
 public:
  explicit InFlightLease(std::atomic<std::uint32_t>& count) noexcept : count_(&count) {
    auto value = count_->load(std::memory_order_relaxed);
    while (value < rpc::kMaxStrictRpcInFlight) {
      if (count_->compare_exchange_weak(value, value + 1,
                                        std::memory_order_acq_rel,
                                        std::memory_order_relaxed)) {
        acquired_ = true;
        break;
      }
    }
  }
  InFlightLease(const InFlightLease&) = delete;
  InFlightLease& operator=(const InFlightLease&) = delete;
  ~InFlightLease() {
    if (acquired_) count_->fetch_sub(1, std::memory_order_acq_rel);
  }
  [[nodiscard]] bool acquired() const noexcept { return acquired_; }
 private:
  std::atomic<std::uint32_t>* count_;
  bool acquired_{false};
};

bool AttemptId(std::string_view bytes,
              supervisor::witness_v1::Id16& output) noexcept {
  if (bytes.size() != output.size()) return false;
  std::transform(bytes.begin(), bytes.end(), output.begin(),
      [](char value) { return static_cast<std::uint8_t>(static_cast<unsigned char>(value)); });
  const bool zero = std::all_of(output.begin(), output.end(),
      [](std::uint8_t value) { return value == 0; });
  return !zero;
}

bool SameAuthorization(const AuthorizedOperation& first,
                       const AuthorizedOperation& second) noexcept {
  return first.tenant_id() == second.tenant_id() &&
      first.operation_id() == second.operation_id() &&
      first.cost_units() == second.cost_units() && first.mode() == second.mode() &&
      first.attempt_id() == second.attempt_id() && first.epoch_id() == second.epoch_id() &&
      first.policy_digest() == second.policy_digest() &&
      first.peer().uri() == second.peer().uri() &&
      first.peer().role() == second.peer().role() &&
      first.registry().get() == second.registry().get() &&
      first.method() == second.method() && first.replica_slot() == second.replica_slot() &&
      first.replica_incarnation() == second.replica_incarnation();
}

class RpcCommitEligibility final : public ICommitEligibility {
 public:
  RpcCommitEligibility(const grpc::ServerContext& context,
                       const security::PeerAuthenticator& authenticator,
                       const security::AuthorizationResolver& resolver,
                       const AuthorizedOperation& initial,
                       const rateguard::v1::CheckAdmissionRequest& request,
                       security::RpcPeerCertificateMemo& rpc_memo) noexcept
      : context_(context), authenticator_(authenticator), resolver_(resolver),
        initial_(initial), request_(request), rpc_memo_(rpc_memo) {}

  std::optional<ServiceError> Check() noexcept override {
    if (context_.IsCancelled())
      return ServiceError{contract::ErrorCategory::Deadline,
                          contract::ErrorCode::Cancelled,
                          contract::RetryDisposition::Never,
                          contract::Commitment::NotCommitted};
    if (context_.deadline() <= std::chrono::system_clock::now())
      return ServiceError{contract::ErrorCategory::Deadline,
                          contract::ErrorCode::DeadlineExceeded,
                          contract::RetryDisposition::Never,
                          contract::Commitment::NotCommitted};
    try {
      const auto context_auth = context_.auth_context();
      if (!context_auth)
        return ServiceError{contract::ErrorCategory::Authentication,
                            contract::ErrorCode::Unauthenticated,
                            contract::RetryDisposition::Never,
                            contract::Commitment::NotCommitted};
      auto authenticated = authenticator_.Authenticate(*context_auth, &rpc_memo_);
      if (auto* failure = std::get_if<security::PeerAuthFailure>(&authenticated))
        return rpc::ToServiceError(*failure);
      const auto& peer = std::get<security::AuthenticatedPeer>(authenticated);
      auto resolved = resolver_.Resolve(peer, security::RpcMethod::ReplicaStrictCheck,
                                        request_);
      if (auto* failure = std::get_if<security::AuthorizationFailure>(&resolved))
        return rpc::ToServiceError(*failure);
      if (!SameAuthorization(initial_, std::get<AuthorizedOperation>(resolved)))
        return ServiceError{contract::ErrorCategory::Authentication,
                            contract::ErrorCode::Unauthenticated,
                            contract::RetryDisposition::Never,
                            contract::Commitment::NotCommitted};
      if (context_.IsCancelled())
        return ServiceError{contract::ErrorCategory::Deadline,
                            contract::ErrorCode::Cancelled,
                            contract::RetryDisposition::Never,
                            contract::Commitment::NotCommitted};
      if (context_.deadline() <= std::chrono::system_clock::now())
        return ServiceError{contract::ErrorCategory::Deadline,
                            contract::ErrorCode::DeadlineExceeded,
                            contract::RetryDisposition::Never,
                            contract::Commitment::NotCommitted};
      return std::nullopt;
    } catch (...) {
      return ServiceError{contract::ErrorCategory::Dependency,
                          contract::ErrorCode::Unavailable,
                          contract::RetryDisposition::Never,
                          contract::Commitment::NotCommitted};
    }
  }

 private:
  const grpc::ServerContext& context_;
  const security::PeerAuthenticator& authenticator_;
  const security::AuthorizationResolver& resolver_;
  const AuthorizedOperation& initial_;
  const rateguard::v1::CheckAdmissionRequest& request_;
  security::RpcPeerCertificateMemo& rpc_memo_;
};

grpc::Status FinishEngineError(const ServiceError& error,
                               rateguard::v1::AdmissionDecision& response) {
  const auto outcome = rpc::ApplicationDecisionOutcome(error);
  if (outcome) {
    response.set_outcome(*outcome);
    return grpc::Status::OK;
  }
  return rpc::ToGrpcStatus(error);
}

bool ValidCreditRequestShape(const rateguard::v1::AcquireCreditRequest& request) noexcept {
  return request.ByteSizeLong() <= static_cast<std::size_t>(rpc::kMaxRpcMessageBytes) &&
      contract::IsValidIdentifier(request.tenant_id()) &&
      contract::IsValidIdentifier(request.trigger_operation_id()) &&
      request.incarnation_id().size() == 16 && request.epoch_id().size() == 16 &&
      request.policy_digest().size() == 32 && request.sequence() != 0;
}

bool BindUnavailableGrant(rateguard::v1::AcquireCreditResponse& response,
                          const security::CertificateRegistry& registry,
                          const rateguard::v1::AcquireCreditRequest& request) noexcept {
  if (!ValidCreditRequestShape(request) ||
      request.epoch_id().compare(0, 16,
          reinterpret_cast<const char*>(registry.epoch_id().data()), 16) != 0 ||
      request.policy_digest().compare(0, 32,
          reinterpret_cast<const char*>(registry.policy_digest().data()), 32) != 0)
    return false;
  try {
    response.set_sequence(request.sequence());
    response.set_epoch_id(reinterpret_cast<const char*>(registry.epoch_id().data()), 16);
    response.set_policy_digest(
        reinterpret_cast<const char*>(registry.policy_digest().data()), 32);
    response.set_grant_outcome(rateguard::v1::GRANT_OUTCOME_UNAVAILABLE);
    return true;
  } catch (...) {
    response.Clear();
    return false;
  }
}

}  // namespace

AuthorityService::AuthorityService(
    std::shared_ptr<const security::CertificateRegistry> registry,
    security::PeerAuthenticator authenticator,
    security::AuthorizationResolver resolver,
    platform::IClock& monotonic_clock, AuthorityEngine& engine) noexcept
    : registry_(std::move(registry)), authenticator_(std::move(authenticator)),
      resolver_(std::move(resolver)), monotonic_clock_(monotonic_clock), engine_(engine) {}

AuthorityService::~AuthorityService() = default;

std::variant<std::unique_ptr<AuthorityService>, AuthorityServiceCreateError>
AuthorityService::Create(
    std::shared_ptr<const security::CertificateRegistry> registry,
    security::ITrustedWallClock& trusted_wall_clock,
    platform::IClock& monotonic_clock, AuthorityEngine& engine) noexcept {
  if (!registry || registry->policy().mode() != policy::Mode::Strict)
    return AuthorityServiceCreateError::InvalidConfiguration;
  if (!engine.MatchesBinding(registry->epoch_id(), registry->authority_incarnation(),
                             registry->policy_digest()))
    return AuthorityServiceCreateError::PolicyBindingMismatch;
  try {
    auto resolver_result = security::AuthorizationResolver::Create(
        registry, trusted_wall_clock);
    if (auto* failure = std::get_if<security::AuthorizationFailure>(&resolver_result)) {
      if (failure->reason == security::AuthorizationFailureReason::PolicyBindingMismatch)
        return AuthorityServiceCreateError::PolicyBindingMismatch;
      return AuthorityServiceCreateError::InvalidConfiguration;
    }
    auto resolver = std::get<security::AuthorizationResolver>(std::move(resolver_result));
    security::PeerAuthenticator authenticator(registry, trusted_wall_clock);
    return std::unique_ptr<AuthorityService>(new AuthorityService(
        std::move(registry), std::move(authenticator), std::move(resolver),
        monotonic_clock, engine));
  } catch (const std::bad_alloc&) {
    return AuthorityServiceCreateError::AllocationFailure;
  } catch (...) {
    return AuthorityServiceCreateError::InvalidConfiguration;
  }
}

grpc::Status AuthorityService::StrictCheck(
    grpc::ServerContext* context,
    const rateguard::v1::CheckAdmissionRequest* request,
    rateguard::v1::AdmissionDecision* response) {
  if (context == nullptr || request == nullptr || response == nullptr)
    return {grpc::StatusCode::INTERNAL, "invalid RPC handler state"};
  response->Clear();
  if (!ValidStrictRequestShape(*request, *registry_))
    return {grpc::StatusCode::INVALID_ARGUMENT, "invalid request"};

  const auto context_auth = context->auth_context();
  if (!context_auth)
    return {grpc::StatusCode::UNAUTHENTICATED, "authentication required"};
  auto authenticated = authenticator_.Authenticate(*context_auth);
  if (auto* failure = std::get_if<security::PeerAuthFailure>(&authenticated)) {
    const auto service_error = rpc::ToServiceError(*failure);
    if (rpc::ApplicationDecisionOutcome(service_error) &&
        rpc::BindDecisionEnvelope(*response, *registry_, *request)) {
      response->set_outcome(rateguard::v1::DECISION_OUTCOME_UNAVAILABLE);
      return grpc::Status::OK;
    }
    return rpc::ToGrpcStatus(service_error);
  }
  auto peer = std::move(std::get<security::AuthenticatedPeer>(authenticated));

  auto authorization = resolver_.Resolve(peer, security::RpcMethod::ReplicaStrictCheck,
                                         *request);
  if (auto* failure = std::get_if<security::AuthorizationFailure>(&authorization)) {
    const auto service_error = rpc::ToServiceError(*failure);
    if (rpc::ApplicationDecisionOutcome(service_error) &&
        rpc::BindDecisionEnvelope(*response, *registry_, *request)) {
      response->set_outcome(rateguard::v1::DECISION_OUTCOME_UNAVAILABLE);
      return grpc::Status::OK;
    }
    return rpc::ToGrpcStatus(service_error);
  }
  auto authorized = std::move(std::get<AuthorizedOperation>(authorization));
  if (!rpc::BindDecisionEnvelope(*response, authorized))
    return {grpc::StatusCode::UNAVAILABLE, "response preparation failed"};

  InFlightLease in_flight(in_flight_);
  if (!in_flight.acquired()) {
    response->set_outcome(rateguard::v1::DECISION_OUTCOME_OVERLOADED);
    return grpc::Status::OK;
  }

  const auto deadline = rpc::CaptureAuthorityDeadline(*context,monotonic_clock_,
      platform::MonoNanos{request->caller_deadline_mono_ns()});
  if (const auto* failure = std::get_if<ServiceError>(&deadline))
    return FinishEngineError(*failure, *response);

  supervisor::witness_v1::Id16 attempt{};
  if (!AttemptId(authorized.attempt_id(), attempt))
    return {grpc::StatusCode::INVALID_ARGUMENT, "invalid request"};
  try {
    TrustedRequest trusted{authorized.tenant_id(), authorized.operation_id(), attempt};
    security::RpcPeerCertificateMemo rpc_memo;
    RpcCommitEligibility eligibility(*context, authenticator_, resolver_,
                                     authorized, *request, rpc_memo);
    std::atomic_bool cancelled{false};
    auto result = engine_.CheckTrusted(trusted,
        std::get<platform::MonoNanos>(deadline), cancelled, &eligibility);
    if (auto* error = std::get_if<ServiceError>(&result))
      return FinishEngineError(*error, *response);
    const auto& decision = std::get<StrictDecision>(result);
    if (context->IsCancelled())
      return {grpc::StatusCode::CANCELLED, "request cancelled"};
    if (context->deadline() <= std::chrono::system_clock::now())
      return {grpc::StatusCode::DEADLINE_EXCEEDED, "deadline exceeded"};
    response->set_outcome(decision.outcome == DecisionOutcome::Allow
        ? rateguard::v1::DECISION_OUTCOME_ALLOW
        : rateguard::v1::DECISION_OUTCOME_LIMITED);
    if (decision.retry_delay_ns) response->set_retry_delay_ns(*decision.retry_delay_ns);
    return grpc::Status::OK;
  } catch (const std::bad_alloc&) {
    return {grpc::StatusCode::UNAVAILABLE, "request unavailable"};
  } catch (...) {
    return {grpc::StatusCode::INTERNAL, "internal service error"};
  }
}

grpc::Status AuthorityService::AcquireCredit(
    grpc::ServerContext* context,
    const rateguard::v1::AcquireCreditRequest* request,
    rateguard::v1::AcquireCreditResponse* response) {
  if (context == nullptr || request == nullptr || response == nullptr)
    return {grpc::StatusCode::INTERNAL, "invalid RPC handler state"};
  response->Clear();
  if (!ValidCreditRequestShape(*request) ||
      !BoundToRegistry(request->epoch_id(), request->policy_digest(), *registry_))
    return {grpc::StatusCode::INVALID_ARGUMENT, "invalid request"};
  const auto context_auth = context->auth_context();
  if (!context_auth)
    return {grpc::StatusCode::UNAUTHENTICATED, "authentication required"};
  auto authenticated = authenticator_.Authenticate(*context_auth);
  if (auto* failure = std::get_if<security::PeerAuthFailure>(&authenticated)) {
    const auto service_error = rpc::ToServiceError(*failure);
    if (rpc::ApplicationDecisionOutcome(service_error) &&
        BindUnavailableGrant(*response, *registry_, *request))
      return grpc::Status::OK;
    return rpc::ToGrpcStatus(service_error);
  }
  const auto& peer = std::get<security::AuthenticatedPeer>(authenticated);
  if (!ValidCreditRequestShape(*request))
    return {grpc::StatusCode::INVALID_ARGUMENT, "invalid request"};

  if (registry_->policy().mode() == policy::Mode::Strict) {
    // Validate the selector pair and replica identity against the strict
    // policy before returning the Release C unavailable result. The synthetic
    // attempt ID is internal to authorization and never reaches quota state.
    rateguard::v1::CheckAdmissionRequest selector;
    selector.set_tenant_id(request->tenant_id());
    selector.set_operation_id(request->trigger_operation_id());
    std::array<char, 16> synthetic_attempt{};
    synthetic_attempt.fill(static_cast<char>(0xA5));
    selector.set_attempt_id(synthetic_attempt.data(), synthetic_attempt.size());
    selector.set_epoch_id(request->epoch_id());
    selector.set_policy_digest(request->policy_digest());
    auto op_result = resolver_.Resolve(peer, security::RpcMethod::ReplicaStrictCheck,
                                       selector);
    if (auto* failure = std::get_if<security::AuthorizationFailure>(&op_result))
      return rpc::ToGrpcStatus(rpc::ToServiceError(*failure));
    const auto& op = std::get<AuthorizedOperation>(op_result);
    if (!op.replica_slot() || *op.replica_slot() != request->slot() ||
        !op.replica_incarnation() ||
        std::string_view(reinterpret_cast<const char*>(op.replica_incarnation()->data()), 16) != request->incarnation_id() ||
        op.cost_units() != request->trigger_cost_units())
      return {grpc::StatusCode::INVALID_ARGUMENT, "invalid request"};
    try {
      response->set_sequence(request->sequence());
      response->set_epoch_id(reinterpret_cast<const char*>(op.epoch_id().data()),
                             op.epoch_id().size());
      response->set_policy_digest(reinterpret_cast<const char*>(op.policy_digest().data()),
                                  op.policy_digest().size());
      response->set_grant_outcome(rateguard::v1::GRANT_OUTCOME_UNAVAILABLE);
      return grpc::Status::OK;
    } catch (...) {
      response->Clear();
      return {grpc::StatusCode::UNAVAILABLE, "response preparation failed"};
    }
  }

  auto grant_result = resolver_.Resolve(peer, security::RpcMethod::ReplicaAcquireCredit,
                                        *request);
  if (auto* failure = std::get_if<security::AuthorizationFailure>(&grant_result))
    return rpc::ToGrpcStatus(rpc::ToServiceError(*failure));
  const auto& grant = std::get<security::AuthorizedGrant>(grant_result);
  try {
    response->set_sequence(grant.sequence());
    response->set_epoch_id(reinterpret_cast<const char*>(grant.epoch_id().data()),
                           grant.epoch_id().size());
    response->set_policy_digest(reinterpret_cast<const char*>(grant.policy_digest().data()),
                                grant.policy_digest().size());
    response->set_grant_outcome(rateguard::v1::GRANT_OUTCOME_UNAVAILABLE);
    return grpc::Status::OK;
  } catch (...) {
    response->Clear();
    return {grpc::StatusCode::UNAVAILABLE, "response preparation failed"};
  }
}

}  // namespace rateguard::authority
