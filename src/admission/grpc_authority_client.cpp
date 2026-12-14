#include "admission/grpc_authority_client.h"

#include "policy/policy_snapshot.h"
#include "rateguard/v1/error_contract.h"
#include "rpc/strict_rpc_common.h"
#include "platform/deadline_bridge.h"

#include <algorithm>
#include <limits>
#include <new>
#include <utility>
#include <string_view>

namespace rateguard::admission {
namespace {
namespace contract = rateguard::v1::contract;
using contract::Commitment;
using contract::ErrorCategory;
using contract::ErrorCode;
using contract::RetryDisposition;
using contract::ServiceError;

ServiceError Failure(ErrorCode code, Commitment phase) noexcept {
  ErrorCategory category = ErrorCategory::Dependency;
  if (code == ErrorCode::InvalidArgument) category = ErrorCategory::Input;
  else if (code == ErrorCode::Unauthenticated) category = ErrorCategory::Authentication;
  else if (code == ErrorCode::PermissionDenied) category = ErrorCategory::Authorization;
  else if (code == ErrorCode::PayloadTooLarge) category = ErrorCategory::Capacity;
  else if (code == ErrorCode::Cancelled || code == ErrorCode::DeadlineExceeded)
    category = ErrorCategory::Deadline;
  else if (code == ErrorCode::Internal) category = ErrorCategory::Internal;
  return {category, code, RetryDisposition::NewAttempt, phase};
}

bool BytesMatch(std::string_view actual, const policy::Id16& expected) noexcept {
  if (actual.size() != expected.size()) return false;
  for (std::size_t i = 0; i < expected.size(); ++i)
    if (static_cast<unsigned char>(actual[i]) != expected[i]) return false;
  return true;
}
bool BytesMatch(std::string_view actual, const policy::Digest32& expected) noexcept {
  if (actual.size() != expected.size()) return false;
  for (std::size_t i = 0; i < expected.size(); ++i)
    if (static_cast<unsigned char>(actual[i]) != expected[i]) return false;
  return true;
}

bool IsValidEnvelope(const rateguard::v1::AdmissionDecision& response,
                     const security::AuthorizedOperation& operation,
                     std::optional<std::uint64_t>& retry) noexcept {
  const auto raw = static_cast<std::uint32_t>(response.outcome());
  if (response.mode() != rateguard::v1::ADMISSION_MODE_STRICT ||
      !BytesMatch(response.epoch_id(), operation.epoch_id()) ||
      !BytesMatch(response.policy_digest(), operation.policy_digest()) ||
      response.attempt_id() != operation.attempt_id()) return false;

  switch (raw) {
    case static_cast<std::uint32_t>(contract::DecisionOutcome::Allow):
      if (response.has_retry_delay_ns()) return false;
      retry.reset();
      return true;
    case static_cast<std::uint32_t>(contract::DecisionOutcome::Limited):
      retry = response.has_retry_delay_ns()
                  ? std::optional<std::uint64_t>(response.retry_delay_ns())
                  : std::nullopt;
      return true;
    case static_cast<std::uint32_t>(contract::DecisionOutcome::Unavailable):
    case static_cast<std::uint32_t>(contract::DecisionOutcome::Overloaded):
      if (response.has_retry_delay_ns()) return false;
      retry.reset();
      return true;
    default:
      return false;
  }
}

platform::deadline_bridge::Result<platform::deadline_bridge::WallTime> ClampSystemDeadline(
    std::chrono::system_clock::time_point requested,
    platform::IClock& clock,platform::MonoNanos deadline) noexcept {
  return platform::deadline_bridge::ToWall(deadline,requested,rpc::kMaxAuthorityWaitNanos,
      []{return std::chrono::system_clock::now();},[&]() -> std::optional<platform::MonoNanos>{
        if(!clock.Healthy())return std::nullopt;
        const auto sample=clock.Now();
        const auto* now=std::get_if<platform::MonoNanos>(&sample);
        return now&&clock.Healthy()?std::optional{*now}:std::nullopt;
      });
}

}  // namespace

struct GrpcAuthorityClient::Impl final {
  Impl(security::PinnedPeerRpcClient pinned_client,
       std::shared_ptr<const security::CertificateRegistry> registry_value,
       platform::IClock& clock, std::string local, std::string authority,
       std::uint32_t slot, policy::Id16 incarnation) noexcept
      : client(std::move(pinned_client)), registry(std::move(registry_value)),
        monotonic_clock(clock), local_uri(std::move(local)),
        authority_uri(std::move(authority)), replica_slot(slot),
        replica_incarnation(incarnation) {}
  security::PinnedPeerRpcClient client;
  std::shared_ptr<const security::CertificateRegistry> registry;
  platform::IClock& monotonic_clock;
  std::string local_uri;
  std::string authority_uri;
  std::uint32_t replica_slot;
  policy::Id16 replica_incarnation;
};

GrpcAuthorityClient::GrpcAuthorityClient(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}
GrpcAuthorityClient::GrpcAuthorityClient(GrpcAuthorityClient&&) noexcept = default;
GrpcAuthorityClient& GrpcAuthorityClient::operator=(GrpcAuthorityClient&&) noexcept = default;
GrpcAuthorityClient::~GrpcAuthorityClient() = default;

std::variant<GrpcAuthorityClient, AuthorityClientCreateFailure>
GrpcAuthorityClient::Create(
    security::PinnedPeerClientConfig config,
    std::shared_ptr<const security::CertificateRegistry> registry,
    security::ITrustedWallClock& trusted_clock,
    platform::IClock& monotonic_clock,
    std::uint32_t replica_slot,
    const policy::Id16& replica_incarnation) noexcept {
  if (!registry) return AuthorityClientCreateFailure::InvalidRegistryBinding;
  try {
    const auto& snapshot = registry->policy();
    if (snapshot.mode() != policy::Mode::Strict ||
        registry->epoch_id() != snapshot.epoch_id() ||
        registry->policy_digest() == policy::Digest32{})
      return AuthorityClientCreateFailure::InvalidRegistryBinding;
    if (config.purpose != security::ClientCallPurpose::ReplicaToAuthority)
      return AuthorityClientCreateFailure::InvalidReplicaIdentity;
    const auto* local = snapshot.FindPrincipal(config.local_uri);
    const auto* authority = snapshot.FindPrincipal(config.expected_server_uri);
    const auto* local_cert = registry->Find(config.local_uri);
    const auto* authority_cert = registry->Find(config.expected_server_uri);
    if (!local || !local_cert || local->role != policy::PrincipalRole::Replica ||
        local_cert->peer.role != security::PeerRole::kReplica || !local->slot_id ||
        *local->slot_id != replica_slot) {
      return AuthorityClientCreateFailure::InvalidReplicaIdentity;
    }
    const auto slot = std::find_if(snapshot.replica_slots().begin(),
        snapshot.replica_slots().end(), [&](const policy::ReplicaSlot& value) {
          return value.slot_id == replica_slot && value.incarnation_id == replica_incarnation;
        });
    if (slot == snapshot.replica_slots().end())
      return AuthorityClientCreateFailure::InvalidReplicaIdentity;
    if (!authority || !authority_cert ||
        authority->role != policy::PrincipalRole::Authority ||
        authority_cert->peer.role != security::PeerRole::kAuthority)
      return AuthorityClientCreateFailure::InvalidAuthorityIdentity;
    if (config.local_uri.empty() || config.expected_server_uri.empty())
      return AuthorityClientCreateFailure::InvalidRegistryBinding;

    const std::string local_uri = config.local_uri;
    const std::string authority_uri = config.expected_server_uri;
    auto created = security::PinnedPeerRpcClient::Create(
        std::move(config), registry, trusted_clock);
    auto* pinned = std::get_if<security::PinnedPeerRpcClient>(&created);
    if (!pinned) return AuthorityClientCreateFailure::PinnedClientFailure;
    auto impl = std::make_unique<Impl>(std::move(*pinned), std::move(registry),
        monotonic_clock, local_uri, authority_uri, replica_slot, replica_incarnation);
    return GrpcAuthorityClient(std::move(impl));
  } catch (const std::bad_alloc&) {
    return AuthorityClientCreateFailure::AllocationFailure;
  } catch (...) {
    return AuthorityClientCreateFailure::InvalidRegistryBinding;
  }
}

AuthorityClientResult GrpcAuthorityClient::Check(
    const security::AuthorizedOperation& operation,
    platform::MonoNanos monotonic_deadline,
    platform::MonoNanos original_caller_deadline,
    std::chrono::system_clock::time_point transport_deadline,
    const std::atomic_bool& cancelled) noexcept {
  if (!impl_) return Failure(ErrorCode::Unavailable, Commitment::NotCommitted);
  bool dispatched = false;
  try {
    if(original_caller_deadline.value==0)return Failure(ErrorCode::InvalidArgument,Commitment::NotCommitted);
    monotonic_deadline.value=std::min(monotonic_deadline.value,original_caller_deadline.value);
    if (cancelled.load(std::memory_order_acquire))
      return Failure(ErrorCode::Cancelled, Commitment::NotCommitted);
    if (operation.registry().get() != impl_->registry.get() ||
        operation.mode() != policy::Mode::Strict ||
        operation.method() != security::RpcMethod::AdapterCheckAdmission ||
        operation.peer().role() != security::PeerRole::kAdapter ||
        operation.epoch_id() != impl_->registry->epoch_id() ||
        operation.policy_digest() != impl_->registry->policy_digest())
      return Failure(ErrorCode::Unauthenticated, Commitment::NotCommitted);

    auto initial_now_result = impl_->monotonic_clock.Now();
    const auto* initial_now = std::get_if<platform::MonoNanos>(&initial_now_result);
    if (!initial_now || !impl_->monotonic_clock.Healthy())
      return Failure(ErrorCode::Unavailable, Commitment::NotCommitted);
    if (monotonic_deadline.value <= initial_now->value)
      return Failure(ErrorCode::DeadlineExceeded, Commitment::NotCommitted);

    rateguard::v1::CheckAdmissionRequest request;
    request.set_tenant_id(operation.tenant_id());
    request.set_operation_id(operation.operation_id());
    request.set_caller_deadline_mono_ns(original_caller_deadline.value);
    request.set_attempt_id(operation.attempt_id());
    request.set_epoch_id(reinterpret_cast<const char*>(operation.epoch_id().data()),
                         operation.epoch_id().size());
    request.set_policy_digest(reinterpret_cast<const char*>(operation.policy_digest().data()),
                              operation.policy_digest().size());
    auto mapped_deadline=ClampSystemDeadline(transport_deadline,impl_->monotonic_clock,
                                             monotonic_deadline);
    const auto* converted=std::get_if<platform::deadline_bridge::WallTime>(&mapped_deadline);
    if(!converted)return Failure(std::get<platform::deadline_bridge::Failure>(mapped_deadline)==
        platform::deadline_bridge::Failure::Expired?ErrorCode::DeadlineExceeded:ErrorCode::Unavailable,
        Commitment::NotCommitted);
    const auto deadline=*converted;
    if (deadline <= std::chrono::system_clock::now())
      return Failure(ErrorCode::DeadlineExceeded, Commitment::NotCommitted);

    auto call = impl_->client.StrictCheck(request, deadline);
    auto* invoked = std::get_if<security::Invoked<rateguard::v1::AdmissionDecision>>(&call);
    if (!invoked) return Failure(ErrorCode::Unavailable, Commitment::NotCommitted);
    dispatched = true;

    auto cert_check = impl_->client.ValidateAfterCall(*invoked);
    if (std::holds_alternative<security::ClientCallGuardFailure>(cert_check))
      return Failure(ErrorCode::Unavailable, Commitment::Possible);
    if (!invoked->has_transport_status() || !invoked->transport_status()->ok())
      return Failure(ErrorCode::Unavailable, Commitment::Possible);
    auto after_now_result = impl_->monotonic_clock.Now();
    const auto* after_now = std::get_if<platform::MonoNanos>(&after_now_result);
    if (!after_now || !impl_->monotonic_clock.Healthy())
      return Failure(ErrorCode::Unavailable, Commitment::Possible);
    if (cancelled.load(std::memory_order_acquire))
      return Failure(ErrorCode::Cancelled, Commitment::Possible);
    if (after_now->value >= monotonic_deadline.value ||
        std::chrono::system_clock::now() >= deadline)
      return Failure(ErrorCode::DeadlineExceeded, Commitment::Possible);

    const auto& response = invoked->raw_response();
    std::optional<std::uint64_t> retry;
    if (!IsValidEnvelope(response, operation, retry))
      return Failure(ErrorCode::Internal, Commitment::Possible);
    const auto outcome = static_cast<contract::DecisionOutcome>(
        static_cast<std::uint32_t>(response.outcome()));
    return ValidatedAuthorityDecision(operation, outcome, retry);
  } catch (const std::bad_alloc&) {
    return Failure(ErrorCode::Unavailable,
                   dispatched ? Commitment::Possible : Commitment::NotCommitted);
  } catch (...) {
    return Failure(ErrorCode::Internal,
                   dispatched ? Commitment::Possible : Commitment::NotCommitted);
  }
}

std::variant<security::ClientCallGuardPassed, security::ClientCallGuardFailure>
GrpcAuthorityClient::PrepareConnection(
    std::chrono::system_clock::time_point deadline) const noexcept {
  if (!impl_) return security::ClientCallGuardFailure{
      security::ClientGuardFailureReason::DependencyFailure,
      security::ClientGuardDisposition::ApplicationUnavailable};
  return impl_->client.PrepareConnection(deadline);
}

const std::shared_ptr<const security::CertificateRegistry>&
GrpcAuthorityClient::registry() const noexcept {
  static const std::shared_ptr<const security::CertificateRegistry> empty;
  return impl_ ? impl_->registry : empty;
}
const std::string& GrpcAuthorityClient::local_uri() const noexcept {
  static const std::string empty;
  return impl_ ? impl_->local_uri : empty;
}
const std::string& GrpcAuthorityClient::authority_uri() const noexcept {
  static const std::string empty;
  return impl_ ? impl_->authority_uri : empty;
}
std::uint32_t GrpcAuthorityClient::replica_slot() const noexcept {
  return impl_ ? impl_->replica_slot : 0;
}
const policy::Id16& GrpcAuthorityClient::replica_incarnation() const noexcept {
  static const policy::Id16 empty{};
  return impl_ ? impl_->replica_incarnation : empty;
}

}  // namespace rateguard::admission
