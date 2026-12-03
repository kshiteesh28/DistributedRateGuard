#include "rpc/strict_rpc_common.h"

#include <algorithm>
#include <chrono>
#include <limits>

namespace rateguard::rpc {
namespace {
namespace contract = rateguard::v1::contract;

authority::ServiceError Error(contract::ErrorCategory category,
                               contract::ErrorCode code,
                               contract::Commitment commitment =
                                   contract::Commitment::NotCommitted) noexcept {
  return {category, code, contract::RetryDisposition::Never, commitment};
}

}  // namespace

DeadlineResult CaptureAuthorityDeadline(const grpc::ServerContext& context,
                                        platform::IClock& clock) noexcept {
  try {
    const auto wall_deadline = context.deadline();
    const auto wall_now = std::chrono::system_clock::now();
    if (wall_deadline == std::chrono::system_clock::time_point::max() ||
        wall_deadline <= wall_now)
      return Error(contract::ErrorCategory::Deadline,
                   contract::ErrorCode::DeadlineExceeded);

    const auto remaining = wall_deadline - wall_now;
    if (remaining <= std::chrono::system_clock::duration::zero())
      return Error(contract::ErrorCategory::Deadline,
                   contract::ErrorCode::DeadlineExceeded);
    constexpr auto kWaitCap = std::chrono::nanoseconds(kMaxAuthorityWaitNanos);
    const auto bounded_duration = remaining >= kWaitCap
        ? kWaitCap
        : std::chrono::duration_cast<std::chrono::nanoseconds>(remaining);
    if (bounded_duration <= std::chrono::nanoseconds::zero())
      return Error(contract::ErrorCategory::Deadline,
                   contract::ErrorCode::DeadlineExceeded);
    const auto bounded = static_cast<std::uint64_t>(bounded_duration.count());

    if (!clock.Healthy())
      return Error(contract::ErrorCategory::Dependency,
                   contract::ErrorCode::Unavailable);
    auto sample = clock.Now();
    const auto* now = std::get_if<platform::MonoNanos>(&sample);
    if (now == nullptr || !clock.Healthy() ||
        now->value > std::numeric_limits<std::uint64_t>::max() - bounded)
      return Error(contract::ErrorCategory::Dependency,
                   contract::ErrorCode::Unavailable);
    return platform::MonoNanos{now->value + bounded};
  } catch (...) {
    return Error(contract::ErrorCategory::Dependency,
                 contract::ErrorCode::Unavailable);
  }
}

authority::ServiceError ToServiceError(const security::PeerAuthFailure& failure,
                                       contract::Commitment phase) noexcept {
  if (failure.disposition == security::PeerAuthDisposition::Unauthenticated)
    return Error(contract::ErrorCategory::Authentication,
                 contract::ErrorCode::Unauthenticated, phase);
  return Error(contract::ErrorCategory::Dependency,
               contract::ErrorCode::Unavailable, phase);
}

authority::ServiceError ToServiceError(const security::AuthorizationFailure& failure,
                                       contract::Commitment phase) noexcept {
  switch (failure.disposition) {
    case security::AuthorizationDisposition::Unauthenticated:
      return Error(contract::ErrorCategory::Authentication,
                   contract::ErrorCode::Unauthenticated, phase);
    case security::AuthorizationDisposition::InvalidArgument:
      return Error(contract::ErrorCategory::Input,
                   contract::ErrorCode::InvalidArgument, phase);
    case security::AuthorizationDisposition::PermissionDenied:
      return Error(contract::ErrorCategory::Authorization,
                   contract::ErrorCode::PermissionDenied, phase);
    case security::AuthorizationDisposition::ApplicationUnavailable:
      return Error(contract::ErrorCategory::Dependency,
                   contract::ErrorCode::Unavailable, phase);
  }
  return Error(contract::ErrorCategory::Internal, contract::ErrorCode::Internal,
               phase);
}

grpc::Status ToGrpcStatus(const authority::ServiceError& error) {
  switch (contract::StatusFor(error.code)) {
    case contract::GrpcStatus::InvalidArgument:
      return {grpc::StatusCode::INVALID_ARGUMENT, "invalid request"};
    case contract::GrpcStatus::Unauthenticated:
      return {grpc::StatusCode::UNAUTHENTICATED, "authentication required"};
    case contract::GrpcStatus::PermissionDenied:
      return {grpc::StatusCode::PERMISSION_DENIED, "permission denied"};
    case contract::GrpcStatus::ResourceExhausted:
      return {grpc::StatusCode::RESOURCE_EXHAUSTED, "request too large"};
    case contract::GrpcStatus::Unavailable:
      return {grpc::StatusCode::UNAVAILABLE, "service unavailable"};
    case contract::GrpcStatus::DeadlineExceeded:
      return {grpc::StatusCode::DEADLINE_EXCEEDED, "deadline exceeded"};
    case contract::GrpcStatus::Cancelled:
      return {grpc::StatusCode::CANCELLED, "request cancelled"};
    case contract::GrpcStatus::Internal:
    case contract::GrpcStatus::Ok:
      return {grpc::StatusCode::INTERNAL, "internal service error"};
  }
  return {grpc::StatusCode::INTERNAL, "internal service error"};
}

std::optional<rateguard::v1::DecisionOutcome> ApplicationDecisionOutcome(
    const authority::ServiceError& error) noexcept {
  if (error.code != contract::ErrorCode::Unavailable) return std::nullopt;
  if (error.category == contract::ErrorCategory::Capacity)
    return rateguard::v1::DECISION_OUTCOME_OVERLOADED;
  if (error.category == contract::ErrorCategory::Dependency)
    return rateguard::v1::DECISION_OUTCOME_UNAVAILABLE;
  return std::nullopt;
}

bool BindDecisionEnvelope(rateguard::v1::AdmissionDecision& response,
                          const security::AuthorizedOperation& operation) noexcept {
  try {
    response.set_epoch_id(reinterpret_cast<const char*>(operation.epoch_id().data()),
                          operation.epoch_id().size());
    response.set_policy_digest(
        reinterpret_cast<const char*>(operation.policy_digest().data()),
        operation.policy_digest().size());
    response.set_attempt_id(operation.attempt_id());
    response.set_mode(operation.mode() == policy::Mode::Strict
                          ? rateguard::v1::ADMISSION_MODE_STRICT
                          : rateguard::v1::ADMISSION_MODE_CREDIT);
    return true;
  } catch (...) {
    response.Clear();
    return false;
  }
}

bool BindDecisionEnvelope(
    rateguard::v1::AdmissionDecision& response,
    const security::CertificateRegistry& registry,
    const rateguard::v1::CheckAdmissionRequest& request) noexcept {
  const bool nonzero_attempt = request.attempt_id().size() == 16 &&
      std::any_of(request.attempt_id().begin(), request.attempt_id().end(),
          [](char value) { return static_cast<unsigned char>(value) != 0; });
  if (request.ByteSizeLong() > static_cast<std::size_t>(kMaxRpcMessageBytes) ||
      !contract::IsValidIdentifier(request.tenant_id()) ||
      !contract::IsValidIdentifier(request.operation_id()) ||
      !nonzero_attempt || request.epoch_id().size() != 16 ||
      request.policy_digest().size() != 32 ||
      request.epoch_id().compare(0, request.epoch_id().size(),
          reinterpret_cast<const char*>(registry.epoch_id().data()), 16) != 0 ||
      request.policy_digest().compare(0, request.policy_digest().size(),
          reinterpret_cast<const char*>(registry.policy_digest().data()), 32) != 0)
    return false;
  try {
    response.set_epoch_id(reinterpret_cast<const char*>(registry.epoch_id().data()), 16);
    response.set_policy_digest(
        reinterpret_cast<const char*>(registry.policy_digest().data()), 32);
    response.set_attempt_id(request.attempt_id());
    response.set_mode(registry.policy().mode() == policy::Mode::Strict
                          ? rateguard::v1::ADMISSION_MODE_STRICT
                          : rateguard::v1::ADMISSION_MODE_CREDIT);
    return true;
  } catch (...) {
    response.Clear();
    return false;
  }
}

void ConfigureStrictRpcServerLimits(grpc::ServerBuilder& builder) {
  builder.SetMaxReceiveMessageSize(kMaxRpcMessageBytes);
  builder.SetMaxSendMessageSize(kMaxRpcMessageBytes);
  builder.AddChannelArgument("grpc.max_concurrent_streams",
                             static_cast<int>(kMaxStrictRpcInFlight));
}

}  // namespace rateguard::rpc
