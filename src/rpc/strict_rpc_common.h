#pragma once

#include "authority/authority_engine.h"
#include "platform/clock.h"
#include "rateguard/security/authorization_resolver.h"
#include "rateguard/security/peer_authenticator.h"
#include "proto/rateguard/v1/admission.pb.h"

#include <grpcpp/server_context.h>
#include <grpcpp/server_builder.h>

#include <cstdint>
#include <optional>
#include <variant>

namespace rateguard::rpc {

inline constexpr int kMaxRpcMessageBytes = 16 * 1024;
inline constexpr std::uint32_t kMaxStrictRpcInFlight = 1024;
inline constexpr std::uint64_t kMaxAuthorityWaitNanos = 20'000'000ULL;

using DeadlineResult = std::variant<platform::MonoNanos, authority::ServiceError>;

// Conservatively converts the gRPC deadline, caps the authority wait at20ms,
// and intersects it with the presence-validated original common-clock bound.
// Transport rounding/conversion cannot move that immutable bound forward.
// The quota engine still samples server time at the commit point.
[[nodiscard]] DeadlineResult CaptureAuthorityDeadline(
    const grpc::ServerContext& context, platform::IClock& monotonic_clock,
    platform::MonoNanos original_caller_deadline) noexcept;

[[nodiscard]] authority::ServiceError ToServiceError(
    const security::PeerAuthFailure& failure,
    rateguard::v1::contract::Commitment phase =
        rateguard::v1::contract::Commitment::NotCommitted) noexcept;
[[nodiscard]] authority::ServiceError ToServiceError(
    const security::AuthorizationFailure& failure,
    rateguard::v1::contract::Commitment phase =
        rateguard::v1::contract::Commitment::NotCommitted) noexcept;
[[nodiscard]] grpc::Status ToGrpcStatus(const authority::ServiceError& error);
[[nodiscard]] std::optional<rateguard::v1::DecisionOutcome>
ApplicationDecisionOutcome(const authority::ServiceError& error) noexcept;

// All allocation-bearing response identity fields are written before a quota
// call. After commit, only scalar outcome/retry fields may be changed.
[[nodiscard]] bool BindDecisionEnvelope(
    rateguard::v1::AdmissionDecision& response,
    const security::AuthorizedOperation& operation) noexcept;
[[nodiscard]] bool BindDecisionEnvelope(
    rateguard::v1::AdmissionDecision& response,
    const security::CertificateRegistry& registry,
    const rateguard::v1::CheckAdmissionRequest& request) noexcept;

void ConfigureStrictRpcServerLimits(grpc::ServerBuilder& builder);

}  // namespace rateguard::rpc
