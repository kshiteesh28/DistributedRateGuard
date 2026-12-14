#include "admission/admission_service.h"

#include "rpc/strict_rpc_common.h"

#include <algorithm>
#include <chrono>
#include <limits>
#include <new>
#include <utility>

namespace rateguard::admission {
namespace {
namespace contract = rateguard::v1::contract;
using contract::ServiceError;
using security::AuthorizedOperation;

class InFlightLease final {
 public:
  explicit InFlightLease(std::atomic<std::uint32_t>& count) noexcept : count_(&count) {
    auto value = count_->load(std::memory_order_relaxed);
    while (value != std::numeric_limits<std::uint32_t>::max()) {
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

class PendingLease final {
 public:
  explicit PendingLease(std::atomic<std::uint32_t>& count) noexcept : count_(&count) {
    auto value = count_->load(std::memory_order_relaxed);
    while (value < kMaxPendingAdmissionCalls) {
      if (count_->compare_exchange_weak(value, value + 1,
                                        std::memory_order_acq_rel,
                                        std::memory_order_relaxed)) {
        acquired_ = true;
        break;
      }
    }
  }
  PendingLease(const PendingLease&) = delete;
  PendingLease& operator=(const PendingLease&) = delete;
  ~PendingLease() {
    if (acquired_) count_->fetch_sub(1, std::memory_order_acq_rel);
  }
  [[nodiscard]] bool acquired() const noexcept { return acquired_; }
 private:
  std::atomic<std::uint32_t>* count_;
  bool acquired_{false};
};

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

events::Outcome EventOutcome(contract::DecisionOutcome outcome) noexcept {
  switch (outcome) {
    case contract::DecisionOutcome::Allow: return events::Outcome::Allow;
    case contract::DecisionOutcome::Limited: return events::Outcome::Limited;
    case contract::DecisionOutcome::Invalid: return events::Outcome::Invalid;
    case contract::DecisionOutcome::Unauthenticated: return events::Outcome::Unauthenticated;
    case contract::DecisionOutcome::Unavailable: return events::Outcome::Unavailable;
    case contract::DecisionOutcome::Overloaded: return events::Outcome::Overloaded;
    case contract::DecisionOutcome::Unspecified: return events::Outcome::Error;
  }
  return events::Outcome::Error;
}

events::Outcome EventOutcome(const AuthorityClientResult& result) noexcept {
  if (const auto* error = std::get_if<ServiceError>(&result)) {
    if (error->code == contract::ErrorCode::Unavailable &&
        error->category == contract::ErrorCategory::Capacity)
      return events::Outcome::Overloaded;
    if (error->code == contract::ErrorCode::Unavailable &&
        error->category == contract::ErrorCategory::Dependency)
      return events::Outcome::Unavailable;
    if (error->code == contract::ErrorCode::InvalidArgument) return events::Outcome::Invalid;
    if (error->code == contract::ErrorCode::Unauthenticated)
      return events::Outcome::Unauthenticated;
    return events::Outcome::Error;
  }
  return EventOutcome(std::get<ValidatedAuthorityDecision>(result).outcome());
}

bool PublishResponded(events::EventRecorder::ProducerHandle& producer,
                      events::EventRecorder::EventReservation&& reservation,
                      platform::IClock& clock, const AuthorizedOperation& operation,
                      events::Outcome outcome) noexcept {
  try {
    if (!clock.Healthy()) return false;
    auto sample = clock.Now();
    const auto* timestamp = std::get_if<platform::MonoNanos>(&sample);
    if (timestamp == nullptr || !clock.Healthy()) return false;
    events::EventV1 event;
    event.stage = events::Stage::Responded;
    event.outcome = outcome;
    std::transform(operation.attempt_id().begin(), operation.attempt_id().end(),
        event.attempt_id.begin(), [](char value) {
          return static_cast<std::uint8_t>(static_cast<unsigned char>(value));
        });
    event.timestamp_ns = timestamp->value;
    event.cost_units = operation.cost_units();
    return producer.Publish(std::move(reservation), event) == events::RecorderError::None;
  } catch (...) {
    return false;
  }
}

grpc::Status StatusOrApplicationError(const ServiceError& error,
                                      rateguard::v1::AdmissionDecision& response) {
  const auto outcome = rpc::ApplicationDecisionOutcome(error);
  if (outcome) {
    response.set_outcome(*outcome == rateguard::v1::DECISION_OUTCOME_OVERLOADED
        ? rateguard::v1::DECISION_OUTCOME_OVERLOADED
        : rateguard::v1::DECISION_OUTCOME_UNAVAILABLE);
    return grpc::Status::OK;
  }
  return rpc::ToGrpcStatus(error);
}

bool GateMatchesRegistry(const supervisor::EpochCandidate& candidate,
                         const security::CertificateRegistry& registry,
                         std::uint32_t slot,
                         const policy::Id16& incarnation) noexcept {
  if (candidate.epoch_id != registry.epoch_id() ||
      candidate.authority_incarnation != registry.authority_incarnation() ||
      candidate.policy_digest != registry.policy_digest()) return false;
  bool authority_found = false;
  bool replica_found = false;
  for (const auto& participant : candidate.participants) {
    if (participant.role == supervisor::ParticipantRole::Authority &&
        participant.incarnation == registry.authority_incarnation())
      authority_found = true;
    if (participant.role == supervisor::ParticipantRole::Replica &&
        participant.slot_id == slot && participant.incarnation == incarnation)
      replica_found = true;
  }
  return authority_found && replica_found;
}

}  // namespace

struct AdmissionService::Impl final {
  Impl(std::shared_ptr<const security::CertificateRegistry> registry_value,
       security::PeerAuthenticator authenticator_value,
       security::AuthorizationResolver resolver_value,
       IAuthorityClient& client_value, platform::IClock& clock_value,
       supervisor::EpochGate& gate_value,
       events::EventRecorder::ProducerHandle&& producer_value) noexcept
      : registry(std::move(registry_value)), authenticator(std::move(authenticator_value)),
        resolver(std::move(resolver_value)), authority_client(client_value), clock(clock_value),
        gate(gate_value), producer(std::move(producer_value)) {}

  std::shared_ptr<const security::CertificateRegistry> registry;
  security::PeerAuthenticator authenticator;
  security::AuthorizationResolver resolver;
  IAuthorityClient& authority_client;
  platform::IClock& clock;
  supervisor::EpochGate& gate;
  events::EventRecorder::ProducerHandle producer;
  std::atomic<std::uint32_t> active_handlers{0};
  std::atomic<std::uint32_t> pending_calls{0};
  std::atomic_bool events_sealed{false};
  std::atomic_bool event_history_incomplete{false};
};

AdmissionService::AdmissionService(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}
AdmissionService::~AdmissionService() = default;

std::variant<std::unique_ptr<AdmissionService>, AdmissionServiceCreateFailure>
AdmissionService::Create(
    std::shared_ptr<const security::CertificateRegistry> registry,
    security::ITrustedWallClock& trusted_wall_clock,
    IAuthorityClient& authority_client, platform::IClock& monotonic_clock,
    supervisor::EpochGate& gate,
    events::EventRecorder::ProducerHandle&& event_producer) noexcept {
  if (!registry || registry->policy().mode() != policy::Mode::Strict)
    return AdmissionServiceCreateFailure::InvalidRegistryBinding;
  if (authority_client.registry().get() != registry.get())
    return AdmissionServiceCreateFailure::InvalidRegistryBinding;

  const auto* local_certificate = registry->Find(authority_client.local_uri());
  const auto* authority_certificate = registry->Find(authority_client.authority_uri());
  if (local_certificate == nullptr || authority_certificate == nullptr ||
      local_certificate->peer.role != security::PeerRole::kReplica ||
      authority_certificate->peer.role != security::PeerRole::kAuthority)
    return AdmissionServiceCreateFailure::InvalidLocalReplica;

  const auto* principal = registry->policy().FindPrincipal(authority_client.local_uri());
  if (principal == nullptr || principal->role != policy::PrincipalRole::Replica ||
      !principal->slot_id || *principal->slot_id != authority_client.replica_slot())
    return AdmissionServiceCreateFailure::InvalidLocalReplica;
  const auto slot = std::find_if(registry->policy().replica_slots().begin(),
      registry->policy().replica_slots().end(), [&](const policy::ReplicaSlot& item) {
        return item.slot_id == authority_client.replica_slot();
      });
  if (slot == registry->policy().replica_slots().end() ||
      slot->incarnation_id != authority_client.replica_incarnation())
    return AdmissionServiceCreateFailure::InvalidLocalReplica;

  const auto& candidate = gate.candidate();
  if (!GateMatchesRegistry(candidate, *registry, authority_client.replica_slot(),
                           authority_client.replica_incarnation()))
    return AdmissionServiceCreateFailure::GateBindingMismatch;
  if (event_producer.owner() != events::ProducerOwner::Replica ||
      event_producer.producer_index() != authority_client.replica_slot() ||
      event_producer.epoch_id() != registry->epoch_id() ||
      event_producer.policy_digest() != registry->policy_digest())
    return AdmissionServiceCreateFailure::EventProducerBindingMismatch;

  try {
    if (!monotonic_clock.Healthy())
      return AdmissionServiceCreateFailure::GateBindingMismatch;
    auto clock_provenance = monotonic_clock.Provenance();
    const auto* clock_identity = std::get_if<platform::ClockIdentity>(&clock_provenance);
    if (clock_identity == nullptr || !monotonic_clock.Healthy() ||
        !(*clock_identity == candidate.clock_identity))
      return AdmissionServiceCreateFailure::GateBindingMismatch;
    auto resolver_result = security::AuthorizationResolver::Create(registry, trusted_wall_clock);
    if (std::holds_alternative<security::AuthorizationFailure>(resolver_result))
      return AdmissionServiceCreateFailure::InvalidRegistryBinding;
    auto resolver = std::get<security::AuthorizationResolver>(std::move(resolver_result));
    security::PeerAuthenticator authenticator(registry, trusted_wall_clock);
    auto impl = std::make_unique<Impl>(std::move(registry), std::move(authenticator),
        std::move(resolver), authority_client, monotonic_clock, gate,
        std::move(event_producer));
    return std::unique_ptr<AdmissionService>(new AdmissionService(std::move(impl)));
  } catch (const std::bad_alloc&) {
    return AdmissionServiceCreateFailure::AllocationFailure;
  } catch (...) {
    return AdmissionServiceCreateFailure::InvalidRegistryBinding;
  }
}

AdmissionFinalizeResult AdmissionService::SealEvents() noexcept {
  if (!impl_) return AdmissionFinalizeResult::RecorderFailure;
  if (impl_->gate.phase() == supervisor::EpochPhase::Active)
    return AdmissionFinalizeResult::ActiveEpoch;
  bool expected = false;
  if (!impl_->events_sealed.compare_exchange_strong(expected, true,
          std::memory_order_acq_rel, std::memory_order_acquire))
    return AdmissionFinalizeResult::AlreadyFinalized;
  if (impl_->active_handlers.load(std::memory_order_acquire) != 0) {
    impl_->events_sealed.store(false, std::memory_order_release);
    return AdmissionFinalizeResult::Busy;
  }
  const auto result = impl_->event_history_incomplete.load(std::memory_order_acquire)
      ? impl_->producer.SealIncomplete() : impl_->producer.Seal();
  if (result != events::RecorderError::None)
    return AdmissionFinalizeResult::RecorderFailure;
  return impl_->event_history_incomplete.load(std::memory_order_acquire)
      ? AdmissionFinalizeResult::SealedIncomplete
      : AdmissionFinalizeResult::SealedComplete;
}

grpc::Status AdmissionService::CheckAdmission(
    grpc::ServerContext* context,
    const rateguard::v1::CheckAdmissionRequest* request,
    rateguard::v1::AdmissionDecision* response) {
  if (context == nullptr || request == nullptr || response == nullptr || !impl_)
    return {grpc::StatusCode::INTERNAL, "invalid RPC handler state"};
  response->Clear();
  if (!rpc::BindDecisionEnvelope(*response, *impl_->registry, *request))
    return {grpc::StatusCode::INVALID_ARGUMENT, "invalid request"};
  if (impl_->events_sealed.load(std::memory_order_acquire))
    return {grpc::StatusCode::UNAVAILABLE, "service is sealed"};
  InFlightLease active_handler(impl_->active_handlers);
  if (!active_handler.acquired())
    return {grpc::StatusCode::UNAVAILABLE, "service is busy"};
  if (impl_->events_sealed.load(std::memory_order_acquire))
    return {grpc::StatusCode::UNAVAILABLE, "service is sealed"};

  const auto context_auth = context->auth_context();
  if (!context_auth)
    return {grpc::StatusCode::UNAUTHENTICATED, "authentication required"};
  auto authenticated = impl_->authenticator.Authenticate(*context_auth);
  if (auto* failure = std::get_if<security::PeerAuthFailure>(&authenticated)) {
    const auto error = rpc::ToServiceError(*failure);
    if (const auto outcome = rpc::ApplicationDecisionOutcome(error)) {
      response->set_outcome(*outcome);
      return grpc::Status::OK;
    }
    return rpc::ToGrpcStatus(error);
  }
  const auto& peer = std::get<security::AuthenticatedPeer>(authenticated);

  auto authorization = impl_->resolver.Resolve(peer, security::RpcMethod::AdapterCheckAdmission,
                                                *request);
  if (auto* failure = std::get_if<security::AuthorizationFailure>(&authorization)) {
    const auto error = rpc::ToServiceError(*failure);
    if (const auto outcome = rpc::ApplicationDecisionOutcome(error)) {
      response->set_outcome(*outcome);
      return grpc::Status::OK;
    }
    return rpc::ToGrpcStatus(error);
  }
  const auto authorized = std::get<AuthorizedOperation>(std::move(authorization));
  if (!rpc::BindDecisionEnvelope(*response, authorized))
    return {grpc::StatusCode::UNAVAILABLE, "response preparation failed"};

  if (impl_->events_sealed.load(std::memory_order_acquire)) {
    impl_->event_history_incomplete.store(true, std::memory_order_release);
    response->set_outcome(rateguard::v1::DECISION_OUTCOME_UNAVAILABLE);
    return grpc::Status::OK;
  }
  auto reservation_result = impl_->producer.Reserve();
  if (auto* error = std::get_if<events::RecorderError>(&reservation_result)) {
    (void)error;
    impl_->event_history_incomplete.store(true, std::memory_order_release);
    response->set_outcome(rateguard::v1::DECISION_OUTCOME_UNAVAILABLE);
    return grpc::Status::OK;
  }
  auto reservation = std::move(std::get<events::EventRecorder::EventReservation>(
      reservation_result));

  PendingLease pending(impl_->pending_calls);
  if (!pending.acquired()) {
    const bool published = PublishResponded(impl_->producer, std::move(reservation),
        impl_->clock, authorized, events::Outcome::Overloaded);
    if (!published) {
      impl_->event_history_incomplete.store(true, std::memory_order_release);
      response->set_outcome(rateguard::v1::DECISION_OUTCOME_UNAVAILABLE);
    } else {
      response->set_outcome(rateguard::v1::DECISION_OUTCOME_OVERLOADED);
    }
    return grpc::Status::OK;
  }

  auto gate_permit = impl_->gate.TryAcquireCommitPermit(authorized.epoch_id());
  if (std::holds_alternative<supervisor::GateError>(gate_permit)) {
    const bool published = PublishResponded(impl_->producer, std::move(reservation),
        impl_->clock, authorized, events::Outcome::Unavailable);
    if (!published)
      impl_->event_history_incomplete.store(true, std::memory_order_release);
    response->set_outcome(rateguard::v1::DECISION_OUTCOME_UNAVAILABLE);
    return grpc::Status::OK;
  }
  auto commit_permit = std::move(std::get<supervisor::CommitLease>(gate_permit));
  (void)commit_permit;

  const platform::MonoNanos original_caller_deadline{request->caller_deadline_mono_ns()};
  const auto deadline = rpc::CaptureAuthorityDeadline(*context,impl_->clock,original_caller_deadline);
  if (const auto* failure = std::get_if<ServiceError>(&deadline)) {
    const auto outcome = rpc::ApplicationDecisionOutcome(*failure);
    const auto event_outcome = outcome &&
        *outcome == rateguard::v1::DECISION_OUTCOME_OVERLOADED
        ? events::Outcome::Overloaded : events::Outcome::Unavailable;
    const bool published = PublishResponded(impl_->producer, std::move(reservation),
        impl_->clock, authorized, event_outcome);
    if (!published) impl_->event_history_incomplete.store(true, std::memory_order_release);
    if (outcome) {
      response->set_outcome(*outcome);
      return grpc::Status::OK;
    }
    return rpc::ToGrpcStatus(*failure);
  }

  std::atomic_bool cancelled{context->IsCancelled()};
  const auto result = impl_->authority_client.Check(authorized,
      std::get<platform::MonoNanos>(deadline),original_caller_deadline,context->deadline(),cancelled);

  events::Outcome event_outcome = EventOutcome(result);
  grpc::Status final_status = grpc::Status::OK;
  std::uint64_t retry_delay_value = 0;
  bool retry_delay_present = false;
  rateguard::v1::DecisionOutcome wire_outcome = rateguard::v1::DECISION_OUTCOME_UNAVAILABLE;

  if (const auto* service_error = std::get_if<ServiceError>(&result)) {
    // Caller uncertainty is an observed terminal outcome, not a missing event.
    // Publish it below; the independent checker must reconcile it with the
    // complete authority history/journal. Missing evidence at any owner still
    // invalidates the run, and actual response-publication failure seals this
    // producer incomplete. An uncertain result never authorizes forwarding.
    final_status = StatusOrApplicationError(*service_error, *response);
    const auto outcome = rpc::ApplicationDecisionOutcome(*service_error);
    if (outcome) {
      wire_outcome = *outcome;
      final_status = grpc::Status::OK;
    }
  } else {
    const auto& decision = std::get<ValidatedAuthorityDecision>(result);
    if (!SameAuthorization(authorized, decision.operation())) {
      final_status = {grpc::StatusCode::UNAUTHENTICATED, "authority binding mismatch"};
      event_outcome = events::Outcome::Error;
    } else {
      wire_outcome = static_cast<rateguard::v1::DecisionOutcome>(decision.outcome());
      if (decision.retry_delay_ns()) {
        retry_delay_value = *decision.retry_delay_ns();
        retry_delay_present = true;
      }
    }
  }

  // Recheck the peer and policy at the response boundary. The downstream
  // outcome may be committed even if this caller-visible response is denied.
  if (final_status.ok()) {
    if (context->IsCancelled()) {
      final_status = {grpc::StatusCode::CANCELLED, "request cancelled"};
      event_outcome = events::Outcome::Error;
    } else if (context->deadline() <= std::chrono::system_clock::now()) {
      final_status = {grpc::StatusCode::DEADLINE_EXCEEDED, "deadline exceeded"};
      event_outcome = events::Outcome::Error;
    } else if (impl_->gate.phase() != supervisor::EpochPhase::Active) {
      wire_outcome = rateguard::v1::DECISION_OUTCOME_UNAVAILABLE;
      retry_delay_present = false;
      event_outcome = events::Outcome::Unavailable;
    } else {
      const auto latest_auth = context->auth_context();
      if (!latest_auth) {
        final_status = {grpc::StatusCode::UNAUTHENTICATED, "authentication required"};
        event_outcome = events::Outcome::Unauthenticated;
      } else {
        auto latest_peer = impl_->authenticator.Authenticate(*latest_auth);
        if (auto* failure = std::get_if<security::PeerAuthFailure>(&latest_peer)) {
          const auto error = rpc::ToServiceError(*failure);
          const auto app = rpc::ApplicationDecisionOutcome(error);
          if (app) {
            wire_outcome = *app;
            retry_delay_present = false;
            event_outcome = *app == rateguard::v1::DECISION_OUTCOME_OVERLOADED
                ? events::Outcome::Overloaded : events::Outcome::Unavailable;
          } else {
            final_status = rpc::ToGrpcStatus(error);
            event_outcome = EventOutcome(AuthorityClientResult{error});
          }
        } else {
          auto latest_authorization = impl_->resolver.Resolve(
              std::get<security::AuthenticatedPeer>(latest_peer),
              security::RpcMethod::AdapterCheckAdmission, *request);
          if (auto* failure =
                  std::get_if<security::AuthorizationFailure>(&latest_authorization)) {
            const auto error = rpc::ToServiceError(*failure);
            const auto app = rpc::ApplicationDecisionOutcome(error);
            if (app) {
              wire_outcome = *app;
              retry_delay_present = false;
              event_outcome = *app == rateguard::v1::DECISION_OUTCOME_OVERLOADED
                  ? events::Outcome::Overloaded : events::Outcome::Unavailable;
            } else {
              final_status = rpc::ToGrpcStatus(error);
              event_outcome = EventOutcome(AuthorityClientResult{error});
            }
          } else if (!SameAuthorization(authorized,
                        std::get<AuthorizedOperation>(latest_authorization))) {
            final_status = {grpc::StatusCode::UNAUTHENTICATED, "identity changed"};
            event_outcome = events::Outcome::Unauthenticated;
          }
        }
      }
    }
  }

  if (!PublishResponded(impl_->producer, std::move(reservation), impl_->clock,
                       authorized, event_outcome)) {
    impl_->event_history_incomplete.store(true, std::memory_order_release);
    if (final_status.ok()) {
      wire_outcome = rateguard::v1::DECISION_OUTCOME_UNAVAILABLE;
      retry_delay_present = false;
    }
  }
  if (!final_status.ok()) return final_status;
  response->set_outcome(wire_outcome);
  if (retry_delay_present && wire_outcome == rateguard::v1::DECISION_OUTCOME_LIMITED)
    response->set_retry_delay_ns(retry_delay_value);
  else
    response->clear_retry_delay_ns();
  return grpc::Status::OK;
}

}  // namespace rateguard::admission
