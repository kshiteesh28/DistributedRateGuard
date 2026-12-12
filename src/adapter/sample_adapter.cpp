#include "adapter/sample_adapter.h"

#include "adapter/trusted_request_context.h"
#include "backend/protected_backend.h"
#include "rateguard/v1/error_contract.h"

#include <algorithm>
#include <limits>
#include <mutex>
#include <utility>

namespace rateguard::adapter {
namespace {
template <std::size_t N>
bool BytesMatch(const std::string& bytes, const std::array<std::uint8_t, N>& expected) noexcept {
  if (bytes.size() != N) return false;
  for (std::size_t i = 0; i != N; ++i)
    if (static_cast<unsigned char>(bytes[i]) != expected[i]) return false;
  return true;
}
template <std::size_t N>
void SetBytes(std::string* bytes, const std::array<std::uint8_t, N>& value) {
  bytes->assign(reinterpret_cast<const char*>(value.data()), value.size());
}
AdapterResult Result(AdapterOutcome outcome, const events::AttemptId& id = {}) noexcept {
  AdapterResult result;
  result.outcome = outcome;
  result.attempt_id = id;
  switch (outcome) {
    case AdapterOutcome::Forwarded: result.http_status = 200; break;
    case AdapterOutcome::Limited: result.http_status = 429; break;
    case AdapterOutcome::Invalid: result.http_status = 400; break;
    case AdapterOutcome::Unauthenticated: result.http_status = 401; break;
    case AdapterOutcome::Forbidden: result.http_status = 403; break;
    case AdapterOutcome::DeadlineExceeded: result.http_status = 504; break;
    case AdapterOutcome::Cancelled: result.http_status = 499; break;
    case AdapterOutcome::BackendFailure: result.http_status = 502; break;
    default: result.http_status = 503; break;
  }
  return result;
}
events::Outcome EventOutcome(AdapterOutcome outcome) noexcept {
  switch (outcome) {
    case AdapterOutcome::Forwarded: return events::Outcome::Allow;
    case AdapterOutcome::Limited: return events::Outcome::Limited;
    case AdapterOutcome::Overloaded: return events::Outcome::Overloaded;
    case AdapterOutcome::Invalid: return events::Outcome::Invalid;
    case AdapterOutcome::Unauthenticated: return events::Outcome::Unauthenticated;
    default: return events::Outcome::Unavailable;
  }
}
AdmissionTerminalOutcome MeasurementOutcome(AdapterOutcome outcome) noexcept {
  switch (outcome) {
    case AdapterOutcome::Forwarded: return AdmissionTerminalOutcome::Allow;
    case AdapterOutcome::Limited: return AdmissionTerminalOutcome::Limited;
    case AdapterOutcome::Overloaded: return AdmissionTerminalOutcome::Overloaded;
    case AdapterOutcome::Invalid: return AdmissionTerminalOutcome::Invalid;
    case AdapterOutcome::Unauthenticated: return AdmissionTerminalOutcome::Unauthenticated;
    case AdapterOutcome::Forbidden: return AdmissionTerminalOutcome::Forbidden;
    case AdapterOutcome::DeadlineExceeded: return AdmissionTerminalOutcome::DeadlineExceeded;
    case AdapterOutcome::Cancelled: return AdmissionTerminalOutcome::Cancelled;
    case AdapterOutcome::IncompleteHistory: return AdmissionTerminalOutcome::IncompleteHistory;
    default: return AdmissionTerminalOutcome::Unavailable;
  }
}

bool ValidDecision(const rateguard::v1::AdmissionDecision& response,
                   const security::CertificateRegistry& registry,
                   const events::AttemptId& attempt) noexcept {
  const auto mode = registry.policy().mode() == policy::Mode::Strict
      ? rateguard::v1::ADMISSION_MODE_STRICT : rateguard::v1::ADMISSION_MODE_CREDIT;
  if (response.mode() != mode || !BytesMatch(response.epoch_id(), registry.epoch_id()) ||
      !BytesMatch(response.policy_digest(), registry.policy_digest()) ||
      !BytesMatch(response.attempt_id(), attempt)) return false;
  switch (response.outcome()) {
    case rateguard::v1::DECISION_OUTCOME_LIMITED: return true;
    case rateguard::v1::DECISION_OUTCOME_ALLOW:
    case rateguard::v1::DECISION_OUTCOME_UNAVAILABLE:
    case rateguard::v1::DECISION_OUTCOME_OVERLOADED:
      return !response.has_retry_delay_ns();
    default: return false;
  }
}
}  // namespace

struct SampleAdapter::Impl final {
  Impl(std::shared_ptr<const security::CertificateRegistry> registry_value,
       security::PinnedPeerRpcClient client_value, std::string uri_value,
       std::uint64_t ordinal_value, platform::IClock& clock_value,
       supervisor::EpochGate& gate_value, events::EventRecorder::ProducerHandle&& producer_value)
      : registry(std::move(registry_value)), client(std::move(client_value)),
        adapter_uri(std::move(uri_value)), ordinal(ordinal_value), clock(clock_value),
        gate(gate_value), producer(std::move(producer_value)) {}
  std::shared_ptr<const security::CertificateRegistry> registry;
  security::PinnedPeerRpcClient client;
  std::string adapter_uri;
  std::uint64_t ordinal;
  platform::IClock& clock;
  supervisor::EpochGate& gate;
  events::EventRecorder::ProducerHandle producer;
  std::mutex lifecycle;
  std::size_t handlers{0};
  std::uint64_t next_attempt{1};
  bool exhausted{false};
  bool sealed{false};
  std::atomic<bool> incomplete{false};

  std::optional<platform::MonoNanos> Now() noexcept {
    try {
      if (!clock.Healthy()) return std::nullopt;
      auto identity = clock.Provenance();
      const auto* provenance = std::get_if<platform::ClockIdentity>(&identity);
      if (!provenance || *provenance != gate.candidate().clock_identity) return std::nullopt;
      auto sample = clock.Now();
      const auto* now = std::get_if<platform::MonoNanos>(&sample);
      if (!now || !clock.Healthy()) return std::nullopt;
      return *now;
    } catch (...) { return std::nullopt; }
  }
  bool Publish(events::EventRecorder::EventReservation&& reservation,
               events::Stage stage, events::Outcome outcome, const events::AttemptId& id,
               std::uint64_t cost, platform::MonoNanos now) noexcept {
    const events::EventV1 event{stage, outcome, id, now.value, cost};
    const bool ok = producer.Publish(std::move(reservation), event) == events::RecorderError::None;
    if (!ok) incomplete.store(true, std::memory_order_release);
    return ok;
  }
};

SampleAdapter::SampleAdapter(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
SampleAdapter::~SampleAdapter() = default;

std::variant<std::unique_ptr<SampleAdapter>, AdapterCreateFailure> SampleAdapter::Create(
    SampleAdapterConfig config, std::shared_ptr<const security::CertificateRegistry> registry,
    security::ITrustedWallClock& wall_clock, platform::IClock& clock,
    supervisor::EpochGate& gate, events::EventRecorder::ProducerHandle&& producer) noexcept {
  try {
    if (!registry) return AdapterCreateFailure::InvalidRegistryBinding;
    const auto& candidate = gate.candidate();
    if (candidate.epoch_id != registry->epoch_id() ||
        candidate.authority_incarnation != registry->authority_incarnation() ||
        candidate.policy_digest != registry->policy_digest())
      return AdapterCreateFailure::GateBindingMismatch;
    if (config.client.purpose != security::ClientCallPurpose::AdapterToReplicaAdmission)
      return AdapterCreateFailure::InvalidClientBinding;
    const auto* local = registry->policy().FindPrincipal(config.client.local_uri);
    const auto* remote = registry->policy().FindPrincipal(config.client.expected_server_uri);
    if (!local || local->role != policy::PrincipalRole::Adapter ||
        !remote || remote->role != policy::PrincipalRole::Replica ||
        !remote->slot_id || *remote->slot_id != config.expected_replica_slot)
      return AdapterCreateFailure::InvalidClientBinding;
    bool policy_slot = false, gate_slot = false, participant = false;
    std::uint64_t ordinal = 1;
    for (const auto& slot : registry->policy().replica_slots())
      if (slot.slot_id == config.expected_replica_slot &&
          slot.incarnation_id == config.expected_replica_incarnation) policy_slot = true;
    for (const auto& entry : candidate.participants) {
      if (entry.role == supervisor::ParticipantRole::Replica &&
          entry.slot_id == config.expected_replica_slot &&
          entry.incarnation == config.expected_replica_incarnation) gate_slot = true;
      if (entry.role == supervisor::ParticipantRole::Adapter) {
        if (entry.participant_id == config.adapter_participant_id) participant = true;
        if (entry.participant_id < config.adapter_participant_id) ++ordinal;
      }
    }
    if (!participant) return AdapterCreateFailure::InvalidParticipant;
    if (!policy_slot || !gate_slot) return AdapterCreateFailure::GateBindingMismatch;
    if (producer.owner() != events::ProducerOwner::Adapter ||
        producer.epoch_id() != registry->epoch_id() ||
        producer.policy_digest() != registry->policy_digest())
      return AdapterCreateFailure::EventProducerBindingMismatch;
    if (!clock.Healthy()) return AdapterCreateFailure::ClockBindingMismatch;
    auto provenance = clock.Provenance();
    const auto* identity = std::get_if<platform::ClockIdentity>(&provenance);
    if (!identity || *identity != candidate.clock_identity || !clock.Healthy())
      return AdapterCreateFailure::ClockBindingMismatch;
    const auto uri = config.client.local_uri;
    auto client = security::PinnedPeerRpcClient::Create(std::move(config.client), registry, wall_clock);
    if (std::holds_alternative<security::PinnedClientFactoryFailure>(client))
      return AdapterCreateFailure::ClientConstructionFailed;
    auto impl = std::make_unique<Impl>(std::move(registry),
        std::get<security::PinnedPeerRpcClient>(std::move(client)), uri, ordinal,
        clock, gate, std::move(producer));
    return std::unique_ptr<SampleAdapter>(new SampleAdapter(std::move(impl)));
  } catch (...) { return AdapterCreateFailure::AllocationFailure; }
}

std::variant<security::ClientCallGuardPassed, security::ClientCallGuardFailure>
SampleAdapter::PrepareConnection(std::chrono::system_clock::time_point deadline) const noexcept {
  return impl_->client.PrepareConnection(deadline);
}

AdapterResult SampleAdapter::Handle(const TrustedRequestContext& context, MonoDeadline deadline,
    std::chrono::system_clock::time_point system_deadline, const std::atomic<bool>& cancelled,
    backend::IProtectedBackend& backend) noexcept {
  const auto receipt = impl_->Now();
  events::AttemptId id{};
  {
    std::lock_guard lock(impl_->lifecycle);
    if (impl_->sealed || impl_->exhausted) return Result(AdapterOutcome::Unavailable);
    if (impl_->handlers >= kMaxActiveAdapterAttempts) return Result(AdapterOutcome::Overloaded);
    ++impl_->handlers;
    const auto counter = impl_->next_attempt;
    if (counter == std::numeric_limits<std::uint64_t>::max()) impl_->exhausted = true;
    else ++impl_->next_attempt;
    for (std::size_t i = 0; i != 8; ++i) {
      id[i] = static_cast<std::uint8_t>(impl_->ordinal >> ((7 - i) * 8));
      id[i + 8] = static_cast<std::uint8_t>(counter >> ((7 - i) * 8));
    }
  }
  return HandleAcquired(id,context,deadline,system_deadline,cancelled,backend,receipt);
}

std::variant<PreparedAdapterAttempt,AdapterOutcome> SampleAdapter::BeginAttempt(
    const TrustedRequestContext& context) noexcept {
  std::lock_guard lock(impl_->lifecycle);
  if(impl_->sealed || impl_->exhausted) return AdapterOutcome::Unavailable;
  if(context.registry().get()!=impl_->registry.get() || context.adapter_uri()!=impl_->adapter_uri ||
      !impl_->registry->policy().IsAuthorized(impl_->adapter_uri,policy::PrincipalRole::Adapter,
                                           context.tenant_id(),context.operation_id()))
    return AdapterOutcome::Forbidden;
  events::AttemptId id{};
  const auto counter=impl_->next_attempt;
  if(counter==std::numeric_limits<std::uint64_t>::max()) impl_->exhausted=true;
  else ++impl_->next_attempt;
  for(std::size_t i=0;i<8;++i){
    id[i]=static_cast<std::uint8_t>(impl_->ordinal>>((7-i)*8));
    id[i+8]=static_cast<std::uint8_t>(counter>>((7-i)*8));
  }
  return PreparedAdapterAttempt(impl_.get(),id,context);
}

AdapterResult SampleAdapter::HandlePrepared(PreparedAdapterAttempt&& prepared,
    MonoDeadline deadline,std::chrono::system_clock::time_point system_deadline,
    const std::atomic<bool>& cancelled,backend::IProtectedBackend& backend) noexcept {
  const auto receipt = impl_->Now();
  if(prepared.owner_!=impl_.get()) return Result(AdapterOutcome::Invalid);
  prepared.owner_=nullptr;
  {
    std::lock_guard lock(impl_->lifecycle);
    if(impl_->sealed) return Result(AdapterOutcome::Unavailable,prepared.id_);
    if(impl_->handlers>=kMaxActiveAdapterAttempts) return Result(AdapterOutcome::Overloaded,prepared.id_);
    ++impl_->handlers;
  }
  return HandleAcquired(prepared.id_,prepared.context_,deadline,system_deadline,cancelled,backend,receipt);
}

AdapterResult SampleAdapter::HandleAcquired(const events::AttemptId& id,
    const TrustedRequestContext& context,MonoDeadline deadline,
    std::chrono::system_clock::time_point system_deadline,const std::atomic<bool>& cancelled,
    backend::IProtectedBackend& backend,std::optional<platform::MonoNanos> receipt) noexcept {
  struct HandlerLease final {
    Impl& impl;
    ~HandlerLease() { std::lock_guard lock(impl.lifecycle); --impl.handlers; }
  } handler{*impl_};
  ForwardAttempt attempt(id, deadline);
  std::optional<AdmissionMeasurement> measurement;
  auto finish = [&](AdapterOutcome outcome) {
    auto result = Result(outcome, id);
    // Error paths before a Received reservation still retain a real sample
    // when available; missing owner history independently invalidates the run.
    if (!measurement && receipt) {
      const auto now = impl_->Now();
      if (now && now->value >= receipt->value)
        measurement = AdmissionMeasurement(receipt->value, now->value, MeasurementOutcome(outcome));
    }
    result.admission_measurement = measurement;
    return result;
  };
  try {
    if (context.registry().get() != impl_->registry.get() ||
        context.adapter_uri() != impl_->adapter_uri ||
        !impl_->registry->policy().IsAuthorized(impl_->adapter_uri, policy::PrincipalRole::Adapter,
                                              context.tenant_id(), context.operation_id()))
      return finish(AdapterOutcome::Forbidden);
    const auto* tenant = impl_->registry->policy().FindTenant(context.tenant_id());
    const auto* operation = tenant ? tenant->FindOperation(context.operation_id()) : nullptr;
    if (!operation || operation->cost_units != context.cost_units())
      return finish(AdapterOutcome::Invalid);
    auto received_result = impl_->producer.Reserve();
    if (std::holds_alternative<events::RecorderError>(received_result)) {
      impl_->incomplete.store(true, std::memory_order_release);
      return finish(AdapterOutcome::IncompleteHistory);
    }
    auto received = std::move(std::get<events::EventRecorder::EventReservation>(received_result));
    auto terminal = [&](AdapterOutcome outcome) {
      attempt.Fail();
      const auto now = impl_->Now();
      if (!now || !impl_->Publish(std::move(received), events::Stage::Received,
              EventOutcome(outcome), id, context.cost_units(), *now)) {
        impl_->incomplete.store(true, std::memory_order_release);
        return finish(AdapterOutcome::IncompleteHistory);
      }
      if (receipt && now->value >= receipt->value)
        measurement = AdmissionMeasurement(receipt->value, now->value, MeasurementOutcome(outcome));
      return finish(outcome);
    };
    auto now = impl_->Now();
    if (!now) return terminal(AdapterOutcome::Unavailable);
    if (cancelled.load(std::memory_order_acquire)) return terminal(AdapterOutcome::Cancelled);
    if (now->value >= deadline.at.value || system_deadline <= std::chrono::system_clock::now())
      return terminal(AdapterOutcome::DeadlineExceeded);
    auto permit_result = impl_->gate.TryAcquireCommitPermit(impl_->registry->epoch_id());
    if (std::holds_alternative<supervisor::GateError>(permit_result))
      return terminal(AdapterOutcome::Unavailable);
    auto permit = std::move(std::get<supervisor::CommitLease>(permit_result));
    (void)permit;
    rateguard::v1::CheckAdmissionRequest request;
    request.set_tenant_id(std::string(context.tenant_id()));
    request.set_operation_id(std::string(context.operation_id()));
    SetBytes(request.mutable_attempt_id(), id);
    SetBytes(request.mutable_epoch_id(), impl_->registry->epoch_id());
    SetBytes(request.mutable_policy_digest(), impl_->registry->policy_digest());
    now = impl_->Now();
    if (!now) return terminal(AdapterOutcome::Unavailable);
    if (cancelled.load(std::memory_order_acquire)) return terminal(AdapterOutcome::Cancelled);
    if (now->value >= deadline.at.value) return terminal(AdapterOutcome::DeadlineExceeded);
    // The public adapter retains the caller's budget across both hops. The
    // separate replica-to-authority client owns the 20 ms internal wait cap.
    // Bound the unsigned nanosecond budget before any signed conversion, then
    // cap the addition by the remaining system duration to avoid overflow.
    const auto system_now = std::chrono::system_clock::now();
    if (system_deadline <= system_now) return terminal(AdapterOutcome::DeadlineExceeded);
    const auto remaining = std::min<std::uint64_t>(deadline.at.value - now->value,
        static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()));
    const auto monotonic_budget = std::chrono::duration_cast<std::chrono::system_clock::duration>(
        std::chrono::nanoseconds(static_cast<std::int64_t>(remaining)));
    const auto transport_budget = std::min(monotonic_budget, system_deadline - system_now);
    const auto rpc_deadline = system_now + transport_budget;
    auto call = impl_->client.CheckAdmission(request, rpc_deadline);
    if (std::holds_alternative<security::NotSent>(call)) return terminal(AdapterOutcome::Unavailable);
    const auto& invocation = std::get<security::Invoked<rateguard::v1::AdmissionDecision>>(call);
    if (!invocation.has_transport_status() || !invocation.transport_status()->ok())
      return terminal(AdapterOutcome::Unavailable);
    const auto& response = invocation.raw_response();
    if (!ValidDecision(response, *impl_->registry, id)) return terminal(AdapterOutcome::Unavailable);
    if (std::holds_alternative<security::ClientCallGuardFailure>(
            impl_->client.ValidateBeforeForward(invocation))) return terminal(AdapterOutcome::Unavailable);
    now = impl_->Now();
    if (!now) return terminal(AdapterOutcome::Unavailable);
    if (cancelled.load(std::memory_order_acquire)) return terminal(AdapterOutcome::Cancelled);
    if (now->value >= deadline.at.value || system_deadline <= std::chrono::system_clock::now())
      return terminal(AdapterOutcome::DeadlineExceeded);
    if (response.outcome() == rateguard::v1::DECISION_OUTCOME_LIMITED) {
      auto result = terminal(AdapterOutcome::Limited);
      if (result.outcome == AdapterOutcome::Limited && response.has_retry_delay_ns())
        result.retry_delay_ns = response.retry_delay_ns();
      return result;
    }
    if (response.outcome() == rateguard::v1::DECISION_OUTCOME_OVERLOADED)
      return terminal(AdapterOutcome::Overloaded);
    if (response.outcome() == rateguard::v1::DECISION_OUTCOME_UNAVAILABLE)
      return terminal(AdapterOutcome::Unavailable);
    if (!impl_->Publish(std::move(received), events::Stage::Received, events::Outcome::Allow,
                        id, context.cost_units(), *now)) {
      attempt.Fail();
      return finish(AdapterOutcome::IncompleteHistory);
    }
    if (receipt && now->value >= receipt->value)
      measurement = AdmissionMeasurement(receipt->value, now->value, AdmissionTerminalOutcome::Allow);
    // A forwarding slot is reserved only for a validated timely ALLOW. Denied
    // attempts have no synthetic Forwarded stage and consume no second slot.
    auto forwarded_result = impl_->producer.Reserve();
    if (std::holds_alternative<events::RecorderError>(forwarded_result)) {
      impl_->incomplete.store(true, std::memory_order_release);
      attempt.Fail();
      return finish(AdapterOutcome::IncompleteHistory);
    }
    auto forwarded = std::move(std::get<events::EventRecorder::EventReservation>(forwarded_result));
    if (std::holds_alternative<security::ClientCallGuardFailure>(
            impl_->client.ValidateBeforeForward(invocation))) {
      impl_->incomplete.store(true, std::memory_order_release);
      return finish(AdapterOutcome::IncompleteHistory);
    }
    {
      auto transition_result = impl_->gate.TryAcquireActiveTransition(impl_->registry->epoch_id());
      if (std::holds_alternative<supervisor::GateError>(transition_result)) {
        impl_->incomplete.store(true, std::memory_order_release);
        return finish(AdapterOutcome::IncompleteHistory);
      }
      auto transition = std::move(std::get<supervisor::ActiveTransitionGuard>(transition_result));
      (void)transition;
      // Only local clock/deadline/cancel checks and the CAS run under the gate
      // mutex. Clock implementations must not reenter this gate. Drain and the
      // ForwardStarted transition now have one serialized ordering.
      now = impl_->Now();
      if (!now || !attempt.TryStart(*now, true,
              cancelled.load(std::memory_order_acquire) ||
              system_deadline <= std::chrono::system_clock::now())) {
        impl_->incomplete.store(true, std::memory_order_release);
        return finish(AdapterOutcome::IncompleteHistory);
      }
    }
    if (!impl_->Publish(std::move(forwarded), events::Stage::Forwarded, events::Outcome::Allow,
                        id, context.cost_units(), *now))
      return finish(AdapterOutcome::IncompleteHistory);
    // Exactly one backend call; failure cannot refund quota or retry this attempt.
    const auto completion = backend.Forward(context, id, deadline.at);
    auto result = Result(completion.status == backend::BackendStatus::Completed
        ? AdapterOutcome::Forwarded : AdapterOutcome::BackendFailure, id);
    result.backend_invoked = true;
    result.admission_measurement = measurement;
    if (completion.status == backend::BackendStatus::RecorderFailure) {
      impl_->incomplete.store(true, std::memory_order_release);
      result.outcome = AdapterOutcome::IncompleteHistory;
      result.http_status = 503;
    }
    return result;
  } catch (...) {
    attempt.Fail();
    impl_->incomplete.store(true, std::memory_order_release);
    return finish(AdapterOutcome::IncompleteHistory);
  }
}

AdapterFinalizeResult SampleAdapter::SealEvents() noexcept {
  std::lock_guard lock(impl_->lifecycle);
  if (impl_->sealed) return AdapterFinalizeResult::AlreadyFinalized;
  if (impl_->gate.phase() == supervisor::EpochPhase::Active) return AdapterFinalizeResult::ActiveEpoch;
  if (impl_->handlers != 0) return AdapterFinalizeResult::Busy;
  const bool incomplete = impl_->incomplete.load(std::memory_order_acquire);
  const auto status = incomplete ? impl_->producer.SealIncomplete() : impl_->producer.Seal();
  if (status != events::RecorderError::None) return AdapterFinalizeResult::RecorderFailure;
  impl_->sealed = true;
  return incomplete ? AdapterFinalizeResult::SealedIncomplete : AdapterFinalizeResult::SealedComplete;
}
}  // namespace rateguard::adapter

