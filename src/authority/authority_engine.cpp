#include "authority/authority_engine.h"

#include "policy/canonical_codec.h"
#include "policy/policy_loader.h"

#include <algorithm>
#include <limits>
#include <mutex>
#include <new>
#include <utility>
#include <vector>

namespace rateguard::authority {
namespace detail {

struct TenantState final {
  explicit TenantState(const policy::TenantPolicy* p) : policy(p) {}
  std::mutex mutex;
  const policy::TenantPolicy* policy{};
  supervisor::witness_v1::BucketImage image;
  supervisor::witness_v1::Digest state_hash{};
  std::shared_ptr<const supervisor::witness_v1::StrictCommit> uncertain_commit;
  bool busy{false};
};

struct AuthorityEngineState final {
  std::mutex lifecycle_mutex;
  std::size_t active_calls{};
  std::atomic_bool finalizing_events{false};
  std::atomic_bool events_sealed{false};
  std::shared_ptr<const policy::PolicySnapshot> policy;
  supervisor::witness_v1::JournalHeader header;
  platform::ClockIdentity expected_clock{};
  platform::IClock* clock{};
  IStateWitness* witness{};
  supervisor::EpochGate* gate{};
  supervisor::OperationId drain_operation{};
  std::optional<events::EventRecorder::ProducerHandle> event_producer;
  std::vector<std::unique_ptr<TenantState>> tenants;
  std::atomic_bool draining{false};
  std::atomic<std::uint64_t> drain_record{0};
};

}  // namespace detail
namespace {
namespace witness = supervisor::witness_v1;
namespace contract = ::rateguard::v1::contract;
using contract::Commitment;
using contract::ErrorCategory;
using contract::ErrorCode;
using contract::RetryDisposition;

bool AllZero(const auto& bytes) noexcept {
  return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t b) { return b == 0; });
}

ServiceError MakeError(ErrorCategory category, ErrorCode code, Commitment commitment,
                        RetryDisposition retry = RetryDisposition::Never) noexcept {
  return {category, code, retry, commitment};
}
ServiceError InvalidError() noexcept {
  return MakeError(ErrorCategory::Input, ErrorCode::InvalidArgument, Commitment::NotCommitted);
}
ServiceError DependencyError(Commitment commitment) noexcept {
  return MakeError(ErrorCategory::Dependency, ErrorCode::Unavailable, commitment,
                   RetryDisposition::NewAttempt);
}
ServiceError CapacityError(Commitment commitment) noexcept {
  return MakeError(ErrorCategory::Capacity, ErrorCode::Unavailable, commitment);
}
ServiceError DeadlineError(Commitment commitment) noexcept {
  return MakeError(ErrorCategory::Deadline, ErrorCode::DeadlineExceeded, commitment);
}
ServiceError CancelledError(Commitment commitment) noexcept {
  return MakeError(ErrorCategory::Deadline, ErrorCode::Cancelled, commitment);
}
ServiceError InternalError(Commitment commitment) noexcept {
  return MakeError(ErrorCategory::Internal, ErrorCode::Internal, commitment);
}
bool CallerExpiry(const std::optional<ServiceError>& error) noexcept {
  return error&&error->category==ErrorCategory::Deadline&&
      (error->code==ErrorCode::DeadlineExceeded||error->code==ErrorCode::Cancelled);
}

bool ValidClockIdentity(const platform::ClockIdentity& id) noexcept {
  return !AllZero(id.boot_uuid) && id.namespace_device != 0 && id.namespace_inode != 0 &&
      id.monotonic_offset_nanoseconds < 1'000'000'000U &&
      id.boottime_offset_nanoseconds < 1'000'000'000U && id.clock_id == 1;
}

struct ClockSample final {
  std::uint64_t now{};
};
constexpr std::uint64_t kOwnedCompletionNanos=20'000'000ULL;
std::optional<ClockSample> ReadTrustedClock(platform::IClock& clock,
                                           const platform::ClockIdentity& expected) noexcept {
  try {
    if (!clock.Healthy()) return std::nullopt;
    auto provenance = clock.Provenance();
    const auto* before = std::get_if<platform::ClockIdentity>(&provenance);
    if (before == nullptr || *before != expected) return std::nullopt;
    auto reading = clock.Now();
    const auto* now = std::get_if<platform::MonoNanos>(&reading);
    if (now == nullptr || !clock.Healthy()) return std::nullopt;
    auto after = clock.Provenance();
    const auto* after_id = std::get_if<platform::ClockIdentity>(&after);
    if (after_id == nullptr || *after_id != expected) return std::nullopt;
    return ClockSample{now->value};
  } catch (...) {
    return std::nullopt;
  }
}

std::optional<platform::MonoNanos> CleanupDeadline(
    const detail::AuthorityEngineState& state) noexcept {
  const auto sample=ReadTrustedClock(*state.clock,state.expected_clock);
  if(!sample||sample->now<state.header.genesis_ns||
     sample->now>std::numeric_limits<std::uint64_t>::max()-kOwnedCompletionNanos)
    return std::nullopt;
  return platform::MonoNanos{sample->now+kOwnedCompletionNanos};
}

bool CleanupCompletedInBudget(const detail::AuthorityEngineState& state,
                              platform::MonoNanos deadline) noexcept {
  const auto sample=ReadTrustedClock(*state.clock,state.expected_clock);
  return sample&&sample->now>=state.header.genesis_ns&&
      sample->now>=deadline.value-kOwnedCompletionNanos&&sample->now<deadline.value;
}

WitnessResult<std::monostate> AbortAbandonedPermit(
    const detail::AuthorityEngineState& state,const WitnessPermit& permit) noexcept {
  const auto deadline=CleanupDeadline(state);
  if(!deadline)return WitnessFailure{witness::Error::ClockUnavailable,Commitment::Possible};
  const std::atomic_bool internal_cancelled{false};
  auto result=state.witness->Abort(permit,*deadline,internal_cancelled);
  if(std::holds_alternative<std::monostate>(result)&&!CleanupCompletedInBudget(state,*deadline))
    return WitnessFailure{witness::Error::TimedOut,Commitment::Possible};
  return result;
}

std::size_t FindTenant(const detail::AuthorityEngineState& state,
                       std::string_view tenant_id) noexcept {
  const auto it = std::lower_bound(state.tenants.begin(), state.tenants.end(), tenant_id,
      [](const std::unique_ptr<detail::TenantState>& item, std::string_view key) {
        return item->policy->tenant_id < key;
      });
  if (it == state.tenants.end() || (*it)->policy->tenant_id != tenant_id)
    return state.tenants.size();
  return static_cast<std::size_t>(it - state.tenants.begin());
}

bool SameRequest(const witness::StrictRequest& a, const witness::StrictRequest& b) noexcept {
  return a.binding == b.binding && a.mode == b.mode && a.tenant_id == b.tenant_id &&
      a.version == b.version && a.attempt_id == b.attempt_id &&
      a.operation_id == b.operation_id && a.cost_units == b.cost_units &&
      a.previous_state_hash == b.previous_state_hash;
}

bool ReceiptMatches(const WitnessReceipt& receipt, const witness::StrictCommit& commit,
                    const witness::Digest& fingerprint,
                    const witness::Digest& payload_hash) noexcept {
  return receipt.binding == commit.request.binding &&
      receipt.tenant_id == commit.request.tenant_id &&
      receipt.version == commit.request.version && receipt.fingerprint == fingerprint &&
      receipt.payload_hash == payload_hash && receipt.journal_index != 0;
}

events::Outcome EventOutcome(witness::Outcome outcome) noexcept {
  return outcome == witness::Outcome::Allow ? events::Outcome::Allow : events::Outcome::Limited;
}

bool PublishEvent(events::EventRecorder::ProducerHandle& producer,
                  events::EventRecorder::EventReservation&& reservation,
                  const supervisor::witness_v1::Id16& attempt_id,
                  std::uint64_t timestamp_ns, std::uint64_t cost_units,
                  events::Outcome outcome) noexcept {
  const events::EventV1 event{events::Stage::StrictDecision, outcome, attempt_id,
                              timestamp_ns, cost_units};
  return producer.Publish(std::move(reservation), event) == events::RecorderError::None;
}

void RecordEngineDrain(detail::AuthorityEngineState& state,AuthorityDrainReason reason,
                      const WitnessFailure* failure=nullptr) noexcept {
  // One CAS publishes reason + optional failure together. It never overwrites
  // the first observation; the serving fence is set separately at its existing
  // failure boundary. No witness wire or mutable tenant state is consulted.
  std::uint64_t record=static_cast<std::uint8_t>(reason);
  if(failure){
    record|=(std::uint64_t{1}<<40)|
        ((static_cast<std::uint64_t>(failure->code)&0xff)<<8)|
        ((static_cast<std::uint64_t>(failure->commitment)&0xff)<<24)|
        ((static_cast<std::uint64_t>(failure->stage)&0xff)<<32)|
        ((static_cast<std::uint64_t>(failure->before_send_250us)&0x7f)<<41)|
        ((static_cast<std::uint64_t>(failure->response_250us)&0x7f)<<48)|
        ((static_cast<std::uint64_t>(failure->after_response_250us)&0x7f)<<55);
    if(failure->process_failure_reason&&
       *failure->process_failure_reason<=platform::LinuxProcessReason::AllocationFailure)
      record|=(static_cast<std::uint64_t>(*failure->process_failure_reason)+1U)<<16;
  }
  std::uint64_t expected=0;
  (void)state.drain_record.compare_exchange_strong(expected,record,std::memory_order_acq_rel,
                                                   std::memory_order_acquire);
}

void LatchEngineDrain(detail::AuthorityEngineState& state,AuthorityDrainReason reason,
                      const WitnessFailure* failure=nullptr) noexcept {
  RecordEngineDrain(state,reason,failure);
  state.draining.store(true,std::memory_order_release);
}

bool PublishPrecommitFailure(detail::AuthorityEngineState& state,
                            events::EventRecorder::EventReservation&& reservation,
                            const witness::Id16& attempt_id, std::uint64_t timestamp_ns,
                            std::uint64_t cost_units, events::Outcome outcome) noexcept {
  const bool ok = state.event_producer &&
      PublishEvent(*state.event_producer, std::move(reservation), attempt_id,
                   timestamp_ns, cost_units, outcome);
  if (!ok) LatchEngineDrain(state,AuthorityDrainReason::EventPublicationFailure);
  return ok;
}

void SetBusy(detail::TenantState& tenant, bool value) noexcept {
  std::lock_guard lock(tenant.mutex);
  tenant.busy = value;
}

bool EnterCall(detail::AuthorityEngineState& state) noexcept {
  std::lock_guard lock(state.lifecycle_mutex);
  if (state.finalizing_events.load(std::memory_order_acquire) ||
      state.events_sealed.load(std::memory_order_acquire) ||
      state.active_calls == std::numeric_limits<std::size_t>::max()) return false;
  ++state.active_calls;
  return true;
}

void LeaveCall(detail::AuthorityEngineState& state) noexcept {
  std::lock_guard lock(state.lifecycle_mutex);
  if (state.active_calls != 0) --state.active_calls;
}

class ActiveCall final {
 public:
  explicit ActiveCall(std::shared_ptr<detail::AuthorityEngineState> state) noexcept
      : state_(std::move(state)), entered_(state_ && EnterCall(*state_)) {}
  ActiveCall(const ActiveCall&) = delete;
  ActiveCall& operator=(const ActiveCall&) = delete;
  ~ActiveCall() { if (entered_) LeaveCall(*state_); }
  [[nodiscard]] bool entered() const noexcept { return entered_; }
 private:
  std::shared_ptr<detail::AuthorityEngineState> state_;
  bool entered_{false};
};

void BeginEngineDrain(const std::shared_ptr<detail::AuthorityEngineState>& state,
                      supervisor::DrainCause cause,
                      AuthorityDrainReason reason,
                      const WitnessFailure* failure=nullptr) noexcept {
  LatchEngineDrain(*state,reason,failure);
  try {
    (void)state->gate->BeginDrain(state->drain_operation, cause);
  } catch (...) {
    // The local latch remains authoritative for this engine even if lifecycle
    // control cannot be requested synchronously.
  }
}

bool SamePermit(const WitnessPermit& permit, const witness::StrictRequest& request,
                const witness::Digest& fingerprint) noexcept {
  return SameRequest(permit.request, request) && permit.fingerprint == fingerprint;
}

bool IsKnownValidateRejection(witness::Error e) noexcept {
  using E = witness::Error;
  return e == E::InvalidRequest || e == E::WrongEpochOrPolicy ||
      e == E::UnsupportedMode || e == E::ResourceLimit || e == E::StateMismatch ||
      e == E::StaleVersion || e == E::SkippedVersion || e == E::FingerprintConflict ||
      e == E::Busy || e == E::VersionExhausted || e == E::Draining;
}

ServiceError MapWitnessFailure(const WitnessFailure& failure,
                               Commitment lower_bound) noexcept {
  const auto commitment = static_cast<unsigned>(failure.commitment) >
          static_cast<unsigned>(lower_bound) ? failure.commitment : lower_bound;
  if (failure.code == witness::Error::InvalidRequest ||
      failure.code == witness::Error::WrongEpochOrPolicy ||
      failure.code == witness::Error::UnsupportedMode)
    return MakeError(ErrorCategory::Internal, ErrorCode::Internal, commitment);
  if (failure.code == witness::Error::ResourceLimit || failure.code == witness::Error::Busy)
    return CapacityError(commitment);
  if (failure.code == witness::Error::TimedOut)
    return DeadlineError(commitment);
  return DependencyError(commitment);
}

}  // namespace

AuthorityEngine::~AuthorityEngine() = default;

std::variant<std::unique_ptr<AuthorityEngine>, ServiceError> AuthorityEngine::Create(
    std::shared_ptr<const policy::PolicySnapshot> policy,
    const witness::JournalHeader& journal_header,
    const platform::ClockIdentity& expected_clock,
    platform::IClock& clock, IStateWitness& witness_port,
    supervisor::EpochGate& gate,
    const supervisor::OperationId& supervisor_drain_operation_id,
    events::EventRecorder::ProducerHandle&& event_producer) noexcept {
  if (!policy || policy->mode() != policy::Mode::Strict || !ValidClockIdentity(expected_clock) ||
      AllZero(supervisor_drain_operation_id) ||
      event_producer.owner() != events::ProducerOwner::Authority ||
      event_producer.epoch_id() != journal_header.binding.epoch_id ||
      event_producer.policy_digest() != journal_header.binding.policy_digest)
    return InvalidError();
  try {
    const auto& candidate = gate.candidate();
    const auto digest_result = policy::CanonicalPolicyCodec::Digest(*policy);
    const auto* digest = std::get_if<policy::Digest32>(&digest_result);
    if (digest == nullptr || journal_header.binding.policy_digest != *digest ||
        journal_header.binding.epoch_id != policy->epoch_id() ||
        journal_header.binding.authority_incarnation != policy->authority_incarnation() ||
        candidate.epoch_id != journal_header.binding.epoch_id ||
        candidate.authority_incarnation != journal_header.binding.authority_incarnation ||
        candidate.policy_digest != journal_header.binding.policy_digest ||
        candidate.clock_identity != expected_clock ||
        !witness::ValidBinding(journal_header.binding)) return InvalidError();
    const auto genesis = witness::GenesisRoot(*policy, journal_header.binding,
                                               journal_header.genesis_ns);
    const auto* genesis_root = std::get_if<witness::Digest>(&genesis);
    if (genesis_root == nullptr || *genesis_root != journal_header.genesis_root)
      return InvalidError();
    if (policy->tenants().empty() ||
        policy->tenants().size() > policy::PolicyLoader::kMaxTenants)
      return CapacityError(Commitment::NotCommitted);
    const auto initial_clock = ReadTrustedClock(clock, expected_clock);
    if (!initial_clock || initial_clock->now < journal_header.genesis_ns)
      return DependencyError(Commitment::NotCommitted);
    auto state = std::make_shared<detail::AuthorityEngineState>();
    state->policy = std::move(policy);
    state->header = journal_header;
    state->expected_clock = expected_clock;
    state->clock = &clock;
    state->witness = &witness_port;
    state->gate = &gate;
    state->drain_operation = supervisor_drain_operation_id;
    state->event_producer.emplace(std::move(event_producer));
    state->tenants.reserve(state->policy->tenants().size());
    for (const auto& tenant_policy : state->policy->tenants()) {
      if (tenant_policy.capacity_units == 0 || tenant_policy.capacity_units > BucketMath::kMaxPolicyUnits ||
          tenant_policy.rate_units_per_second == 0 ||
          tenant_policy.rate_units_per_second > BucketMath::kMaxPolicyUnits)
        return InvalidError();
      auto tenant = std::make_unique<detail::TenantState>(&tenant_policy);
      tenant->image = {tenant_policy.tenant_id, 0,
                       tenant_policy.initial_balance_subunits(), journal_header.genesis_ns};
      auto hash = witness::StateHash(journal_header.binding, tenant->image);
      if (const auto* error = std::get_if<witness::Error>(&hash)) {
        (void)error;
        return InternalError(Commitment::NotCommitted);
      }
      tenant->state_hash = std::get<witness::Digest>(hash);
      state->tenants.push_back(std::move(tenant));
    }
    std::sort(state->tenants.begin(), state->tenants.end(), [](const auto& a, const auto& b) {
      return a->policy->tenant_id < b->policy->tenant_id;
    });
    return std::unique_ptr<AuthorityEngine>(new AuthorityEngine(std::move(state)));
  } catch (const std::bad_alloc&) {
    return MakeError(ErrorCategory::Capacity, ErrorCode::Unavailable,
                     Commitment::NotCommitted);
  } catch (...) {
    return InternalError(Commitment::NotCommitted);
  }
}

AuthorityResult AuthorityEngine::CheckTrusted(
    const TrustedRequest& trusted_request, platform::MonoNanos absolute_deadline,
    const std::atomic_bool& cancelled,
    ICommitEligibility* eligibility) noexcept {
  auto state = state_;
  if (!state) return InternalError(Commitment::NotCommitted);
  ActiveCall active_call(state);
  if (!active_call.entered()) return DependencyError(Commitment::NotCommitted);
  if (!contract::IsValidIdentifier(trusted_request.tenant_id) ||
      !contract::IsValidIdentifier(trusted_request.operation_id) ||
      AllZero(trusted_request.attempt_id)) return InvalidError();
  const std::size_t index = FindTenant(*state, trusted_request.tenant_id);
  if (index >= state->tenants.size()) return InvalidError();
  auto& tenant = *state->tenants[index];
  const auto* operation = tenant.policy->FindOperation(trusted_request.operation_id);
  if (operation == nullptr) return InvalidError();
  if (state->draining.load(std::memory_order_acquire))
    return DependencyError(Commitment::NotCommitted);
  if (cancelled.load(std::memory_order_acquire)) return CancelledError(Commitment::NotCommitted);
  auto first_clock = ReadTrustedClock(*state->clock, state->expected_clock);
  if (!first_clock || first_clock->now < state->header.genesis_ns)
    return DependencyError(Commitment::NotCommitted);
  if (first_clock->now >= absolute_deadline.value)
    return DeadlineError(Commitment::NotCommitted);

  witness::BucketImage before;
  witness::Digest previous_hash{};
  bool exhausted = false;
  {
    std::lock_guard lock(tenant.mutex);
    if (state->draining.load(std::memory_order_acquire))
      return DependencyError(Commitment::NotCommitted);
    if (tenant.busy) return CapacityError(Commitment::NotCommitted);
    if (tenant.uncertain_commit) return DependencyError(Commitment::Possible);
    if (tenant.image.version == std::numeric_limits<std::uint64_t>::max()) {
      LatchEngineDrain(*state,AuthorityDrainReason::VersionExhausted);
      exhausted = true;
    } else {
      tenant.busy = true;
      try {
        before = tenant.image;
        previous_hash = tenant.state_hash;
      } catch (...) {
        tenant.busy = false;
        return MakeError(ErrorCategory::Capacity, ErrorCode::Unavailable,
                         Commitment::NotCommitted);
      }
    }
  }
  if (exhausted) {
    BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::VersionExhausted);
    return InternalError(Commitment::NotCommitted);
  }
  bool busy_owned = true;
  auto release_busy = [&]() noexcept {
    if (busy_owned) { SetBusy(tenant, false); busy_owned = false; }
  };
  auto permit_result = state->gate->TryAcquireCommitPermit(state->header.binding.epoch_id);
  if (const auto* gate_error = std::get_if<supervisor::GateError>(&permit_result)) {
    (void)gate_error;
    release_busy();
    return DependencyError(Commitment::NotCommitted);
  }
  std::optional<supervisor::CommitLease> lease;
  lease.emplace(std::move(std::get<supervisor::CommitLease>(permit_result)));

  if (state->gate->phase() != supervisor::EpochPhase::Active) {
    release_busy(); lease.reset();
    return DependencyError(Commitment::NotCommitted);
  }
  auto reservation_result = state->event_producer->Reserve();
  if (const auto* recorder_error = std::get_if<events::RecorderError>(&reservation_result)) {
    (void)recorder_error;
    LatchEngineDrain(*state,AuthorityDrainReason::EventReservationFailure);
    release_busy(); lease.reset();
    BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::EventReservationFailure);
    return CapacityError(Commitment::NotCommitted);
  }
  auto event_reservation = std::get<events::EventRecorder::EventReservation>(
      std::move(reservation_result));
  witness::StrictRequest strict_request;
  try {
    strict_request.binding = state->header.binding;
    strict_request.mode = policy::Mode::Strict;
    strict_request.tenant_id = trusted_request.tenant_id;
    strict_request.version = before.version + 1;
    strict_request.attempt_id = trusted_request.attempt_id;
    strict_request.operation_id = trusted_request.operation_id;
    strict_request.cost_units = operation->cost_units;
    strict_request.previous_state_hash = previous_hash;
  } catch (...) {
    const bool event_ok = PublishPrecommitFailure(*state, std::move(event_reservation),
        trusted_request.attempt_id, first_clock->now, operation->cost_units,
        events::Outcome::Error);
    release_busy(); lease.reset();
    if (!event_ok) BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::EventPublicationFailure);
    return MakeError(ErrorCategory::Capacity, ErrorCode::Unavailable,
                     Commitment::NotCommitted);
  }
  auto request_fp_result = witness::RequestFingerprint(strict_request);
  const auto* request_fp = std::get_if<witness::Digest>(&request_fp_result);
  if (request_fp == nullptr) {
    RecordEngineDrain(*state,AuthorityDrainReason::RequestFingerprintFailure);
    (void)PublishPrecommitFailure(*state, std::move(event_reservation),
        trusted_request.attempt_id, first_clock->now, operation->cost_units,
        events::Outcome::Error);
    release_busy(); lease.reset();
    BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::RequestFingerprintFailure);
    return InternalError(Commitment::NotCommitted);
  }
  auto record_bound = witness::MaxEncodedRecordBytes(strict_request);
  if (std::holds_alternative<witness::Error>(record_bound)) {
    const bool event_ok = PublishPrecommitFailure(*state, std::move(event_reservation),
        trusted_request.attempt_id, first_clock->now, operation->cost_units,
        events::Outcome::Invalid);
    release_busy(); lease.reset();
    if (!event_ok) BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::EventPublicationFailure);
    return InvalidError();
  }
  auto permit_response = state->witness->Validate(strict_request, before, absolute_deadline, cancelled);
  if (const auto* failure = std::get_if<WitnessFailure>(&permit_response)) {
    const bool known_rejection = IsKnownValidateRejection(failure->code);
    if (!known_rejection) {
      // Validate is idempotent for the exact request+snapshot. A single bounded
      // identical call can recover a lost permit response so it can be aborted.
      bool resolved_and_aborted = false;
      const auto cleanup_deadline=CleanupDeadline(*state);
      const std::atomic_bool cleanup_cancelled{false};
      if (cleanup_deadline) {
        auto resolved = state->witness->Validate(strict_request, before,
                                                 *cleanup_deadline, cleanup_cancelled);
        if (auto* recovered = std::get_if<WitnessPermit>(&resolved);
            recovered != nullptr && SamePermit(*recovered, strict_request, *request_fp)&&
            CleanupCompletedInBudget(*state,*cleanup_deadline)) {
          auto aborted = state->witness->Abort(*recovered, *cleanup_deadline, cleanup_cancelled);
          resolved_and_aborted = std::holds_alternative<std::monostate>(aborted)&&
              CleanupCompletedInBudget(*state,*cleanup_deadline);
        }
      }
      if(!resolved_and_aborted)LatchEngineDrain(*state,AuthorityDrainReason::ValidateUnresolved,failure);
      const bool event_ok = PublishPrecommitFailure(*state, std::move(event_reservation),
          trusted_request.attempt_id, first_clock->now, operation->cost_units,
          events::Outcome::Unavailable);
      release_busy(); lease.reset();
      if (resolved_and_aborted && event_ok)
        return DependencyError(Commitment::NotCommitted);
      BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::ValidateUnresolved,failure);
      return DependencyError(Commitment::Possible);
    }

    const bool ordinary_rejection = failure->code == witness::Error::ResourceLimit ||
                                    failure->code == witness::Error::Busy;
    if (!ordinary_rejection || failure->commitment == Commitment::Possible)
      LatchEngineDrain(*state,AuthorityDrainReason::ValidateRejected,failure);
    const bool event_ok = PublishPrecommitFailure(*state, std::move(event_reservation),
        trusted_request.attempt_id, first_clock->now, operation->cost_units,
        ordinary_rejection ? events::Outcome::Overloaded : events::Outcome::Unavailable);
    release_busy(); lease.reset();
    if (!event_ok || !ordinary_rejection ||
        failure->commitment == Commitment::Possible) {
      BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::ValidateRejected,failure);
      return MapWitnessFailure(*failure,
          failure->commitment == Commitment::Possible ? Commitment::Possible
                                                       : Commitment::NotCommitted);
    }
    return MapWitnessFailure(*failure, Commitment::NotCommitted);
  }
  WitnessPermit permit = std::move(std::get<WitnessPermit>(permit_response));
  if (!SamePermit(permit, strict_request, *request_fp)) {
    LatchEngineDrain(*state,AuthorityDrainReason::PermitMismatch);
    auto aborted = AbortAbandonedPermit(*state,permit);
    const bool event_ok = PublishPrecommitFailure(*state, std::move(event_reservation),
        trusted_request.attempt_id, first_clock->now, operation->cost_units,
        events::Outcome::Error);
    release_busy(); lease.reset();
    BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::PermitMismatch);
    (void)aborted;
    (void)event_ok;
    return InternalError(Commitment::NotCommitted);
  }

  if (eligibility != nullptr) {
    const auto eligibility_error = eligibility->Check();
    if (eligibility_error) {
      const auto aborted = AbortAbandonedPermit(*state,permit);
      if (const auto* failure = std::get_if<WitnessFailure>(&aborted))
        RecordEngineDrain(*state,AuthorityDrainReason::EligibilityAbortFailure,failure);
      const bool event_ok = PublishPrecommitFailure(*state, std::move(event_reservation),
          trusted_request.attempt_id, first_clock->now, operation->cost_units,
          events::Outcome::Unavailable);
      release_busy();
      lease.reset();
      if (!event_ok || std::holds_alternative<WitnessFailure>(aborted)) {
        BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::EligibilityAbortFailure,
            std::get_if<WitnessFailure>(&aborted));
        return DependencyError(Commitment::Possible);
      }
      return *eligibility_error;
    }
  }

  auto commit_ptr = std::shared_ptr<witness::StrictCommit>();
  try {
    commit_ptr = std::make_shared<witness::StrictCommit>();
    commit_ptr->request = strict_request;
    commit_ptr->before = before;
    commit_ptr->after.tenant_id = before.tenant_id;
    commit_ptr->after.version = strict_request.version;
  } catch (...) {
    auto aborted = AbortAbandonedPermit(*state,permit);
    if (const auto* failure = std::get_if<WitnessFailure>(&aborted))
      RecordEngineDrain(*state,AuthorityDrainReason::AllocationAbortFailure,failure);
    const bool event_ok = PublishPrecommitFailure(*state, std::move(event_reservation),
        trusted_request.attempt_id, first_clock->now, operation->cost_units,
        events::Outcome::Error);
    release_busy(); lease.reset();
    if (!event_ok || std::holds_alternative<WitnessFailure>(aborted))
      BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::AllocationAbortFailure,
          std::get_if<WitnessFailure>(&aborted));
    return MakeError(ErrorCategory::Capacity, ErrorCode::Unavailable,
                     std::holds_alternative<WitnessFailure>(aborted)
                         ? Commitment::Possible : Commitment::NotCommitted);
  }

  witness::Digest fingerprint{};
  witness::Digest payload_hash{};
  witness::StrictCommit& commit = *commit_ptr;
  BucketDecision decision{};
  ServiceError precommit_error{};
  bool has_precommit_error = false;
  bool precommit_integrity_failure = false;
  bool committed = false;
  platform::MonoNanos finalization_deadline{};
  const std::atomic_bool finalization_cancelled{false};
  {
    std::lock_guard lock(tenant.mutex);
    if (!tenant.busy || tenant.image != before || tenant.state_hash != previous_hash) {
      has_precommit_error = true;
      precommit_integrity_failure = true;
      LatchEngineDrain(*state,AuthorityDrainReason::StateImageMismatch);
      precommit_error = InternalError(Commitment::NotCommitted);
    } else if (state->finalizing_events.load(std::memory_order_acquire) ||
               state->draining.load(std::memory_order_acquire) ||
               state->gate->phase() != supervisor::EpochPhase::Active) {
      has_precommit_error = true;
      precommit_error = DependencyError(Commitment::NotCommitted);
    } else if (cancelled.load(std::memory_order_acquire)) {
      has_precommit_error = true;
      precommit_error = CancelledError(Commitment::NotCommitted);
    } else {
      auto sample = ReadTrustedClock(*state->clock, state->expected_clock);
      if (!sample) {
        has_precommit_error = true;
        precommit_error = DependencyError(Commitment::NotCommitted);
      } else if (sample->now >= absolute_deadline.value) {
        has_precommit_error = true;
        precommit_error = DeadlineError(Commitment::NotCommitted);
      } else if (sample->now < state->header.genesis_ns) {
        has_precommit_error = true;
        precommit_error = DependencyError(Commitment::NotCommitted);
      } else {
        auto math = BucketMath::Decide(
            {tenant.policy->capacity_units, tenant.policy->rate_units_per_second},
            {before.balance_subunits, before.last_refill_ns}, operation->cost_units,
            sample->now);
        if (const auto* error = std::get_if<ServiceError>(&math)) {
          has_precommit_error = true;
          precommit_error = *error;
          precommit_integrity_failure = error->category == ErrorCategory::Internal;
          if (precommit_integrity_failure)
            LatchEngineDrain(*state,AuthorityDrainReason::BucketMathIntegrityFailure);
        } else {
          decision = std::get<BucketDecision>(math);
          commit.commit_ns = sample->now;
          commit.after.balance_subunits = decision.next.balance_subunits;
          commit.after.last_refill_ns = decision.next.last_refill_ns;
          commit.outcome = decision.outcome == DecisionOutcome::Allow
              ? witness::Outcome::Allow : witness::Outcome::Limited;
          commit.retry_ns = decision.retry_delay_ns;
          auto next_hash = witness::StateHash(state->header.binding, commit.after);
          if (const auto* e = std::get_if<witness::Error>(&next_hash)) {
            (void)e;
            has_precommit_error = true;
            precommit_integrity_failure = true;
            LatchEngineDrain(*state,AuthorityDrainReason::StateHashFailure);
            precommit_error = InternalError(Commitment::NotCommitted);
          } else {
            commit.new_state_hash = std::get<witness::Digest>(next_hash);
            auto payload_again = witness::PayloadHash(commit);
            auto fp = witness::RequestFingerprint(commit.request);
            if (const auto* e = std::get_if<witness::Error>(&payload_again)) {
              (void)e;
              has_precommit_error = true;
              precommit_integrity_failure = true;
              LatchEngineDrain(*state,AuthorityDrainReason::PayloadHashFailure);
              precommit_error = InternalError(Commitment::NotCommitted);
            } else if (const auto* e = std::get_if<witness::Error>(&fp)) {
              (void)e;
              has_precommit_error = true;
              precommit_integrity_failure = true;
              LatchEngineDrain(*state,AuthorityDrainReason::FingerprintFailure);
              precommit_error = InternalError(Commitment::NotCommitted);
            } else {
              fingerprint = std::get<witness::Digest>(fp);
              payload_hash = std::get<witness::Digest>(payload_again);
              if (fingerprint != permit.fingerprint || fingerprint != *request_fp) {
                has_precommit_error = true;
                precommit_integrity_failure = true;
                LatchEngineDrain(*state,AuthorityDrainReason::PermitFingerprintMismatch);
                precommit_error = InternalError(Commitment::NotCommitted);
              } else if (cancelled.load(std::memory_order_acquire)) {
                has_precommit_error = true;
                precommit_error = CancelledError(Commitment::NotCommitted);
              } else if (state->finalizing_events.load(std::memory_order_acquire) ||
                         state->gate->phase() != supervisor::EpochPhase::Active) {
                has_precommit_error = true;
                precommit_error = DependencyError(Commitment::NotCommitted);
              } else {
                const auto final_eligibility = eligibility != nullptr
                    ? eligibility->Check() : std::optional<ServiceError>{};
                if (final_eligibility) {
                  has_precommit_error = true;
                  precommit_error = *final_eligibility;
                } else {
                  const auto final_clock = ReadTrustedClock(*state->clock, state->expected_clock);
                  if (!final_clock || final_clock->now < state->header.genesis_ns) {
                    has_precommit_error = true;
                    precommit_error = DependencyError(Commitment::NotCommitted);
                  } else if (final_clock->now >= absolute_deadline.value) {
                    has_precommit_error = true;
                    precommit_error = DeadlineError(Commitment::NotCommitted);
                  } else if(cancelled.load(std::memory_order_acquire)){
                    has_precommit_error=true;
                    precommit_error=CancelledError(Commitment::NotCommitted);
                  } else if(state->draining.load(std::memory_order_acquire)||
                            state->gate->phase()!=supervisor::EpochPhase::Active){
                    has_precommit_error=true;
                    precommit_error=DependencyError(Commitment::NotCommitted);
                  } else if (final_clock->now>
                             std::numeric_limits<std::uint64_t>::max()-kOwnedCompletionNanos) {
                    has_precommit_error=true;
                    precommit_error=CapacityError(Commitment::NotCommitted);
                  } else {
                    // One fixed completion budget is established before any
                    // quota mutation. Caller expiry cannot abandon this exact
                    // transition, renew the budget or authorize a late result.
                    finalization_deadline={final_clock->now+kOwnedCompletionNanos};
                    // The tenant ID storage is immutable after preload. Only
                    // primitive bucket fields change at the commit point. The
                    // selected commit_ns remains the earlier transition sample.
                    tenant.image.version = commit.after.version;
                    tenant.image.balance_subunits = commit.after.balance_subunits;
                    tenant.image.last_refill_ns = commit.after.last_refill_ns;
                    tenant.state_hash = commit.new_state_hash;
                    tenant.uncertain_commit = commit_ptr;
                    committed = true;
                  }
                }
              }
            }
          }
        }
      }
    }
  }
  if (has_precommit_error) {
    auto aborted = AbortAbandonedPermit(*state,permit);
    if (const auto* failure = std::get_if<WitnessFailure>(&aborted))
      RecordEngineDrain(*state,AuthorityDrainReason::PrecommitAbortFailure,failure);
    const bool event_ok = PublishPrecommitFailure(*state, std::move(event_reservation),
        trusted_request.attempt_id, first_clock->now, operation->cost_units,
        events::Outcome::Unavailable);
    release_busy(); lease.reset();
    if (!event_ok || precommit_integrity_failure ||
        std::holds_alternative<WitnessFailure>(aborted)) {
      BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::PrecommitAbortFailure,
          std::get_if<WitnessFailure>(&aborted));
      return precommit_error.commitment == Commitment::NotCommitted
          ? precommit_error : DependencyError(Commitment::Possible);
    }
    return precommit_error;
  }
  if (!committed) {
    RecordEngineDrain(*state,AuthorityDrainReason::CommitNotApplied);
    (void)PublishPrecommitFailure(*state, std::move(event_reservation),
        trusted_request.attempt_id, first_clock->now, operation->cost_units,
        events::Outcome::Error);
    release_busy(); lease.reset();
    BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::CommitNotApplied);
    return InternalError(Commitment::NotCommitted);
  }

  const bool event_ok = PublishEvent(*state->event_producer, std::move(event_reservation),
      trusted_request.attempt_id, commit.commit_ns, operation->cost_units,
      EventOutcome(commit.outcome));
  if (!event_ok) LatchEngineDrain(*state,AuthorityDrainReason::EventPublicationFailure);
  auto witness_result = state->witness->Commit(permit,commit,finalization_deadline,
                                             finalization_cancelled);
  if (const auto* failure = std::get_if<WitnessFailure>(&witness_result)) {
    // A real typed process-probe deadline is different from an identity or
    // integrity failure. One separate read-only accounting query may prove the
    // already-applied live state; neither the Commit nor its budget is retried.
    const bool timeout_only=failure->code==witness::Error::TimedOut&&
        failure->commitment==Commitment::Possible&&
        failure->stage==WitnessFailureStage::AfterResponseIdentity&&
        failure->process_failure_reason==platform::LinuxProcessReason::DeadlineExpired;
    std::optional<WitnessFailure> resolution_failure;
    bool attempted_resolution=false;
    if(timeout_only&&event_ok&&!state->draining.load(std::memory_order_acquire)&&
       state->gate->phase()==supervisor::EpochPhase::Active){
      const auto cleanup_deadline=CleanupDeadline(*state);
      if(cleanup_deadline&&cleanup_deadline->value-kOwnedCompletionNanos>=commit.commit_ns){
        attempted_resolution=true;
        const std::atomic_bool accounting_cancelled{false};
        auto proof=state->witness->ResolveTimedOutCommit(permit,commit,*cleanup_deadline,
                                                       accounting_cancelled);
        const auto* receipt=std::get_if<WitnessReceipt>(&proof);
        if(receipt&&ReceiptMatches(*receipt,commit,fingerprint,payload_hash)){
          bool resolved=false;
          {
            std::lock_guard lock(tenant.mutex);
            if(tenant.busy&&tenant.uncertain_commit==commit_ptr&&
               tenant.image==commit.after&&tenant.state_hash==commit.new_state_hash&&
               !state->draining.load(std::memory_order_acquire)&&
               state->gate->phase()==supervisor::EpochPhase::Active&&
               CleanupCompletedInBudget(*state,*cleanup_deadline)){
              tenant.uncertain_commit.reset();
              tenant.busy=false;
              resolved=true;
            }
          }
          if(resolved){
            lease.reset();
            // Accounting resolution is never an admission response, even when
            // the original caller's wider deadline remains in the future.
            return DeadlineError(Commitment::Committed);
          }
          resolution_failure=WitnessFailure{witness::Error::DurabilityUncertain,Commitment::Possible};
        }else if(const auto* rejected=std::get_if<WitnessFailure>(&proof))resolution_failure=*rejected;
        else resolution_failure=WitnessFailure{witness::Error::StateMismatch,Commitment::Possible};
      }
    }
    const auto reason=attempted_resolution?AuthorityDrainReason::TimeoutResolutionFailure:
        AuthorityDrainReason::WitnessCommitFailure;
    const auto* reported=resolution_failure?&*resolution_failure:failure;
    LatchEngineDrain(*state,reason,reported);
    {
      std::lock_guard lock(tenant.mutex);
      tenant.busy = false;
    }
    lease.reset();
    BeginEngineDrain(state,supervisor::DrainCause::AuthorityFailure,reason,reported);
    (void)event_ok;
    return MapWitnessFailure(*reported,Commitment::Possible);
  }
  const auto& receipt = std::get<WitnessReceipt>(witness_result);
  if (!ReceiptMatches(receipt, commit, fingerprint, payload_hash)) {
    LatchEngineDrain(*state,AuthorityDrainReason::ReceiptMismatch);
    {
      std::lock_guard lock(tenant.mutex);
      tenant.busy = false;
    }
    lease.reset();
    BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::ReceiptMismatch);
    return InternalError(Commitment::Possible);
  }
  // Persistence completion ends at an exact verified receipt and fresh clock
  // sample. Caller-response authentication below cannot renew or retrospectively
  // exhaust this already completed transaction's fixed internal budget.
  const auto completion_clock=ReadTrustedClock(*state->clock,state->expected_clock);
  if(!event_ok||!completion_clock||completion_clock->now<commit.commit_ns||
     completion_clock->now>=finalization_deadline.value||
     state->draining.load(std::memory_order_acquire)||
     state->gate->phase()!=supervisor::EpochPhase::Active){
    const auto reason=!event_ok?AuthorityDrainReason::AfterAckEventFailure:
        !completion_clock||completion_clock->now<commit.commit_ns?
            AuthorityDrainReason::AfterAckClockFailure:
        completion_clock->now>=finalization_deadline.value?
            AuthorityDrainReason::AfterAckDeadline:AuthorityDrainReason::AfterAckGateClosed;
    LatchEngineDrain(*state,reason);
    {
      std::lock_guard lock(tenant.mutex);
      tenant.uncertain_commit.reset();
      tenant.busy=false;
    }
    lease.reset();
    BeginEngineDrain(state,supervisor::DrainCause::AuthorityFailure,reason);
    if(!completion_clock)return DependencyError(Commitment::Committed);
    if(completion_clock->now>=finalization_deadline.value)return DeadlineError(Commitment::Committed);
    return InternalError(Commitment::Committed);
  }

  // Retain the tenant reservation and lease while checking the caller's current
  // authorization and response deadline. The second clock must not roll back
  // from verified completion; only the original caller budget governs timeliness
  // here. A late/cancelled caller never receives a StrictDecision.
  const auto after_ack_eligibility=eligibility?eligibility->Check():std::optional<ServiceError>{};
  const auto response_clock=ReadTrustedClock(*state->clock,state->expected_clock);
  if(!response_clock||response_clock->now<completion_clock->now||
     (after_ack_eligibility&&!CallerExpiry(after_ack_eligibility))||
     state->draining.load(std::memory_order_acquire)||
     state->gate->phase()!=supervisor::EpochPhase::Active){
    const auto reason=!response_clock||response_clock->now<completion_clock->now?
        AuthorityDrainReason::AfterAckClockFailure:
        after_ack_eligibility&&!CallerExpiry(after_ack_eligibility)?
            AuthorityDrainReason::AfterAckEligibilityFailure:AuthorityDrainReason::AfterAckGateClosed;
    LatchEngineDrain(*state,reason);
    {
      std::lock_guard lock(tenant.mutex);
      tenant.uncertain_commit.reset();
      tenant.busy=false;
    }
    lease.reset();
    BeginEngineDrain(state,supervisor::DrainCause::AuthorityFailure,reason);
    if(!response_clock||response_clock->now<completion_clock->now)
      return DependencyError(Commitment::Committed);
    if(after_ack_eligibility&&!CallerExpiry(after_ack_eligibility)){
      auto rejected=*after_ack_eligibility;
      rejected.commitment=Commitment::Committed;
      return rejected;
    }
    return InternalError(Commitment::Committed);
  }
  {
    std::lock_guard lock(tenant.mutex);
    tenant.uncertain_commit.reset();
    tenant.busy=false;
  }
  lease.reset();
  if(CallerExpiry(after_ack_eligibility)){
    auto expired=*after_ack_eligibility;
    expired.commitment=Commitment::Committed;
    return expired;
  }
  if(cancelled.load(std::memory_order_acquire))return CancelledError(Commitment::Committed);
  if(response_clock->now>=absolute_deadline.value)return DeadlineError(Commitment::Committed);
  return StrictDecision{commit.outcome == witness::Outcome::Allow
                            ? DecisionOutcome::Allow : DecisionOutcome::Limited,
                        commit.retry_ns, commit.request.version, commit.commit_ns,
                        commit.request.cost_units};
}

ReconcileResult AuthorityEngine::Reconcile(
    std::string_view tenant_id, platform::MonoNanos absolute_deadline,
    const std::atomic_bool& cancelled) noexcept {
  auto state = state_;
  if (!state || !contract::IsValidIdentifier(tenant_id)) return InvalidError();
  ActiveCall active_call(state);
  if (!active_call.entered()) return DependencyError(Commitment::Possible);
  const auto index = FindTenant(*state, tenant_id);
  if (index >= state->tenants.size()) return InvalidError();
  auto& tenant = *state->tenants[index];
  std::shared_ptr<const witness::StrictCommit> commit;
  {
    std::lock_guard lock(tenant.mutex);
    commit = tenant.uncertain_commit;
  }
  if (!commit) return InternalError(Commitment::NotCommitted);
  if (cancelled.load(std::memory_order_acquire)) return CancelledError(Commitment::Possible);
  auto before = ReadTrustedClock(*state->clock, state->expected_clock);
  if (!before || before->now < state->header.genesis_ns)
    return DependencyError(Commitment::Possible);
  if (before->now >= absolute_deadline.value) return DeadlineError(Commitment::Possible);
  auto query = state->witness->QueryAck(*commit, absolute_deadline, cancelled);
  if (const auto* failure = std::get_if<WitnessFailure>(&query))
    return MapWitnessFailure(*failure, Commitment::Possible);
  WitnessQuery result = std::get<WitnessQuery>(std::move(query));
  if (result.state == WitnessQueryState::Durable) {
    if (!result.receipt) {
      BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::ReconcileReceiptMissing);
      return InternalError(Commitment::Possible);
    }
    auto fingerprint = witness::RequestFingerprint(commit->request);
    auto payload_hash = witness::PayloadHash(*commit);
    const auto* fp = std::get_if<witness::Digest>(&fingerprint);
    const auto* ph = std::get_if<witness::Digest>(&payload_hash);
    if (fp == nullptr || ph == nullptr ||
        !ReceiptMatches(*result.receipt, *commit, *fp, *ph)) {
      BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::ReconcileReceiptMismatch);
      return InternalError(Commitment::Possible);
    }
    std::lock_guard lock(tenant.mutex);
    if (tenant.uncertain_commit == commit) tenant.uncertain_commit.reset();
  } else if (result.receipt) {
    BeginEngineDrain(state, supervisor::DrainCause::IntegrityFailure,AuthorityDrainReason::ReconcileUnexpectedReceipt);
    return InternalError(Commitment::Possible);
  }
  auto after = ReadTrustedClock(*state->clock, state->expected_clock);
  if (!after || after->now < state->header.genesis_ns)
    return DependencyError(result.state == WitnessQueryState::Durable
                               ? Commitment::Committed : Commitment::Possible);
  if (after->now >= absolute_deadline.value)
    return DeadlineError(result.state == WitnessQueryState::Durable
                             ? Commitment::Committed : Commitment::Possible);
  return result;
}

bool AuthorityEngine::draining() const noexcept {
  return !state_ || state_->draining.load(std::memory_order_acquire);
}

AuthorityDrainStatus AuthorityEngine::drain_status() const noexcept {
  const auto state = state_;
  if (!state) return {AuthorityDrainReason::StateUnavailable, std::nullopt};
  const auto record = state->drain_record.load(std::memory_order_acquire);
  AuthorityDrainStatus status{};
  status.reason=static_cast<AuthorityDrainReason>(record&0xff);
  if((record&(std::uint64_t{1}<<40))!=0){
    auto& failure=status.witness_failure.emplace();
    failure.code=static_cast<witness::Error>((record>>8)&0xff);
    failure.commitment=static_cast<Commitment>((record>>24)&0xff);
    failure.stage=static_cast<WitnessFailureStage>((record>>32)&0xff);
    failure.before_send_250us=static_cast<std::uint8_t>((record>>41)&0x7f);
    failure.response_250us=static_cast<std::uint8_t>((record>>48)&0x7f);
    failure.after_response_250us=static_cast<std::uint8_t>((record>>55)&0x7f);
    const auto encoded_reason=static_cast<std::uint8_t>((record>>16)&0xff);
    if(encoded_reason!=0)failure.process_failure_reason.emplace(
        static_cast<platform::LinuxProcessReason>(encoded_reason-1));
  }
  return status;
}

const char* AuthorityDrainReasonName(AuthorityDrainReason reason) noexcept {
  switch (reason) {
    case AuthorityDrainReason::None: return "None";
    case AuthorityDrainReason::EventPublicationFailure: return "EventPublicationFailure";
    case AuthorityDrainReason::VersionExhausted: return "VersionExhausted";
    case AuthorityDrainReason::EventReservationFailure: return "EventReservationFailure";
    case AuthorityDrainReason::RequestFingerprintFailure: return "RequestFingerprintFailure";
    case AuthorityDrainReason::ValidateUnresolved: return "ValidateUnresolved";
    case AuthorityDrainReason::ValidateRejected: return "ValidateRejected";
    case AuthorityDrainReason::PermitMismatch: return "PermitMismatch";
    case AuthorityDrainReason::EligibilityAbortFailure: return "EligibilityAbortFailure";
    case AuthorityDrainReason::AllocationAbortFailure: return "AllocationAbortFailure";
    case AuthorityDrainReason::StateImageMismatch: return "StateImageMismatch";
    case AuthorityDrainReason::BucketMathIntegrityFailure: return "BucketMathIntegrityFailure";
    case AuthorityDrainReason::StateHashFailure: return "StateHashFailure";
    case AuthorityDrainReason::PayloadHashFailure: return "PayloadHashFailure";
    case AuthorityDrainReason::FingerprintFailure: return "FingerprintFailure";
    case AuthorityDrainReason::PermitFingerprintMismatch: return "PermitFingerprintMismatch";
    case AuthorityDrainReason::PrecommitAbortFailure: return "PrecommitAbortFailure";
    case AuthorityDrainReason::CommitNotApplied: return "CommitNotApplied";
    case AuthorityDrainReason::WitnessCommitFailure: return "WitnessCommitFailure";
    case AuthorityDrainReason::ReceiptMismatch: return "ReceiptMismatch";
    case AuthorityDrainReason::AfterAckEventFailure: return "AfterAckEventFailure";
    case AuthorityDrainReason::AfterAckCancelled: return "AfterAckCancelled";
    case AuthorityDrainReason::AfterAckClockFailure: return "AfterAckClockFailure";
    case AuthorityDrainReason::AfterAckDeadline: return "AfterAckDeadline";
    case AuthorityDrainReason::AfterAckGateClosed: return "AfterAckGateClosed";
    case AuthorityDrainReason::AfterAckEligibilityFailure: return "AfterAckEligibilityFailure";
    case AuthorityDrainReason::TimeoutResolutionFailure: return "TimeoutResolutionFailure";
    case AuthorityDrainReason::ReconcileReceiptMissing: return "ReconcileReceiptMissing";
    case AuthorityDrainReason::ReconcileReceiptMismatch: return "ReconcileReceiptMismatch";
    case AuthorityDrainReason::ReconcileUnexpectedReceipt: return "ReconcileUnexpectedReceipt";
    case AuthorityDrainReason::Unclassified: return "Unclassified";
    case AuthorityDrainReason::StateUnavailable: return "StateUnavailable";
  }
  return "Unclassified";
}

bool AuthorityEngine::MatchesBinding(const policy::Id16& epoch_id,
                                     const policy::Id16& authority_incarnation,
                                     const policy::Digest32& policy_digest) const noexcept {
  const auto state = state_;
  return state && state->header.binding.epoch_id == epoch_id &&
      state->header.binding.authority_incarnation == authority_incarnation &&
      state->header.binding.policy_digest == policy_digest;
}

EventSealResult AuthorityEngine::SealEvents() noexcept {
  auto state = state_;
  if (!state) return EventSealResult::RecorderFailure;
  if (state->gate->phase() == supervisor::EpochPhase::Active)
    return EventSealResult::ActiveEpoch;
  {
    std::lock_guard lock(state->lifecycle_mutex);
    if (state->events_sealed.load(std::memory_order_acquire))
      return EventSealResult::AlreadyFinalized;
    state->finalizing_events.store(true, std::memory_order_release);
    if (state->active_calls != 0) return EventSealResult::Busy;
  }
  bool unresolved = false;
  for (const auto& tenant : state->tenants) {
    std::lock_guard lock(tenant->mutex);
    if (tenant->busy || tenant->uncertain_commit) unresolved = true;
  }
  const auto sealed = unresolved ? state->event_producer->SealIncomplete()
                                 : state->event_producer->Seal();
  state->events_sealed.store(true, std::memory_order_release);
  if (unresolved) return EventSealResult::UnresolvedCommit;
  if (sealed != events::RecorderError::None) {
    (void)state->event_producer->SealIncomplete();
    return EventSealResult::RecorderFailure;
  }
  return EventSealResult::Complete;
}

}  // namespace rateguard::authority

