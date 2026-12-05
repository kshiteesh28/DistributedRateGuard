#include "supervisor/docker_epoch_process_controller.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace {
using namespace rateguard::platform;
using namespace rateguard::supervisor;

#define CHECK(condition) do { \
  if (!(condition)) { \
    std::fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #condition); \
    std::abort(); \
  } \
} while (false)

struct TempRoot final {
  std::string parent;
  std::string root;
  TempRoot() {
    std::array<char, 64> pattern{};
    const std::string seed = "/tmp/rg-epoch-binding-XXXXXX";
    std::copy(seed.begin(), seed.end(), pattern.begin());
    const auto made = ::mkdtemp(pattern.data());
    CHECK(made != nullptr);
    parent = made;
    root = parent + "/runtime";
  }
  ~TempRoot() {
    std::error_code ignored;
    std::filesystem::remove_all(parent, ignored);
  }
};

BootstrapPlan MakePlan() {
  BootstrapPlan plan;
  plan.domain_id.fill(0x10);
  plan.epoch_id.fill(0x11);
  plan.authority_incarnation.fill(0x22);
  plan.policy_digest.fill(0x33);
  plan.expected_clock_identity.boot_uuid.fill(0x44);
  plan.expected_clock_identity.namespace_device = 7;
  plan.expected_clock_identity.namespace_inode = 9;
  plan.expected_clock_identity.clock_id = 1;
  const auto add = [&](ParticipantRole role, std::uint32_t slot, std::string name,
                       std::uint8_t incarnation, char suffix) {
    PlannedParticipant participant;
    participant.role = role;
    participant.slot_id = slot;
    participant.participant_id = std::move(name);
    participant.incarnation.fill(incarnation);
    participant.container_id = std::string(63, 'a') + suffix;
    plan.participants.push_back(std::move(participant));
  };
  add(ParticipantRole::Authority, 0, "authority", 0x22, '1');
  add(ParticipantRole::Replica, 77, "replica", 0x55, '2');
  add(ParticipantRole::Adapter, 0, "adapter-one", 0x66, '3');
  add(ParticipantRole::Witness, 0, "witness", 0x77, '4');
  add(ParticipantRole::Adapter, 0, "adapter-two", 0x68, '5');
  return plan;
}

struct DurableBootstrap final {
  TempRoot temp;
  BootstrapPlan plan{MakePlan()};
  std::unique_ptr<RuntimeOwner> owner;
  std::unique_ptr<BootstrapStore> store;
  explicit DurableBootstrap(bool complete = true) {
    auto opened = RuntimeOwner::CreateNew(temp.root, plan.domain_id);
    CHECK(std::holds_alternative<std::unique_ptr<RuntimeOwner>>(opened));
    owner = std::move(std::get<std::unique_ptr<RuntimeOwner>>(opened));
    auto claim = owner->ClaimInitialEpoch(plan.epoch_id);
    CHECK(std::holds_alternative<InitialEpochClaim>(claim));
    auto created = BootstrapStore::CreateNew(std::move(std::get<InitialEpochClaim>(claim)), plan);
    CHECK(created.ok());
    CHECK(created.visibility == BootstrapVisibility::Durable);
    store = std::move(created.store);
    if (complete) {
      for (std::size_t index = 0; index != plan.participants.size(); ++index) Record(index);
      CHECK(std::holds_alternative<EpochCandidate>(store->ReadyCandidate()));
    }
  }
  void Record(std::size_t index) {
    const auto snapshot = store->Snapshot();
    const auto digest = BootstrapDigestV1(*snapshot);
    CHECK((std::holds_alternative<std::array<std::uint8_t, 32>>(digest)));
    const auto pid = 1000 + index;
    const auto update = store->RecordIdentity(snapshot->revision(),
        std::get<std::array<std::uint8_t, 32>>(digest),
        {plan.participants[index], pid, 5000 + index, plan.expected_clock_identity});
    CHECK(update.store_error == BootstrapStoreError::None);
    CHECK(update.transition_status == BootstrapError::None);
    CHECK(update.visibility == BootstrapVisibility::Durable);
  }
  std::string IntentPath() const {
    return temp.root + "/epoch-" + std::string(32, '1') + "/intent.json";
  }
};

struct FixedClock final : IClock {
  ClockIdentity identity{};
  std::uint64_t now{10'000'000'000ULL};
  bool healthy{true};
  bool fail_now{};
  bool fail_provenance{};
  explicit FixedClock(ClockIdentity value) : identity(value) {}
  ClockFailure Failure() const {
    return {{rateguard::v1::contract::ErrorCategory::Internal,
             rateguard::v1::contract::ErrorCode::Internal,
             rateguard::v1::contract::RetryDisposition::Never,
             rateguard::v1::contract::Commitment::NotCommitted},
            ClockFailureReason::ClockSyscall};
  }
  ClockResult<MonoNanos> Now() override {
    if (fail_now) return Failure();
    return MonoNanos{now};
  }
  ClockResult<ClockIdentity> Provenance() override {
    if (fail_provenance) return Failure();
    return identity;
  }
  bool Healthy() const override { return healthy; }
};

struct Call final {
  ObservedContainerTarget target;
  ControllerDeadline deadline;
  bool stop{};
  OperationId operation{};
};

// Every successful fake response includes the fields produced by the real
// process probe. Bare MatchedRunning/MatchedExited enum values are never proof.
struct QualifiedController final : IRecoveryProcessController {
  std::vector<Call> calls;
  std::vector<std::string> stopped;
  bool exits_after_stop{true};
  bool wrong_operation{};
  std::optional<DockerControllerFailure> inspect_failure;
  std::optional<DockerControllerFailure> stop_failure;
  std::function<void(DockerContainerObservation&)> mutate;
  std::function<void(ControllerDeadline)> after_call;
  std::size_t inventory_calls{};
  std::size_t resolution_calls{};

  DockerInspectResult Inspect(const RecoveryContainerTarget& target,
      ControllerDeadline deadline, const std::atomic_bool&) noexcept override {
    CHECK(std::holds_alternative<ObservedContainerTarget>(target));
    const auto observed = std::get<ObservedContainerTarget>(target);
    calls.push_back({observed, deadline, false, {}});
    if (inspect_failure) return *inspect_failure;
    DockerContainerObservation result;
    const bool exited = exits_after_stop && std::find(stopped.begin(), stopped.end(),
        observed.binding.container_id) != stopped.end();
    result.disposition = exited ? DockerObservationDisposition::MatchedExited
                                : DockerObservationDisposition::MatchedRunning;
    result.reason = DockerObservationReason::None;
    result.exact_container_id = observed.binding.container_id;
    result.state = exited ? DockerContainerState::Exited : DockerContainerState::Running;
    result.labels_match = true;
    result.restart_policy_disabled = true;
    result.running = !exited;
    result.engine_pid = exited ? 0 : observed.host_pid;
    if (exited) {
      result.exit_evidence_scope = DockerExitEvidenceScope::RuntimeAndRecordedProcessAbsent;
      result.process_evidence = LinuxProcessObservation{
          LinuxProcessDisposition::RecordedProcessAbsent, LinuxProcessReason::None,
          0, 0, std::nullopt, LinuxPidNamespaceIdentity{3, 4}};
    } else {
      result.process_evidence = LinuxProcessObservation{
          LinuxProcessDisposition::LiveIdentityMatched, LinuxProcessReason::None,
          observed.pid_start_ticks, 'S', observed.clock_identity,
          LinuxPidNamespaceIdentity{3, 4}};
    }
    if (mutate) mutate(result);
    if (after_call) after_call(deadline);
    return result;
  }
  DockerStopResult RequestStop(const RecoveryContainerTarget& target,
      const OperationId& operation, ControllerDeadline deadline,
      const std::atomic_bool&) noexcept override {
    CHECK(std::holds_alternative<ObservedContainerTarget>(target));
    const auto observed = std::get<ObservedContainerTarget>(target);
    calls.push_back({observed, deadline, true, operation});
    if (stop_failure) return *stop_failure;
    stopped.push_back(observed.binding.container_id);
    auto acknowledgement = DockerStopAcknowledgement{operation};
    if (wrong_operation) ++acknowledgement.operation_id[0];
    if (after_call) after_call(deadline);
    return acknowledgement;
  }
  DockerDomainInventoryResult ListDomainInventory(const DockerDomainInventoryScope&,
      ControllerDeadline, const std::atomic_bool&) noexcept override {
    ++inventory_calls;
    return DockerControllerFailure{DockerControllerErrorCode::TransportUnavailable, false};
  }
  DockerCreateNameResolutionResult ResolveCreateName(const DockerCreateIntentIdentity&,
      ControllerDeadline, const std::atomic_bool&) noexcept override {
    ++resolution_calls;
    return DockerControllerFailure{DockerControllerErrorCode::TransportUnavailable, false};
  }
  std::size_t StopCount() const {
    return static_cast<std::size_t>(std::count_if(calls.begin(), calls.end(),
        [](const auto& call) { return call.stop; }));
  }
};

OperationId Operation() { OperationId result{}; result.fill(0x90); return result; }

std::unique_ptr<DockerEpochBinding> Bind(DurableBootstrap& durable, FixedClock& clock,
    QualifiedController& controller, const std::atomic_bool& cancel) {
  auto result = CreateDockerEpochBinding(*durable.store, clock, controller, cancel);
  CHECK(std::holds_alternative<std::unique_ptr<DockerEpochBinding>>(result));
  auto binding = std::move(std::get<std::unique_ptr<DockerEpochBinding>>(result));
  CHECK(binding != nullptr);
  return binding;
}

std::shared_ptr<EpochGate> Gate(DockerEpochBinding& binding) {
  auto result = EpochGate::Create(binding.candidate(), binding.controller());
  CHECK(std::holds_alternative<std::shared_ptr<EpochGate>>(result));
  return std::get<std::shared_ptr<EpochGate>>(result);
}

void CheckExactTarget(const Call& call, const DockerEpochBinding& binding) {
  const auto& target = call.target;
  const auto& candidate = binding.candidate();
  CHECK(target.binding.domain_id == binding.domain_id());
  CHECK(target.binding.epoch_id == candidate.epoch_id);
  CHECK(target.binding.authority_incarnation == candidate.authority_incarnation);
  CHECK(target.binding.policy_digest == candidate.policy_digest);
  const auto found = std::find_if(candidate.participants.begin(), candidate.participants.end(),
      [&](const auto& participant) { return participant.process.container_id == target.binding.container_id; });
  CHECK(found != candidate.participants.end());
  CHECK(target.binding.role == found->role);
  CHECK(target.binding.slot_id == found->slot_id);
  CHECK(target.binding.participant_id == found->participant_id);
  CHECK(target.binding.incarnation == found->incarnation);
  CHECK(target.host_pid == found->process.pid);
  CHECK(target.pid_start_ticks == found->process.pid_start_ticks);
  CHECK(target.clock_identity == found->clock_identity);
  CHECK(call.deadline.at.value == 10'000'000'000ULL +
      (call.stop ? kDockerStopDefaultTimeoutNanos : kDockerInspectDefaultTimeoutNanos));
  if (call.stop) CHECK(call.operation == Operation());
}

void TestDurableRosterActivationDrainAndLocalClose() {
  DurableBootstrap durable;
  FixedClock clock(durable.plan.expected_clock_identity);
  QualifiedController controller;
  std::atomic_bool cancel{false};
  auto binding = Bind(durable, clock, controller, cancel);
  CHECK(binding->domain_id() == durable.plan.domain_id);
  const auto ready = durable.store->ReadyCandidate();
  CHECK(std::get<EpochCandidate>(ready) == binding->candidate());
  auto gate = Gate(*binding);
  CHECK(std::holds_alternative<std::monostate>(gate->Activate()));
  CHECK(controller.calls.size() == durable.plan.participants.size());
  CHECK(gate->phase() == EpochPhase::Active);
  CHECK(std::holds_alternative<std::monostate>(gate->BeginDrain(Operation(), DrainCause::Requested)));
  CHECK(std::holds_alternative<std::monostate>(gate->FenceAndClose(Operation())));
  CHECK(gate->phase() == EpochPhase::Closed);
  CHECK(controller.StopCount() == durable.plan.participants.size());
  CHECK(controller.calls.size() == 3 * durable.plan.participants.size());
  for (const auto& call : controller.calls) CheckExactTarget(call, *binding);
  bool protected_role_seen = false;
  for (const auto& call : controller.calls) {
    if (!call.stop) continue;
    const auto role = call.target.binding.role;
    if (role == ParticipantRole::Authority || role == ParticipantRole::Witness)
      protected_role_seen = true;
    else CHECK(!protected_role_seen);
  }
  CHECK(controller.inventory_calls == 0 && controller.resolution_calls == 0);
  const auto before = controller.calls.size();
  CHECK(std::holds_alternative<std::monostate>(gate->FenceAndClose(Operation())));
  CHECK(controller.calls.size() == before);
  // CLOSED is local to this fixed roster. The bridge supplies no successor
  // capability, joins no outstanding starts, and does not reset the one-use claim.
  auto successor = durable.plan.epoch_id;
  ++successor[0];
  CHECK(std::holds_alternative<RuntimeOwnerError>(durable.owner->ClaimInitialEpoch(successor)));
}

void TestForeignParticipantsNeverDispatch() {
  DurableBootstrap durable;
  FixedClock clock(durable.plan.expected_clock_identity);
  QualifiedController controller;
  std::atomic_bool cancel{false};
  auto binding = Bind(durable, clock, controller, cancel);
  const auto original = binding->candidate().participants.front();
  std::vector<Participant> foreign;
  auto changed = original; changed.participant_id += "-foreign"; foreign.push_back(changed);
  changed = original; changed.role = ParticipantRole::Adapter; foreign.push_back(changed);
  changed = original; ++changed.slot_id; foreign.push_back(changed);
  changed = original; ++changed.incarnation[0]; foreign.push_back(changed);
  changed = original; changed.process.container_id.back() = 'f'; foreign.push_back(changed);
  changed = original; ++changed.process.pid; foreign.push_back(changed);
  changed = original; ++changed.process.pid_start_ticks; foreign.push_back(changed);
  changed = original; ++changed.clock_identity.namespace_inode; foreign.push_back(changed);
  for (const auto& participant : foreign) {
    CHECK(std::holds_alternative<ControllerError>(binding->controller().Inspect(participant)));
    CHECK(std::holds_alternative<ControllerError>(binding->controller().RequestStop(participant, Operation())));
  }
  CHECK(std::holds_alternative<ControllerError>(binding->controller().RequestStop(original, {})));
  CHECK(controller.calls.empty());
}

void TestRunningEvidenceMustBeCompleteAndConsistent() {
  using Mutation = std::function<void(DockerContainerObservation&)>;
  const std::vector<Mutation> mutations{
      [](auto& o) { o = DockerContainerObservation{}; o.disposition = DockerObservationDisposition::MatchedRunning; },
      [](auto& o) { o.exact_container_id.back() = 'f'; },
      [](auto& o) { o.labels_match = false; },
      [](auto& o) { o.restart_policy_disabled = false; },
      [](auto& o) { o.running = false; },
      [](auto& o) { o.restarting = true; },
      [](auto& o) { o.state = DockerContainerState::Paused; },
      [](auto& o) { ++o.engine_pid; },
      [](auto& o) { o.process_evidence.reset(); },
      [](auto& o) { ++o.process_evidence->observed_pid_start_ticks; },
      [](auto& o) { o.process_evidence->observed_clock_identity.reset(); },
      [](auto& o) { ++o.process_evidence->observed_clock_identity->boot_uuid[0]; },
      [](auto& o) { ++o.process_evidence->observed_clock_identity->namespace_inode; },
      [](auto& o) { o.process_evidence->observer_pid_namespace.reset(); },
      [](auto& o) { o.process_evidence->observer_pid_namespace->inode = 0; },
      [](auto& o) { o.process_evidence->reason = LinuxProcessReason::PidReused; },
      [](auto& o) { o.process_evidence->disposition = LinuxProcessDisposition::MatchedZombie; o.process_evidence->observed_state = 'Z'; },
      [](auto& o) { o.reason = DockerObservationReason::LabelMismatch; },
  };
  for (const auto& mutate : mutations) {
    DurableBootstrap durable;
    FixedClock clock(durable.plan.expected_clock_identity);
    QualifiedController controller;
    controller.mutate = mutate;
    std::atomic_bool cancel{false};
    auto binding = Bind(durable, clock, controller, cancel);
    auto gate = Gate(*binding);
    CHECK(std::holds_alternative<GateError>(gate->Activate()));
    CHECK(gate->phase() == EpochPhase::PreActivation);
    CHECK(controller.StopCount() == 0);
  }
}

void TestExitRequiresQualifiedAbsenceAndNeverStopsProtectedRolesEarly() {
  using Mutation = std::function<void(DockerContainerObservation&)>;
  const std::vector<Mutation> mutations{
      [](auto& o) { o = DockerContainerObservation{}; o.disposition = DockerObservationDisposition::MatchedExited; },
      [](auto& o) { o.disposition = DockerObservationDisposition::Unknown; o.reason = DockerObservationReason::NotFound; },
      [](auto& o) { o.disposition = DockerObservationDisposition::Unknown; o.reason = DockerObservationReason::TransportFailure; },
      [](auto& o) { o.process_evidence.reset(); },
      [](auto& o) { o.exit_evidence_scope = DockerExitEvidenceScope::None; },
      [](auto& o) { o.exit_evidence_scope = DockerExitEvidenceScope::RuntimeOnlyPendingTarget; },
      [](auto& o) { o.process_evidence->disposition = LinuxProcessDisposition::MatchedZombie; o.process_evidence->observed_state = 'Z'; },
      [](auto& o) { o.process_evidence->disposition = LinuxProcessDisposition::Unknown; },
      [](auto& o) { o.process_evidence->reason = LinuxProcessReason::BootMismatch; },
      [](auto& o) { o.process_evidence->observer_pid_namespace.reset(); },
      [](auto& o) { o.process_evidence->observer_pid_namespace->device = 0; },
      [](auto& o) { o.process_evidence->observed_pid_start_ticks = 5000; },
      [](auto& o) { o.process_evidence->observed_state = 'S'; },
      [](auto& o) { o.process_evidence->observed_clock_identity = ClockIdentity{}; },
      [](auto& o) { o.labels_match = false; },
      [](auto& o) { o.restart_policy_disabled = false; },
      [](auto& o) { o.state = DockerContainerState::Dead; },
      [](auto& o) { o.engine_pid = 1000; },
      [](auto& o) { o.running = true; },
      [](auto& o) { o.restarting = true; },
  };
  for (const auto& mutate : mutations) {
    DurableBootstrap durable;
    FixedClock clock(durable.plan.expected_clock_identity);
    QualifiedController controller;
    std::atomic_bool cancel{false};
    auto binding = Bind(durable, clock, controller, cancel);
    auto gate = Gate(*binding);
    CHECK(std::holds_alternative<std::monostate>(gate->Activate()));
    controller.mutate = mutate;
    CHECK(std::holds_alternative<std::monostate>(gate->BeginDrain(Operation(), DrainCause::Requested)));
    CHECK(std::holds_alternative<GateError>(gate->FenceAndClose(Operation())));
    CHECK(gate->phase() == EpochPhase::Draining);
    CHECK(controller.StopCount() == 3);
    for (const auto& call : controller.calls) if (call.stop) {
      CHECK(call.target.binding.role == ParticipantRole::Replica ||
            call.target.binding.role == ParticipantRole::Adapter);
    }
  }
}

void TestAcknowledgementsAndUncertainStopNeverCloseOrRetryAutomatically() {
  for (int kind = 0; kind != 4; ++kind) {
    DurableBootstrap durable;
    FixedClock clock(durable.plan.expected_clock_identity);
    QualifiedController controller;
    std::atomic_bool cancel{false};
    auto binding = Bind(durable, clock, controller, cancel);
    auto gate = Gate(*binding);
    CHECK(std::holds_alternative<std::monostate>(gate->Activate()));
    if (kind == 0) controller.exits_after_stop = false;  // ACK alone.
    if (kind == 1) controller.wrong_operation = true;
    if (kind == 2) controller.stop_failure = DockerControllerFailure{DockerControllerErrorCode::TimedOut, true};
    if (kind == 3) controller.stop_failure = DockerControllerFailure{DockerControllerErrorCode::TransportUnavailable, false};
    CHECK(std::holds_alternative<std::monostate>(gate->BeginDrain(Operation(), DrainCause::Requested)));
    CHECK(std::holds_alternative<GateError>(gate->FenceAndClose(Operation())));
    CHECK(gate->phase() == EpochPhase::Draining);
    CHECK(controller.StopCount() == 3);
    const auto stop_count = controller.StopCount();
    const auto first = binding->candidate().participants.front();
    const auto inspection = binding->controller().Inspect(first);
    CHECK(std::holds_alternative<ProcessObservation>(inspection));
    CHECK(controller.StopCount() == stop_count);
    CHECK(controller.inventory_calls == 0 && controller.resolution_calls == 0);
  }
}

void TestFactoryRejectsIncompleteLostOwnerAndTamperedDurableState() {
  for (int kind = 0; kind != 6; ++kind) {
    DurableBootstrap durable(kind != 0);
    FixedClock clock(durable.plan.expected_clock_identity);
    QualifiedController controller;
    std::atomic_bool cancel{kind == 3};
    if (kind == 1) CHECK(::chmod((durable.temp.root + "/owner.lock").c_str(), 0640) == 0);
    if (kind == 2) CHECK(::chmod(durable.IntentPath().c_str(), 0640) == 0);
    if (kind == 4) ++clock.identity.boot_uuid[0];
    if (kind == 5) {
      const auto snapshot = durable.store->Snapshot();
      const auto digest = BootstrapDigestV1(*snapshot);
      CHECK((std::holds_alternative<std::array<std::uint8_t, 32>>(digest)));
      auto wrong = ObservedBootstrapIdentity{durable.plan.participants.front(),
          9999, 9999, durable.plan.expected_clock_identity};
      const auto update = durable.store->RecordIdentity(snapshot->revision(),
          std::get<std::array<std::uint8_t, 32>>(digest), wrong);
      CHECK(update.visibility == BootstrapVisibility::Durable);
      CHECK(update.snapshot->recovery_required());
    }
    auto result = CreateDockerEpochBinding(*durable.store, clock, controller, cancel);
    CHECK(std::holds_alternative<DockerEpochBindingFailure>(result));
    CHECK(controller.calls.empty());
  }
}

void TestCancellationClockAndDeadlineBoundaries() {
  for (int kind = 0; kind != 10; ++kind) {
    DurableBootstrap durable;
    FixedClock clock(durable.plan.expected_clock_identity);
    QualifiedController controller;
    std::atomic_bool cancel{false};
    auto binding = Bind(durable, clock, controller, cancel);
    const auto first = binding->candidate().participants.front();
    if (kind == 0) cancel.store(true);
    if (kind == 1) clock.fail_now = true;
    if (kind == 2) clock.fail_provenance = true;
    if (kind == 3) clock.healthy = false;
    if (kind == 4) ++clock.identity.namespace_inode;
    if (kind == 5) clock.now = std::numeric_limits<std::uint64_t>::max();
    if (kind == 6) controller.after_call = [&](auto) { cancel.store(true); };
    if (kind == 7) controller.after_call = [&](auto deadline) { clock.now = deadline.at.value; };
    if (kind == 8) controller.after_call = [&](auto) { ++clock.identity.boot_uuid[0]; };
    if (kind == 9) controller.after_call = [&](auto) { --clock.now; };
    CHECK(std::holds_alternative<ControllerError>(binding->controller().Inspect(first)));
    CHECK(controller.calls.size() == (kind >= 6 ? 1U : 0U));
    CHECK(controller.StopCount() == 0);
  }
}

void TestStopAlsoRejectsPostDispatchCancellationAndExpiredEvidence() {
  for (int kind = 0; kind != 3; ++kind) {
    DurableBootstrap durable;
    FixedClock clock(durable.plan.expected_clock_identity);
    QualifiedController controller;
    std::atomic_bool cancel{false};
    auto binding = Bind(durable, clock, controller, cancel);
    const auto first = binding->candidate().participants.front();
    if (kind == 0) controller.after_call = [&](auto) { cancel.store(true); };
    if (kind == 1) controller.after_call = [&](auto deadline) { clock.now = deadline.at.value; };
    if (kind == 2) controller.after_call = [&](auto) { ++clock.identity.boot_uuid[0]; };
    CHECK(std::holds_alternative<ControllerError>(
        binding->controller().RequestStop(first, Operation())));
    CHECK(controller.StopCount() == 1);
    CHECK(controller.calls.size() == 1);
  }
}

void TestPostBindingTamperBlocksActivationButPreservesCapturedDrain() {
  for (const bool tamper_owner : {false, true}) {
    DurableBootstrap durable;
    FixedClock clock(durable.plan.expected_clock_identity);
    QualifiedController controller;
    std::atomic_bool cancel{false};
    auto binding = Bind(durable, clock, controller, cancel);
    auto gate = Gate(*binding);
    const auto path = tamper_owner ? durable.temp.root + "/owner.lock"
                                   : durable.IntentPath();
    CHECK(::chmod(path.c_str(), 0640) == 0);
    CHECK(std::holds_alternative<GateError>(gate->Activate()));
    CHECK(gate->phase() == EpochPhase::PreActivation);
    CHECK(controller.calls.empty());

    CHECK(std::holds_alternative<std::monostate>(
        gate->BeginDrain(Operation(), DrainCause::IntegrityFailure)));
    CHECK(std::holds_alternative<GateError>(gate->FenceAndClose(Operation())));
    CHECK(gate->phase() == EpochPhase::Draining);
    CHECK(controller.calls.size() == 3);
    CHECK(controller.StopCount() == 3);
    for (const auto& call : controller.calls) {
      CHECK(call.target.binding.role == ParticipantRole::Replica ||
            call.target.binding.role == ParticipantRole::Adapter);
      CheckExactTarget(call, *binding);
    }
  }
}

void TestDurableTamperDuringInspectRejectsReturnedRunningEvidence() {
  DurableBootstrap durable;
  FixedClock clock(durable.plan.expected_clock_identity);
  QualifiedController controller;
  std::atomic_bool cancel{false};
  auto binding = Bind(durable, clock, controller, cancel);
  auto gate = Gate(*binding);
  controller.after_call = [&](auto) {
    CHECK(::chmod(durable.IntentPath().c_str(), 0640) == 0);
  };
  CHECK(std::holds_alternative<GateError>(gate->Activate()));
  CHECK(gate->phase() == EpochPhase::PreActivation);
  CHECK(controller.calls.size() == 1);
  CHECK(controller.StopCount() == 0);
  controller.after_call = {};
  const auto& captured = binding->candidate().participants.front();
  CHECK(std::holds_alternative<StopAck>(
      binding->controller().RequestStop(captured, Operation())));
  CHECK(controller.calls.size() == 2);
  CHECK(controller.StopCount() == 1);
  CheckExactTarget(controller.calls.back(), *binding);
}

void TestNoStopUntilCommitLeaseReleased() {
  DurableBootstrap durable;
  FixedClock clock(durable.plan.expected_clock_identity);
  QualifiedController controller;
  std::atomic_bool cancel{false};
  auto binding = Bind(durable, clock, controller, cancel);
  auto gate = Gate(*binding);
  CHECK(std::holds_alternative<std::monostate>(gate->Activate()));
  auto permit = gate->TryAcquireCommitPermit(binding->candidate().epoch_id);
  CHECK(std::holds_alternative<CommitLease>(permit));
  std::optional<CommitLease> lease{std::move(std::get<CommitLease>(permit))};
  CHECK(std::holds_alternative<std::monostate>(gate->BeginDrain(Operation(), DrainCause::Requested)));
  auto blocked = gate->FenceAndClose(Operation());
  CHECK(std::get<GateError>(blocked) == GateError::InFlightCommit);
  CHECK(controller.StopCount() == 0);
  lease.reset();
  CHECK(std::holds_alternative<std::monostate>(gate->FenceAndClose(Operation())));
  CHECK(gate->phase() == EpochPhase::Closed);
}
}  // namespace

int main() {
  TestDurableRosterActivationDrainAndLocalClose();
  TestForeignParticipantsNeverDispatch();
  TestRunningEvidenceMustBeCompleteAndConsistent();
  TestExitRequiresQualifiedAbsenceAndNeverStopsProtectedRolesEarly();
  TestAcknowledgementsAndUncertainStopNeverCloseOrRetryAutomatically();
  TestFactoryRejectsIncompleteLostOwnerAndTamperedDurableState();
  TestCancellationClockAndDeadlineBoundaries();
  TestStopAlsoRejectsPostDispatchCancellationAndExpiredEvidence();
  TestPostBindingTamperBlocksActivationButPreservesCapturedDrain();
  TestDurableTamperDuringInspectRejectsReturnedRunningEvidence();
  TestNoStopUntilCommitLeaseReleased();
  return 0;
}
