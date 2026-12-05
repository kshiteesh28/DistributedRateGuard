#include "supervisor/docker_epoch_process_controller.h"

#include <algorithm>
#include <new>
#include <utility>

namespace rateguard::supervisor {
namespace {

DockerEpochBindingFailure BindingFailure(DockerEpochBindingError code,
    BootstrapStoreError error = BootstrapStoreError::None) noexcept {
  return {code, error};
}

// Validate the native evidence shape as well as the controller's disposition.
// The qualified controller is responsible for sourcing this from its native
// read-only probe for the exact ObservedContainerTarget supplied below.
bool ValidObserver(const platform::LinuxProcessObservation& evidence) noexcept {
  return evidence.observer_pid_namespace &&
      evidence.observer_pid_namespace->device != 0 &&
      evidence.observer_pid_namespace->inode != 0;
}

bool LiveState(char state) noexcept {
  switch (state) {
    case 'R': case 'S': case 'D': case 'T': case 't': case 'K': case 'W': case 'P': case 'I':
      return true;
    default: return false;
  }
}

bool RunningEvidence(const DockerContainerObservation& observation,
                     const Participant& expected) noexcept {
  if (observation.state != DockerContainerState::Running || !observation.running ||
      observation.restarting || observation.engine_pid != expected.process.pid ||
      observation.exit_evidence_scope != DockerExitEvidenceScope::None ||
      !observation.process_evidence) return false;
  const auto& evidence = *observation.process_evidence;
  return evidence.disposition == platform::LinuxProcessDisposition::LiveIdentityMatched &&
      evidence.reason == platform::LinuxProcessReason::None && ValidObserver(evidence) &&
      evidence.observed_pid_start_ticks == expected.process.pid_start_ticks &&
      LiveState(evidence.observed_state) && evidence.observed_clock_identity &&
      *evidence.observed_clock_identity == expected.clock_identity;
}

bool ExitedEvidence(const DockerContainerObservation& observation) noexcept {
  if (observation.state != DockerContainerState::Exited || observation.running ||
      observation.restarting || observation.engine_pid != 0 ||
      observation.exit_evidence_scope != DockerExitEvidenceScope::RuntimeAndRecordedProcessAbsent ||
      !observation.process_evidence) return false;
  const auto& evidence = *observation.process_evidence;
  // An absent recorded task has no rereadable target time namespace. Requiring
  // the actual native absence shape avoids inventing fresh target provenance.
  return evidence.disposition == platform::LinuxProcessDisposition::RecordedProcessAbsent &&
      evidence.reason == platform::LinuxProcessReason::None && ValidObserver(evidence) &&
      evidence.observed_pid_start_ticks == 0 && evidence.observed_state == 0 &&
      !evidence.observed_clock_identity;
}

bool InWindow(platform::IClock& clock, ControllerDeadline deadline,
              std::uint64_t timeout) noexcept {
  try {
    if (!clock.Healthy() || deadline.at.value < timeout) return false;
    const auto now = clock.Now();
    const auto* value = std::get_if<platform::MonoNanos>(&now);
    return value && value->value >= deadline.at.value - timeout &&
        value->value < deadline.at.value && clock.Healthy();
  } catch (...) { return false; }
}

}  // namespace

DockerEpochProcessController::DockerEpochProcessController(
    BootstrapStore& store, RuntimeDomainId domain, EpochCandidate candidate, platform::IClock& clock,
    IRecoveryProcessController& controller, const std::atomic_bool& cancel_requested)
    : domain_(domain), candidate_(std::move(candidate)), store_(store), clock_(clock),
      controller_(controller), cancel_requested_(cancel_requested) {}
DockerEpochProcessController::~DockerEpochProcessController() = default;

DockerEpochBinding::DockerEpochBinding(RuntimeDomainId domain, EpochCandidate candidate,
    std::unique_ptr<DockerEpochProcessController> controller)
    : domain_(domain), candidate_(std::move(candidate)), controller_(std::move(controller)) {}
DockerEpochBinding::~DockerEpochBinding() = default;

DockerEpochBindingResult CreateDockerEpochBinding(
    BootstrapStore& store, platform::IClock& clock,
    IRecoveryProcessController& controller,
    const std::atomic_bool& cancel_requested) noexcept {
  try {
    if (cancel_requested.load()) return BindingFailure(DockerEpochBindingError::Cancelled);
    auto result = store.ReadyCandidate();
    if (const auto* error = std::get_if<BootstrapStoreError>(&result))
      return BindingFailure(DockerEpochBindingError::BootstrapNotReady, *error);
    auto candidate = std::get<EpochCandidate>(std::move(result));
    if (ValidateEpochCandidate(candidate))
      return BindingFailure(DockerEpochBindingError::InvalidCandidate);
    const auto snapshot = store.Snapshot();
    if (!snapshot || snapshot->records().size() > kMaxParticipants ||
        detail::AllZero(snapshot->domain_id()))
      return BindingFailure(DockerEpochBindingError::SnapshotMismatch);
    const auto snapshot_candidate = snapshot->ReadyCandidate();
    const auto* captured = std::get_if<EpochCandidate>(&snapshot_candidate);
    if (!captured || *captured != candidate)
      return BindingFailure(DockerEpochBindingError::SnapshotMismatch);
    if (!clock.Healthy()) return BindingFailure(DockerEpochBindingError::ClockUnavailable);
    const auto provenance = clock.Provenance();
    const auto* identity = std::get_if<platform::ClockIdentity>(&provenance);
    if (!identity || !clock.Healthy())
      return BindingFailure(DockerEpochBindingError::ClockUnavailable);
    if (*identity != candidate.clock_identity)
      return BindingFailure(DockerEpochBindingError::ClockMismatch);
    if (cancel_requested.load()) return BindingFailure(DockerEpochBindingError::Cancelled);
    const auto domain = snapshot->domain_id();
    auto bridge = std::unique_ptr<DockerEpochProcessController>(
        new DockerEpochProcessController(store, domain, candidate, clock, controller, cancel_requested));
    return std::unique_ptr<DockerEpochBinding>(
        new DockerEpochBinding(domain, std::move(candidate), std::move(bridge)));
  } catch (const std::bad_alloc&) {
    return BindingFailure(DockerEpochBindingError::AllocationFailure);
  } catch (...) { return BindingFailure(DockerEpochBindingError::ClockUnavailable); }
}

bool DockerEpochProcessController::Contains(const Participant& expected) const noexcept {
  // candidate_ was capped before construction; lookup never allocates or grows.
  return std::find(candidate_.participants.begin(), candidate_.participants.end(), expected) !=
      candidate_.participants.end();
}

bool DockerEpochProcessController::BootstrapMatches() noexcept {
  try {
    const auto ready = store_.ReadyCandidate();
    const auto* candidate = std::get_if<EpochCandidate>(&ready);
    if (!candidate || *candidate != candidate_) return false;
    const auto snapshot = store_.Snapshot();
    if (!snapshot || snapshot->domain_id() != domain_ ||
        snapshot->records().size() > kMaxParticipants) return false;
    const auto snapshot_ready = snapshot->ReadyCandidate();
    const auto* captured = std::get_if<EpochCandidate>(&snapshot_ready);
    return captured && *captured == candidate_;
  } catch (...) { return false; }
}

bool DockerEpochProcessController::ClockMatches() noexcept {
  try {
    if (!clock_.Healthy()) return false;
    const auto provenance = clock_.Provenance();
    const auto* identity = std::get_if<platform::ClockIdentity>(&provenance);
    return identity && *identity == candidate_.clock_identity && clock_.Healthy();
  } catch (...) { return false; }
}

ObservedContainerTarget DockerEpochProcessController::Target(const Participant& expected) const {
  return {{domain_, candidate_.epoch_id, candidate_.authority_incarnation,
           candidate_.policy_digest, expected.role, expected.slot_id,
           expected.participant_id, expected.incarnation, expected.process.container_id},
          expected.process.pid, expected.process.pid_start_ticks, expected.clock_identity};
}

std::variant<ProcessObservation, ControllerError> DockerEpochProcessController::Inspect(
    const Participant& expected) {
  try {
    if (!Contains(expected)) return ControllerError::InvalidEvidence;
    if (cancel_requested_.load() || !ClockMatches()) return ControllerError::Unavailable;
    if (!BootstrapMatches()) return ControllerError::Unavailable;
    const auto made = MakeDockerDeadline(clock_, kDockerInspectDefaultTimeoutNanos);
    const auto* deadline = std::get_if<ControllerDeadline>(&made);
    if (!deadline) return ControllerError::Unavailable;
    const RecoveryContainerTarget target = Target(expected);
    if (!ValidateRecoveryContainerTarget(target)) return ControllerError::InvalidEvidence;
    if (cancel_requested_.load() || !ClockMatches() ||
        !InWindow(clock_, *deadline, kDockerInspectDefaultTimeoutNanos))
      return ControllerError::Unavailable;
    const auto result = controller_.Inspect(target, *deadline, cancel_requested_);
    if (!BootstrapMatches() || cancel_requested_.load() || !ClockMatches() ||
        !InWindow(clock_, *deadline, kDockerInspectDefaultTimeoutNanos))
      return ControllerError::Unavailable;
    const auto* observation = std::get_if<DockerContainerObservation>(&result);
    if (!observation || observation->disposition == DockerObservationDisposition::Unknown)
      return ControllerError::Unavailable;
    if (observation->reason != DockerObservationReason::None ||
        observation->exact_container_id != expected.process.container_id ||
        !observation->labels_match || !observation->restart_policy_disabled)
      return ControllerError::InvalidEvidence;
    if (observation->disposition == DockerObservationDisposition::MatchedRunning &&
        RunningEvidence(*observation, expected))
      return ProcessObservation{expected, ProcessState::Running};
    if (observation->disposition == DockerObservationDisposition::MatchedExited &&
        ExitedEvidence(*observation))
      return ProcessObservation{expected, ProcessState::Exited};
    return ControllerError::InvalidEvidence;
  } catch (...) { return ControllerError::Unavailable; }
}

std::variant<StopAck, ControllerError> DockerEpochProcessController::RequestStop(
    const Participant& expected, const OperationId& operation_id) {
  try {
    if (!Contains(expected) || detail::AllZero(operation_id))
      return ControllerError::InvalidEvidence;
    // Deadline-clock failure is known before dispatch. The bridge does not add
    // process inspection requirements that would obstruct a qualified stop.
    if (cancel_requested_.load() || !ClockMatches()) return ControllerError::Unavailable;
    const auto made = MakeDockerDeadline(clock_, kDockerStopDefaultTimeoutNanos);
    const auto* deadline = std::get_if<ControllerDeadline>(&made);
    if (!deadline) return ControllerError::Unavailable;
    const RecoveryContainerTarget target = Target(expected);
    if (!ValidateRecoveryContainerTarget(target)) return ControllerError::InvalidEvidence;
    if (cancel_requested_.load() || !ClockMatches() ||
        !InWindow(clock_, *deadline, kDockerStopDefaultTimeoutNanos))
      return ControllerError::Unavailable;
    // Exactly one request. Every delegate failure, including possibly-sent,
    // remains unavailable; no ACK is promoted to process-exit evidence.
    const auto result = controller_.RequestStop(target, operation_id, *deadline, cancel_requested_);
    if (cancel_requested_.load() || !ClockMatches() ||
        !InWindow(clock_, *deadline, kDockerStopDefaultTimeoutNanos))
      return ControllerError::Unavailable;
    const auto* ack = std::get_if<DockerStopAcknowledgement>(&result);
    if (!ack) return ControllerError::Unavailable;
    if (ack->operation_id != operation_id ||
        (ack->kind != DockerStopAcknowledgement::Kind::Accepted &&
         ack->kind != DockerStopAcknowledgement::Kind::AlreadyStopped))
      return ControllerError::InvalidEvidence;
    return StopAck{operation_id};
  } catch (...) { return ControllerError::Unavailable; }
}

}  // namespace rateguard::supervisor
