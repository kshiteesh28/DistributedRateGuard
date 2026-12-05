#pragma once

// Initial-bootstrap handoff to the local EpochGate. A closed gate remains a
// local observation; this binding supplies no durable successor authorization.
#include "supervisor/bootstrap_store.h"
#include "supervisor/docker_process_controller.h"

#include <atomic>
#include <memory>
#include <variant>

namespace rateguard::supervisor {

enum class DockerEpochBindingError : std::uint8_t {
  BootstrapNotReady, SnapshotMismatch, InvalidCandidate, ClockUnavailable,
  ClockMismatch, Cancelled, AllocationFailure,
};
struct DockerEpochBindingFailure final {
  DockerEpochBindingError code{DockerEpochBindingError::BootstrapNotReady};
  BootstrapStoreError bootstrap_error{BootstrapStoreError::None};
};

class DockerEpochBinding;
using DockerEpochBindingResult =
    std::variant<std::unique_ptr<DockerEpochBinding>, DockerEpochBindingFailure>;

// Dependencies are borrowed and must outlive the binding, its gate and every
// operation. Factory obtains its candidate only through store.ReadyCandidate()
// (ownership + durable complete roster validation), then crosschecks Snapshot().
// Production supplies the qualified CreateLinuxDockerProcessController result;
// this handoff does not qualify an arbitrary injected controller or deployment.
[[nodiscard]] DockerEpochBindingResult CreateDockerEpochBinding(
    BootstrapStore& store, platform::IClock& clock,
    IRecoveryProcessController& controller,
    const std::atomic_bool& cancel_requested) noexcept;

class DockerEpochProcessController final : public IProcessController {
 public:
  ~DockerEpochProcessController() override;
  DockerEpochProcessController(const DockerEpochProcessController&) = delete;
  DockerEpochProcessController& operator=(const DockerEpochProcessController&) = delete;
  [[nodiscard]] std::variant<StopAck, ControllerError> RequestStop(
      const Participant& expected, const OperationId& operation_id) override;
  [[nodiscard]] std::variant<ProcessObservation, ControllerError> Inspect(
      const Participant& expected) override;

 private:
  friend DockerEpochBindingResult CreateDockerEpochBinding(
      BootstrapStore&, platform::IClock&, IRecoveryProcessController&,
      const std::atomic_bool&) noexcept;
  DockerEpochProcessController(BootstrapStore& store,
      RuntimeDomainId domain, EpochCandidate candidate,
      platform::IClock& clock, IRecoveryProcessController& controller,
      const std::atomic_bool& cancel_requested);
  [[nodiscard]] bool Contains(const Participant& expected) const noexcept;
  [[nodiscard]] bool BootstrapMatches() noexcept;
  [[nodiscard]] bool ClockMatches() noexcept;
  [[nodiscard]] ObservedContainerTarget Target(const Participant& expected) const;

  const RuntimeDomainId domain_;
  const EpochCandidate candidate_;
  BootstrapStore& store_;
  platform::IClock& clock_;
  IRecoveryProcessController& controller_;
  const std::atomic_bool& cancel_requested_;
};

// Opaque, nonconstructible handoff. candidate() is immutable and controller()
// belongs to this binding; retain the binding for the entire EpochGate lifetime.
class DockerEpochBinding final {
 public:
  ~DockerEpochBinding();
  DockerEpochBinding(const DockerEpochBinding&) = delete;
  DockerEpochBinding& operator=(const DockerEpochBinding&) = delete;
  [[nodiscard]] const EpochCandidate& candidate() const noexcept { return candidate_; }
  [[nodiscard]] IProcessController& controller() const noexcept { return *controller_; }
  [[nodiscard]] const RuntimeDomainId& domain_id() const noexcept { return domain_; }

 private:
  friend DockerEpochBindingResult CreateDockerEpochBinding(
      BootstrapStore&, platform::IClock&, IRecoveryProcessController&,
      const std::atomic_bool&) noexcept;
  DockerEpochBinding(RuntimeDomainId domain, EpochCandidate candidate,
      std::unique_ptr<DockerEpochProcessController> controller);
  const RuntimeDomainId domain_;
  const EpochCandidate candidate_;
  const std::unique_ptr<DockerEpochProcessController> controller_;
};

}  // namespace rateguard::supervisor
