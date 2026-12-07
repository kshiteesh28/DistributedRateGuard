#pragma once
#include "supervisor/container_launcher.h"
#include "supervisor/docker_epoch_process_controller.h"
#include "supervisor/manifest_store.h"
#include <mutex>

namespace rateguard::supervisor {
// Production implementation owns authenticated per-process control and witness
// preparation. Every method is bounded; readiness includes policy, credentials,
// shared clock, exact process/epoch identity and independent witness integrity.
class IParticipantReadiness {
 public:
  virtual ~IParticipantReadiness() = default;
  virtual bool Prepare(const EpochCandidate&, const std::string& manifest_directory) noexcept = 0;
  virtual bool Ready(const EpochCandidate&) noexcept = 0;
  // Called only with durable ACTIVE; enables authority/replicas before adapters.
  virtual bool EnableAdapters(const EpochCandidate&, const std::array<std::uint8_t,32>& active_digest) noexcept = 0;
  virtual void DisableAdapters() noexcept = 0;
};
class EpochSupervisor final {
 public:
  // Retain owner and all dependencies for this object's complete lifetime.
  EpochSupervisor(RuntimeOwner&, LaunchJournal&, ContainerLauncher&,
                  platform::IClock&, IParticipantReadiness&, const std::atomic_bool&,
                  HostBootAnchor* host_anchor = nullptr);
  // Initial claim is obtained before launch journal creation, because the fresh
  // owner refuses claims once any other root artifact exists. A recovery owner
  // must use Recover before StartSuccessor; neither adopts old serving state.
  LaunchStatus StartInitial(InitialEpochClaim, const LaunchPlan&, const OperationId&) noexcept;
  LaunchStatus Recover(const OperationId&) noexcept;
  LaunchStatus StartSuccessor(const LaunchPlan&, const OperationId&) noexcept;
  LaunchStatus Drain(const OperationId&) noexcept;
  bool active() const noexcept;
  std::shared_ptr<EpochGate> gate() const noexcept;
 private:
  LaunchStatus Start(InitialEpochClaim, const LaunchPlan&, const OperationId&) noexcept;
  LaunchStatus ValidateHostAnchor(const platform::ClockIdentity* expected = nullptr) noexcept;
  LaunchStatus DrainLocked(const OperationId&, const VerifiedHostBootTransition* = nullptr) noexcept;
  RuntimeOwner& owner_;
  LaunchJournal& journal_;
  ContainerLauncher& launcher_;
  platform::IClock& clock_;
  IParticipantReadiness& readiness_;
  const std::atomic_bool& cancel_;
  HostBootAnchor* const host_anchor_;
  mutable std::mutex mutex_;
  std::unique_ptr<BootstrapStore> bootstrap_;
  std::unique_ptr<DockerEpochBinding> binding_;
  std::shared_ptr<EpochGate> gate_;
  std::unique_ptr<ManifestStore> manifest_;
  bool recovered_{};
  bool active_{};
};
}  // namespace rateguard::supervisor
