#pragma once
#include "supervisor/launch_journal.h"
#include "supervisor/bootstrap_store.h"
#include "supervisor/host_boot_anchor.h"
#include <atomic>
#include <memory>
#include <mutex>

namespace rateguard::supervisor {
class ILaunchIdentityReader {
 public:
  virtual ~ILaunchIdentityReader() = default;
  virtual std::variant<ObservedBootstrapIdentity, LaunchError> Read(
      const PlannedParticipant&, std::uint64_t host_pid,
      const platform::ClockIdentity&, ControllerDeadline,
      const std::atomic_bool&) noexcept = 0;
};
// Production reader discovers bounded /proc stat start ticks, then requires
// native recorded-process evidence for boot/PID/time namespaces and liveness.
std::variant<std::unique_ptr<ILaunchIdentityReader>, LaunchError> CreateLinuxLaunchIdentityReader(
    const platform::LinuxProcessProbeConfig&, platform::IClock&) noexcept;

class ContainerLauncher final {
 public:
  ContainerLauncher(LaunchJournal&, std::string qualified_api_version,
      platform::IClock&, std::unique_ptr<IUnixHttpTransport>,
      std::unique_ptr<ILaunchIdentityReader>, IRecoveryProcessController&,
      const std::atomic_bool&);
  // Each mutation is durable before the corresponding dispatch. No retry.
  LaunchStatus CreateAll(std::size_t epoch) noexcept;
  LaunchStatus StartAll(std::size_t epoch, BootstrapStore&) noexcept;
  // Joins every local Start call (no worker can outlive this boundary).
  void JoinStarts() noexcept;
  // Resolves every dispatch-uncertain exact name; absence/conflict blocks.
  LaunchStatus Reconcile(std::size_t epoch) noexcept;
  // Stops ingress/replicas first; all exact exits precede removal fences.
  LaunchStatus Fence(std::size_t epoch, const OperationId&) noexcept;
  // Recovery only: a verified same-host reboot ends prior-boot processes,
  // while exact terminal runtime checks and CID removal still fence Start.
  LaunchStatus FenceAfterVerifiedBootTransition(std::size_t epoch,
      const OperationId&, const VerifiedHostBootTransition&) noexcept;
  IRecoveryProcessController& controller() noexcept { return controller_; }
 private:
  LaunchStatus Observe(std::size_t epoch, std::size_t record, BootstrapStore*) noexcept;
  LaunchStatus Remove(std::size_t epoch, std::size_t record) noexcept;
  LaunchStatus FenceImpl(std::size_t epoch, const OperationId&,
      const VerifiedHostBootTransition*) noexcept;
  DockerTargetBinding Binding(const LaunchEpoch&, const LaunchRecord&) const;
  LaunchJournal& journal_;
  const std::string api_;
  platform::IClock& clock_;
  const std::unique_ptr<IUnixHttpTransport> transport_;
  const std::unique_ptr<ILaunchIdentityReader> identity_reader_;
  IRecoveryProcessController& controller_;
  const std::atomic_bool& cancel_;
  std::mutex starts_;
};
}  // namespace rateguard::supervisor
