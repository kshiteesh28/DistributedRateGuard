#pragma once

#include "platform/linux_process_probe.h"
#include "supervisor/runtime_owner.h"
#include "supervisor/witness_state.h"

#include <atomic>
#include <memory>
#include <variant>

namespace rateguard::supervisor {

struct RegisteredWitnessPeer final {
  std::uint32_t expected_uid{};
  platform::RecordedLinuxProcess process{};
};

enum class WitnessServerError : std::uint8_t {
  None,
  UnsupportedPlatform, InvalidConfiguration, OwnershipFailure, ClockFailure,
  ProbeFailure, SocketFailure, AlreadyStarted, NotStarted, ResourceLimit,
  AllocationFailure, ShutdownUncertain,
};

class WitnessServer final {
 public:
  WitnessServer(const WitnessServer&) = delete;
  WitnessServer& operator=(const WitnessServer&) = delete;
  ~WitnessServer();

  [[nodiscard]] static std::variant<std::unique_ptr<WitnessServer>, WitnessServerError> Create(
      const IWitnessArtifactOwner& owner, std::shared_ptr<witness_v1::WitnessStateMachine> machine,
      RegisteredWitnessPeer authority, platform::IClock& clock,
      platform::IRecordedProcessProbe& process_probe) noexcept;

  // Starts a fixed four-worker server. It never unlinks an existing socket to
  // acquire the endpoint. Stop requests cancellation and joins every worker;
  // a deadline/cancellation failure is reported as ShutdownUncertain, never a
  // detached or falsely-stopped server.
  [[nodiscard]] WitnessServerError Start() noexcept;
  [[nodiscard]] WitnessServerError Stop(platform::MonoNanos deadline,
                                         const std::atomic_bool& cancel_requested) noexcept;
  [[nodiscard]] bool running() const noexcept;

 private:
  struct State;
  explicit WitnessServer(std::unique_ptr<State> state) noexcept;
  std::unique_ptr<State> state_;
};

}  // namespace rateguard::supervisor
