#pragma once

#include "authority/witness_port.h"
#include "platform/linux_process_probe.h"
#include "supervisor/witness_server.h"

#include <atomic>
#include <memory>
#include <string>
#include <variant>

namespace rateguard::authority {

enum class LocalWitnessClientError : std::uint8_t {
  UnsupportedPlatform, InvalidConfiguration, ClockFailure, ProbeFailure,
  SocketFailure, AllocationFailure,
};

struct LocalWitnessClientConfig final {
  std::string socket_path;
  supervisor::RegisteredWitnessPeer expected_server;
  supervisor::witness_v1::EpochBinding binding;
};

class LocalWitnessClient final : public IStateWitness {
 public:
  LocalWitnessClient(const LocalWitnessClient&) = delete;
  LocalWitnessClient& operator=(const LocalWitnessClient&) = delete;
  ~LocalWitnessClient() override;

  [[nodiscard]] static std::variant<std::unique_ptr<LocalWitnessClient>, LocalWitnessClientError> Create(
      LocalWitnessClientConfig config, platform::IClock& clock,
      platform::IRecordedProcessProbe& process_probe) noexcept;

  // Each wire call uses min(caller deadline, current monotonic time + 20 ms);
  // the caller's wider deadline remains an upper bound, never an extension.
  [[nodiscard]] WitnessResult<WitnessPermit> Validate(
      const supervisor::witness_v1::StrictRequest&, const supervisor::witness_v1::BucketImage&,
      platform::MonoNanos, const std::atomic_bool&) noexcept override;
  [[nodiscard]] WitnessResult<WitnessReceipt> Commit(
      const WitnessPermit&, const supervisor::witness_v1::StrictCommit&,
      platform::MonoNanos, const std::atomic_bool&) noexcept override;
  [[nodiscard]] WitnessResult<WitnessQuery> QueryAck(
      const supervisor::witness_v1::StrictCommit&, platform::MonoNanos,
      const std::atomic_bool&) noexcept override;
  [[nodiscard]] WitnessResult<WitnessReceipt> ResolveTimedOutCommit(
      const WitnessPermit&,const supervisor::witness_v1::StrictCommit&,
      platform::MonoNanos,const std::atomic_bool&) noexcept override;
  [[nodiscard]] WitnessResult<std::monostate> Abort(
      const WitnessPermit&, platform::MonoNanos, const std::atomic_bool&) noexcept override;

 private:
  struct State;
  explicit LocalWitnessClient(std::unique_ptr<State> state) noexcept;
  std::unique_ptr<State> state_;
};

}  // namespace rateguard::authority

