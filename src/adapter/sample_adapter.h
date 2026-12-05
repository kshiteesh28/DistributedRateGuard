#pragma once

#include "adapter/forward_attempt.h"
#include "rateguard/security/pinned_peer_rpc_client.h"
#include "supervisor/epoch_gate.h"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <variant>

namespace rateguard::backend { class IProtectedBackend; }

namespace rateguard::adapter {

class TrustedRequestContext;
inline constexpr std::size_t kMaxActiveAdapterAttempts = 1024;

struct SampleAdapterConfig final {
  security::PinnedPeerClientConfig client;
  std::string adapter_participant_id;
  std::uint32_t expected_replica_slot{};
  policy::Id16 expected_replica_incarnation{};
};
enum class AdapterCreateFailure : std::uint8_t {
  InvalidRegistryBinding, InvalidClientBinding, InvalidParticipant,
  GateBindingMismatch, ClockBindingMismatch, EventProducerBindingMismatch,
  ClientConstructionFailed, AllocationFailure,
};
enum class AdapterOutcome : std::uint8_t {
  Forwarded, Limited, Unavailable, Overloaded, Invalid, Unauthenticated,
  Forbidden, DeadlineExceeded, Cancelled, BackendFailure, IncompleteHistory,
};
struct AdapterResult final {
  AdapterOutcome outcome{AdapterOutcome::Unavailable};
  std::uint16_t http_status{503};
  events::AttemptId attempt_id{};
  std::optional<std::uint64_t> retry_delay_ns;
  bool backend_invoked{false};
};
enum class AdapterFinalizeResult : std::uint8_t {
  SealedComplete, ActiveEpoch, Busy, RecorderFailure, AlreadyFinalized,
  SealedIncomplete,
};

// One instance per configured adapter participant per epoch is a startup
// requirement. Counter exhaustion ends admission; no pending state is replayed.
// Injected clocks, gate and backend must outlive their synchronous calls.
class SampleAdapter final {
 public:
  SampleAdapter(const SampleAdapter&) = delete;
  SampleAdapter& operator=(const SampleAdapter&) = delete;
  ~SampleAdapter();
  [[nodiscard]] static std::variant<std::unique_ptr<SampleAdapter>, AdapterCreateFailure>
  Create(SampleAdapterConfig config,
         std::shared_ptr<const security::CertificateRegistry> registry,
         security::ITrustedWallClock& trusted_wall_clock,
         platform::IClock& monotonic_clock, supervisor::EpochGate& gate,
         events::EventRecorder::ProducerHandle&& producer) noexcept;

  [[nodiscard]] std::variant<security::ClientCallGuardPassed,
                             security::ClientCallGuardFailure>
  PrepareConnection(std::chrono::system_clock::time_point deadline) const noexcept;
  [[nodiscard]] AdapterResult Handle(
      const TrustedRequestContext& context, MonoDeadline deadline,
      std::chrono::system_clock::time_point system_deadline,
      const std::atomic<bool>& cancelled, backend::IProtectedBackend& backend) noexcept;
  [[nodiscard]] AdapterFinalizeResult SealEvents() noexcept;
 private:
  struct Impl;
  explicit SampleAdapter(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace rateguard::adapter
