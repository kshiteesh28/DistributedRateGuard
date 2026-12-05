#pragma once

#include "adapter/trusted_request_context.h"
#include "platform/clock.h"
#include "src/events/event_recorder.h"

#include <atomic>
#include <cstdint>
#include <optional>
#include <utility>

namespace rateguard::backend {

enum class BackendStatus : std::uint8_t {
  Completed,
  Unavailable,
  DeadlineExceeded,
  RecorderFailure,
};

struct BackendResult final {
  BackendStatus status{BackendStatus::Unavailable};
};

// The adapter's sole protected-backend invocation point. Backends must not
// retry or refund an admission on failure; an invocation is attempted once.
class IProtectedBackend {
 public:
  virtual ~IProtectedBackend() = default;
  [[nodiscard]] virtual BackendResult Forward(
      const adapter::TrustedRequestContext& context,
      const events::AttemptId& attempt_id, platform::MonoNanos deadline) noexcept = 0;
};

// In-process sample protected operation: atomically increment a completion
// counter. This demonstrates backend ownership of Completed, not a network
// service, a distributed deduplicator, or a production backend implementation.
class CountingBackend final : public IProtectedBackend {
 public:
  explicit CountingBackend(platform::IClock& clock,
      std::optional<events::EventRecorder::ProducerHandle> producer = std::nullopt) noexcept
      : clock_(clock), producer_(std::move(producer)) {}
  [[nodiscard]] BackendResult Forward(const adapter::TrustedRequestContext& context,
      const events::AttemptId& attempt_id, platform::MonoNanos deadline) noexcept override;
  [[nodiscard]] std::uint64_t completed_count() const noexcept {
    return completed_count_.load(std::memory_order_relaxed);
  }
  // The embedding server quiesces callers before sealing/exporting a run.
  [[nodiscard]] events::RecorderError SealEvents() noexcept;

 private:
  platform::IClock& clock_;
  std::optional<events::EventRecorder::ProducerHandle> producer_;
  std::atomic<std::uint64_t> completed_count_{0};
};

}  // namespace rateguard::backend
