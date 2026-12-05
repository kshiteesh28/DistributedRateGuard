#include "backend/protected_backend.h"

#include <limits>
#include <variant>

namespace rateguard::backend {

BackendResult CountingBackend::Forward(const adapter::TrustedRequestContext& context,
    const events::AttemptId& attempt_id, platform::MonoNanos deadline) noexcept {
  try {
    if (!clock_.Healthy()) return {BackendStatus::Unavailable};
    auto sampled = clock_.Now();
    const auto* now = std::get_if<platform::MonoNanos>(&sampled);
    if (!now) return {BackendStatus::Unavailable};
    if (now->value >= deadline.value) return {BackendStatus::DeadlineExceeded};
    std::optional<events::EventRecorder::EventReservation> reservation;
    if (producer_) {
      if (producer_->owner() != events::ProducerOwner::Backend ||
          producer_->epoch_id() != context.registry()->epoch_id() ||
          producer_->policy_digest() != context.registry()->policy_digest())
        return {BackendStatus::RecorderFailure};
      auto reserved = producer_->Reserve();
      auto* slot = std::get_if<events::EventRecorder::EventReservation>(&reserved);
      if (!slot) return {BackendStatus::RecorderFailure};
      reservation.emplace(std::move(*slot));
    }
    // Check immediately before the sample side effect, including time spent
    // obtaining recorder capacity. An abandoned reservation invalidates the run.
    sampled = clock_.Now();
    now = std::get_if<platform::MonoNanos>(&sampled);
    if (!now || !clock_.Healthy()) return {BackendStatus::Unavailable};
    if (now->value >= deadline.value) return {BackendStatus::DeadlineExceeded};
    auto count = completed_count_.load(std::memory_order_relaxed);
    do {
      if (count == std::numeric_limits<std::uint64_t>::max())
        return {BackendStatus::Unavailable};
    } while (!completed_count_.compare_exchange_weak(count, count + 1,
                std::memory_order_relaxed, std::memory_order_relaxed));
    if (producer_) {
      const events::EventV1 event{events::Stage::Completed, events::Outcome::Allow,
                                 attempt_id, now->value, context.cost_units()};
      if (producer_->Publish(std::move(*reservation), event) != events::RecorderError::None)
        return {BackendStatus::RecorderFailure};
    }
    return {BackendStatus::Completed};
  } catch (...) {
    return {BackendStatus::Unavailable};
  }
}

events::RecorderError CountingBackend::SealEvents() noexcept {
  return producer_ ? producer_->Seal() : events::RecorderError::None;
}

}  // namespace rateguard::backend
