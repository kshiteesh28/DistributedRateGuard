#include "adapter/forward_attempt.h"

namespace rateguard::adapter {
ForwardAttempt::ForwardAttempt(events::AttemptId id, MonoDeadline deadline) noexcept
    : id_(id), deadline_(deadline) {}
bool ForwardAttempt::TryStart(platform::MonoNanos now, bool active,
                              bool cancelled) noexcept {
  auto expected = ForwardState::Pending;
  if (now.value >= deadline_.at.value) {
    (void)state_.compare_exchange_strong(expected, ForwardState::Expired,
                                        std::memory_order_acq_rel);
    return false;
  }
  if (!active || cancelled) {
    (void)state_.compare_exchange_strong(expected, ForwardState::Failed,
                                        std::memory_order_acq_rel);
    return false;
  }
  return state_.compare_exchange_strong(expected, ForwardState::ForwardStarted,
                                        std::memory_order_acq_rel);
}
void ForwardAttempt::Fail() noexcept {
  auto expected = ForwardState::Pending;
  (void)state_.compare_exchange_strong(expected, ForwardState::Failed,
                                      std::memory_order_acq_rel);
}
ForwardState ForwardAttempt::state() const noexcept {
  return state_.load(std::memory_order_acquire);
}
}  // namespace rateguard::adapter
