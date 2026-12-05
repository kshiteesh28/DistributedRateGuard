#pragma once

#include "platform/clock.h"
#include "src/events/event_recorder.h"

#include <atomic>
#include <cstdint>

namespace rateguard::adapter {

struct MonoDeadline final { platform::MonoNanos at; };
enum class ForwardState : std::uint8_t { Pending, ForwardStarted, Expired, Failed };

// An attempt is process-local and never replayed after restart. The only entry
// into ForwardStarted is one successful Pending compare-and-swap.
class ForwardAttempt final {
 public:
  ForwardAttempt(events::AttemptId id, MonoDeadline deadline) noexcept;
  ForwardAttempt(const ForwardAttempt&) = delete;
  ForwardAttempt& operator=(const ForwardAttempt&) = delete;
  [[nodiscard]] bool TryStart(platform::MonoNanos now, bool active,
                              bool cancelled) noexcept;
  void Fail() noexcept;
  [[nodiscard]] ForwardState state() const noexcept;
  [[nodiscard]] const events::AttemptId& id() const noexcept { return id_; }
  [[nodiscard]] MonoDeadline deadline() const noexcept { return deadline_; }
 private:
  const events::AttemptId id_;
  const MonoDeadline deadline_;
  std::atomic<ForwardState> state_{ForwardState::Pending};
};

}  // namespace rateguard::adapter
