#pragma once

#include "supervisor/journal_writer.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace rateguard::supervisor::witness_v1 {
namespace detail { struct WitnessState; struct ReservationProof; }

// Strict-only independent expected-state machine. Construction seeds every
// tenant from the one verified GenesisSeed sample; it is not an activation
// capability and has no restart/recovery path.
class Reservation final {
 public:
  Reservation(const Reservation&) noexcept = default;
  Reservation& operator=(const Reservation&) noexcept = default;
 private:
  friend class WitnessStateMachine;
  explicit Reservation(std::shared_ptr<const detail::ReservationProof> proof) noexcept
      : proof_(std::move(proof)) {}
  std::shared_ptr<const detail::ReservationProof> proof_;
};

class WitnessStateMachine final {
 public:
  WitnessStateMachine(const WitnessStateMachine&) = delete;
  WitnessStateMachine& operator=(const WitnessStateMachine&) = delete;
  ~WitnessStateMachine();

  [[nodiscard]] static Result<std::unique_ptr<WitnessStateMachine>> Create(
      const GenesisSeed& seed, std::unique_ptr<JournalWriter> writer) noexcept;

  // Checks the authority's full current image and request against the
  // independently owned image. A successful result reserves this tenant.
  [[nodiscard]] Result<Reservation> Validate(
      const StrictRequest& request, const BucketImage& supplied_image) noexcept;

  // Recomputes the strict transition independently, appends via the mandatory
  // writer, and publishes expected state only after its DurableAck.
  [[nodiscard]] Result<DurableAck> Commit(
      const Reservation& reservation, const StrictCommit& commit,
      platform::MonoNanos internal_deadline) noexcept;

  // Only releases a reservation that has not entered append. It cannot clear
  // a possibly committed operation or drain latch.
  [[nodiscard]] Check AbortBeforeCommit(const Reservation& reservation) noexcept;

  // May return only the writer's acknowledgment for this exact retained last
  // commit. Querying a draining witness does not restore serving.
  [[nodiscard]] AckQuery QueryAck(const StrictCommit& commit) const noexcept;
  // Read-only continuity proof for the exact live committed postimage. Unlike
  // QueryAck, pending/unapplied or draining state can never return a receipt.
  [[nodiscard]] Result<DurableAck> ResolveTimedOutCommit(const StrictCommit&) const noexcept;

  [[nodiscard]] Result<BucketImage> ExpectedImage(std::string_view tenant_id) const noexcept;
  [[nodiscard]] bool draining() const noexcept;
  [[nodiscard]] std::optional<JournalDrainDiagnostic> journal_drain_diagnostic() const noexcept;
  [[nodiscard]] const JournalHeader& header() const noexcept;

 private:
  explicit WitnessStateMachine(std::shared_ptr<detail::WitnessState> state) noexcept
      : state_(std::move(state)) {}
  std::shared_ptr<detail::WitnessState> state_;
};

}  // namespace rateguard::supervisor::witness_v1
