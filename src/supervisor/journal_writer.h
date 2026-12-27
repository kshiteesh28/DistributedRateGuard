#pragma once

#include "supervisor/runtime_owner.h"
#include "supervisor/witness_protocol.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <variant>

namespace rateguard::supervisor::witness_v1 {

enum class JournalIoPoint : std::uint8_t {
  BeforeHeaderWrite,
  PartialHeaderWrite,
  BeforeHeaderSync,
  BeforeDirectorySync,
  BeforeRecordWrite,
  PartialRecordWrite,
  BeforeRecordSync,
  AfterRecordSyncBeforeAck,
};

class IJournalIo {
 public:
  virtual ~IJournalIo() = default;
  // Test-only fault seam. The production default is null; every successful
  // path still uses the real filesystem write/fsync syscalls.
  [[nodiscard]] virtual bool FailAt(JournalIoPoint point) noexcept = 0;
};

struct JournalWriterLimits final {
  std::uint64_t max_journal_bytes{kMaxJournalBytes};
  std::size_t max_pending_records{kMaxPendingRecords};
};

// Local bounded diagnostics only: no identifiers, paths or journal payloads.
enum class JournalDrainStage : std::uint8_t {
  Owner=1, Clock, CommitTime, QueueDeadline, Paths, Contents, Validation,
  Encoding, Write, Sync, AfterSyncPaths, AfterSyncChecks, AfterSyncFault,
  CallerWait, CallerClock, CallerCommitTime, Exception, Stop,
  // Append-only values preserve existing diagnostic codes. CallerWait now
  // identifies expiry after enqueue; these distinguish the other two paths.
  CallerDeadlineBeforeQueue, CallerClockWhileWaiting,
};
struct JournalDrainDiagnostic final {
  JournalDrainStage stage;
  Error error;
};

struct TransactionIdentity final {
  EpochBinding binding{};
  std::string tenant_id;
  std::uint64_t version{};
  Digest request_fingerprint{};
  Digest payload_hash{};
};

namespace detail { struct JournalWriterState; }

class DurableAck final {
 public:
  DurableAck(const DurableAck&) noexcept = default;
  DurableAck& operator=(const DurableAck&) noexcept = default;

  [[nodiscard]] const TransactionIdentity& identity() const noexcept { return *identity_; }
  [[nodiscard]] std::uint64_t journal_index() const noexcept { return journal_index_; }
  [[nodiscard]] const Digest& record_hash() const noexcept { return record_hash_; }
  [[nodiscard]] const Digest& payload_hash() const noexcept { return identity_->payload_hash; }

 private:
  friend class JournalWriter;
  friend struct detail::JournalWriterState;
  DurableAck(std::shared_ptr<const TransactionIdentity> identity,
             std::uint64_t index, Digest record_hash) noexcept
      : identity_(std::move(identity)), journal_index_(index), record_hash_(record_hash) {}
  std::shared_ptr<const TransactionIdentity> identity_;
  std::uint64_t journal_index_{};
  Digest record_hash_{};
};

enum class AckQueryState : std::uint8_t { Durable, NotFound, Unknown };
struct AckQuery final {
  AckQueryState state{AckQueryState::Unknown};
  std::optional<DurableAck> ack;
};

class JournalWriter final {
 public:
  JournalWriter(const JournalWriter&) = delete;
  JournalWriter& operator=(const JournalWriter&) = delete;
  ~JournalWriter();

  [[nodiscard]] static Result<std::unique_ptr<JournalWriter>> CreateNew(
      const IWitnessArtifactOwner& owner, const GenesisSeed& seed, platform::IClock& clock,
      IJournalIo* test_io = nullptr, JournalWriterLimits test_limits = {}) noexcept;

  // deadline is an absolute validated CLOCK_MONOTONIC value. Completion is
  // additionally bounded by kCompletionNanos from submission. A timeout can
  // mean that bytes were persisted; callers must query/reconcile, never retry
  // with a new payload or treat the result as NotCommitted.
  [[nodiscard]] Result<DurableAck> AppendAndFlush(
      const StrictCommit& commit, platform::MonoNanos deadline) noexcept;

  // Queries only acknowledgments retained by this live writer instance. It
  // cannot reopen a journal or authorize continued service after a restart.
  [[nodiscard]] AckQuery QueryAck(const StrictCommit& commit) const noexcept;
  [[nodiscard]] const JournalHeader& header() const noexcept;
  [[nodiscard]] bool draining() const noexcept;
  [[nodiscard]] std::optional<JournalDrainDiagnostic> drain_diagnostic() const noexcept;
  [[nodiscard]] JournalWriterLimits limits() const noexcept;
  // Construction handoff only; a state machine never adopts a used writer.
  [[nodiscard]] bool pristine() const noexcept;

 private:
  explicit JournalWriter(std::shared_ptr<detail::JournalWriterState> state) noexcept
      : state_(std::move(state)) {}
  std::shared_ptr<detail::JournalWriterState> state_;
};

}  // namespace rateguard::supervisor::witness_v1
