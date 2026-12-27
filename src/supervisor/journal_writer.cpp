#include "supervisor/journal_writer.h"

#include "supervisor/epoch_artifact_layout.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <new>
#include <limits>
#include <set>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <utility>

namespace rateguard::supervisor::witness_v1 {
namespace {

class Fd final {
 public:
  Fd() = default;
  explicit Fd(int value) noexcept : value_(value) {}
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
  Fd(Fd&& other) noexcept : value_(std::exchange(other.value_, -1)) {}
  Fd& operator=(Fd&& other) noexcept {
    if (this != &other) reset(std::exchange(other.value_, -1));
    return *this;
  }
  ~Fd() { reset(); }
  [[nodiscard]] int get() const noexcept { return value_; }
  [[nodiscard]] bool valid() const noexcept { return value_ >= 0; }
  [[nodiscard]] int release() noexcept { return std::exchange(value_, -1); }
  void reset(int value = -1) noexcept {
    if (value_ >= 0) (void)::close(value_);
    value_ = value;
  }
 private:
  int value_{-1};
};

struct StatIdentity final {
  dev_t device{};
  ino_t inode{};
  uid_t owner{};
  mode_t mode{};
  nlink_t links{};
};

StatIdentity IdentityOf(const struct stat& st) noexcept {
  return {st.st_dev, st.st_ino, st.st_uid, static_cast<mode_t>(st.st_mode & 07777), st.st_nlink};
}

bool SameIdentity(const struct stat& a, const struct stat& b) noexcept {
  return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_uid == b.st_uid &&
         (a.st_mode & 07777) == (b.st_mode & 07777);
}

bool SameIdentity(const struct stat& a, const StatIdentity& b) noexcept {
  return a.st_dev == b.device && a.st_ino == b.inode && a.st_uid == b.owner &&
         (a.st_mode & 07777) == b.mode;
}

bool IsPrivateDirectory(const struct stat& st) noexcept {
  return S_ISDIR(st.st_mode) && st.st_uid == ::geteuid() && (st.st_mode & 07777) == 0700;
}

bool IsPrivateJournal(const struct stat& st) noexcept {
  return S_ISREG(st.st_mode) && st.st_uid == ::geteuid() && (st.st_mode & 07777) == 0600 &&
         st.st_nlink == 1;
}

bool ClockNow(platform::IClock& clock, platform::MonoNanos& out) noexcept {
  try {
    if (!clock.Healthy()) return false;
    const auto result = clock.Now();
    const auto* value = std::get_if<platform::MonoNanos>(&result);
    if (!value || !clock.Healthy()) return false;
    out = *value;
    return true;
  } catch (...) { return false; }
}

bool ClockMatches(platform::IClock& clock, const platform::ClockIdentity& expected) noexcept {
  try {
    if (!clock.Healthy()) return false;
    const auto result = clock.Provenance();
    const auto* identity = std::get_if<platform::ClockIdentity>(&result);
    return identity != nullptr && *identity == expected && clock.Healthy();
  } catch (...) { return false; }
}

bool OwnerValid(const IWitnessArtifactOwner& owner, const RuntimeDomainId& domain) noexcept {
  if (owner.mode() != RuntimeOwnerMode::Fresh || owner.domain_id() != domain) return false;
  return std::holds_alternative<std::monostate>(owner.ValidateOwnership());
}

bool WriteExact(int fd, const std::uint8_t* bytes, std::size_t size) noexcept {
  std::size_t offset = 0;
  while (offset < size) {
    const auto wrote = ::write(fd, bytes + offset, size - offset);
    if (wrote < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (wrote == 0) return false;
    offset += static_cast<std::size_t>(wrote);
  }
  return true;
}

bool WritePartialThenFail(int fd, const std::uint8_t* bytes, std::size_t size) noexcept {
  const auto target = std::max<std::size_t>(1, size / 2);
  std::size_t offset = 0;
  while (offset < target) {
    const auto wrote = ::write(fd, bytes + offset, target - offset);
    if (wrote < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (wrote == 0) return false;
    offset += static_cast<std::size_t>(wrote);
  }
  return false;
}

bool Fault(IJournalIo* hook, JournalIoPoint point) noexcept {
  if (!hook) return false;
  try { return hook->FailAt(point); }
  catch (...) { return true; }
}

bool MatchesStrictInput(const JournalHeader& header,
                        const std::shared_ptr<const policy::PolicySnapshot>& policy_snapshot,
                        const StrictCommit& commit) noexcept {
  if (commit.request.binding != header.binding || commit.request.mode != policy::Mode::Strict ||
      commit.request.tenant_id.empty() || commit.request.tenant_id != commit.before.tenant_id ||
      commit.request.tenant_id != commit.after.tenant_id || commit.request.version == 0 ||
      commit.before.version == std::numeric_limits<std::uint64_t>::max() ||
      commit.before.version + 1 != commit.request.version || commit.after.version != commit.request.version ||
      commit.before.last_refill_ns > commit.commit_ns || commit.after.last_refill_ns != commit.commit_ns ||
      !ValidIdentifier(commit.request.tenant_id) || !ValidIdentifier(commit.request.operation_id)) return false;
  if (!policy_snapshot || policy_snapshot->mode() != policy::Mode::Strict ||
      policy_snapshot->epoch_id() != header.binding.epoch_id ||
      policy_snapshot->authority_incarnation() != header.binding.authority_incarnation) return false;
  const auto* tenant = policy_snapshot->FindTenant(commit.request.tenant_id);
  if (!tenant) return false;
  const auto* operation = tenant->FindOperation(commit.request.operation_id);
  if (!operation || operation->cost_units != commit.request.cost_units ||
      commit.request.cost_units == 0 || commit.request.cost_units > tenant->capacity_units ||
      tenant->capacity_units > std::numeric_limits<std::uint64_t>::max() / kScale ||
      commit.before.balance_subunits > tenant->capacity_units * kScale ||
      commit.after.balance_subunits > tenant->initial_balance_subunits()) return false;
  return true;
}

bool ValidStrictCommit(const JournalHeader& header,
                       const std::shared_ptr<const policy::PolicySnapshot>& policy_snapshot,
                       const StrictCommit& commit) noexcept {
  if (!MatchesStrictInput(header, policy_snapshot, commit)) return false;
  try {
    const auto previous = StateHash(header.binding, commit.before);
    if (const auto* hash = std::get_if<Digest>(&previous); !hash || *hash != commit.request.previous_state_hash) return false;
    const auto next = StateHash(header.binding, commit.after);
    if (const auto* hash = std::get_if<Digest>(&next); !hash || *hash != commit.new_state_hash) return false;
    const auto fingerprint = RequestFingerprint(commit.request);
    if (!std::holds_alternative<Digest>(fingerprint)) return false;
    const auto payload = EncodePayload(commit);
    return std::holds_alternative<std::vector<std::uint8_t>>(payload);
  } catch (...) { return false; }
}

bool RevalidatePaths(const IWitnessArtifactOwner& owner, int root_fd, int epoch_fd,
                     const std::string& epoch_name, int journal_fd,
                     const std::string& journal_name,
                     const RuntimeDomainId& domain,
                     const PolicyDigest& policy_digest,
                     const StatIdentity& root_identity,
                     const StatIdentity& epoch_identity,
                     const StatIdentity& journal_identity) noexcept {
  if (owner.mode()!=RuntimeOwnerMode::Fresh || owner.domain_id()!=domain) return false;
  struct stat root_fd_stat{}, root_path_stat{}, epoch_fd_stat{}, epoch_path_stat{};
  struct stat journal_fd_stat{}, journal_path_stat{};
  if(root_fd < 0) {
    auto duplicate=owner.DuplicateVerifiedEpochFd(epoch_layout_v1::ParseEpochDirectoryName(epoch_name).value_or(EpochId{}),policy_digest);
    auto* current=std::get_if<int>(&duplicate);
    if(!current) return false;
    const bool ok=::fstat(epoch_fd,&epoch_fd_stat)==0 && ::fstat(*current,&epoch_path_stat)==0 &&
      ::fstat(journal_fd,&journal_fd_stat)==0 && ::fstatat(epoch_fd,journal_name.c_str(),&journal_path_stat,AT_SYMLINK_NOFOLLOW)==0 &&
      SameIdentity(epoch_fd_stat,epoch_path_stat) && SameIdentity(epoch_fd_stat,epoch_identity) &&
      SameIdentity(journal_fd_stat,journal_path_stat) && SameIdentity(journal_fd_stat,journal_identity) &&
      IsPrivateDirectory(epoch_fd_stat) && IsPrivateJournal(journal_fd_stat);
    ::close(*current);
    return ok;
  }
  if (!OwnerValid(owner, domain)) return false;
  if (::fstat(root_fd, &root_fd_stat) != 0 || ::fstatat(root_fd, ".", &root_path_stat, AT_SYMLINK_NOFOLLOW) != 0 ||
      ::fstat(epoch_fd, &epoch_fd_stat) != 0 ||
      ::fstatat(root_fd, epoch_name.c_str(), &epoch_path_stat, AT_SYMLINK_NOFOLLOW) != 0 ||
      ::fstat(journal_fd, &journal_fd_stat) != 0 ||
      ::fstatat(epoch_fd, journal_name.c_str(), &journal_path_stat, AT_SYMLINK_NOFOLLOW) != 0) return false;
  return SameIdentity(root_fd_stat, root_path_stat) && SameIdentity(root_fd_stat, root_identity) &&
         SameIdentity(epoch_fd_stat, epoch_path_stat) && SameIdentity(epoch_fd_stat, epoch_identity) &&
         SameIdentity(journal_fd_stat, journal_path_stat) && SameIdentity(journal_fd_stat, journal_identity) &&
         IsPrivateDirectory(root_fd_stat) && IsPrivateDirectory(epoch_fd_stat) && IsPrivateJournal(journal_fd_stat);
}

bool ReadExactAt(int fd, std::uint8_t* bytes, std::size_t size, off_t offset) noexcept {
  std::size_t read = 0;
  while (read < size) {
    const auto result = ::pread(fd, bytes + read, size - read, offset + static_cast<off_t>(read));
    if (result < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (result == 0) return false;
    read += static_cast<std::size_t>(result);
  }
  return true;
}

bool ValidateJournalContents(int fd, std::uint64_t expected_bytes,
                             const std::vector<std::uint8_t>& expected_header,
                             const std::vector<std::uint8_t>& expected_last_record) noexcept {
  struct stat st{};
  if (::fstat(fd, &st) != 0 || !IsPrivateJournal(st) || st.st_size < 0 ||
      static_cast<std::uint64_t>(st.st_size) != expected_bytes ||
      expected_header.size() != kFileHeaderBytes || expected_bytes < kFileHeaderBytes ||
      expected_last_record.size() > kMaxRecordBytes ||
      expected_last_record.size() > expected_bytes - kFileHeaderBytes) return false;
  std::array<std::uint8_t, kFileHeaderBytes> header{};
  if (!ReadExactAt(fd, header.data(), header.size(), 0) ||
      !std::equal(header.begin(), header.end(), expected_header.begin())) return false;
  if (!expected_last_record.empty()) {
    std::array<std::uint8_t, kMaxRecordBytes> last{};
    const auto offset = expected_bytes - expected_last_record.size();
    if (!ReadExactAt(fd, last.data(), expected_last_record.size(), static_cast<off_t>(offset)) ||
        !std::equal(expected_last_record.begin(), expected_last_record.end(), last.begin())) return false;
  }
  return true;
}

}  // namespace

namespace detail {

struct Pending final {
  StrictCommit commit;
  platform::MonoNanos deadline{};
  std::mutex mutex;
  std::condition_variable cv;
  bool complete{};
  bool caller_timed_out{};
  std::optional<Result<DurableAck>> result;
};

struct JournalWriterState final {
  [[nodiscard]] static DurableAck BuildAck(
      std::shared_ptr<const TransactionIdentity> identity, std::uint64_t index,
      Digest record_hash) noexcept {
    return DurableAck(std::move(identity), index, record_hash);
  }
  const IWitnessArtifactOwner* owner{};  // borrowed; owner must outlive the writer
  platform::IClock* clock{};     // borrowed; clock must outlive the writer
  IJournalIo* test_io{};         // borrowed; test hook must outlive the writer
  JournalHeader header{};
  std::shared_ptr<const policy::PolicySnapshot> policy_snapshot;
  platform::ClockIdentity clock_identity{};
  Fd root_fd;
  Fd epoch_fd;
  Fd journal_fd;
  std::string epoch_name;
  std::string journal_name{kJournalFileName};
  StatIdentity root_identity{};
  StatIdentity epoch_identity{};
  StatIdentity journal_identity{};
  std::vector<std::uint8_t> expected_header;
  std::vector<std::uint8_t> last_record_bytes;
  JournalWriterLimits limits{};
  std::uint64_t bytes_written{kFileHeaderBytes};
  std::uint64_t next_index{1};
  Digest previous_record_hash{};
  std::atomic<bool> draining{false};
  std::atomic<std::uint16_t> first_drain{0};
  std::atomic<bool> stopping{false};
  mutable std::mutex mutex;
  std::condition_variable work_cv;
  std::deque<std::shared_ptr<Pending>> queue;
  std::set<std::string, std::less<>> pending_tenants;
  std::map<std::string, std::optional<DurableAck>, std::less<>> acknowledgments;
  std::thread worker;
};

}  // namespace detail

namespace {

void RecordDrain(detail::JournalWriterState& state, Error error,
                 JournalDrainStage stage) noexcept {
  const auto encoded=static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(stage)<<8U)|static_cast<std::uint16_t>(error));
  std::uint16_t empty=0;
  (void)state.first_drain.compare_exchange_strong(empty,encoded,
      std::memory_order_release,std::memory_order_relaxed);
}

void Complete(const std::shared_ptr<detail::Pending>& pending, Result<DurableAck> result) noexcept {
  try {
    {
      std::lock_guard lock(pending->mutex);
      if (pending->complete) return;
      pending->result.emplace(std::move(result));
      pending->complete = true;
    }
    pending->cv.notify_all();
  } catch (...) {
    std::lock_guard lock(pending->mutex);
    pending->result.emplace(Error::AllocationFailure);
    pending->complete = true;
    pending->cv.notify_all();
  }
}

void RemovePendingTenant(detail::JournalWriterState& state, std::string_view tenant) noexcept {
  try {
    std::lock_guard lock(state.mutex);
    auto it = state.pending_tenants.find(tenant);
    if (it != state.pending_tenants.end()) state.pending_tenants.erase(it);
  } catch (...) { RecordDrain(state,Error::IoFailure,JournalDrainStage::Exception); state.draining.store(true, std::memory_order_release); }
}

void FailQueued(detail::JournalWriterState& state, Error error) noexcept {
  std::deque<std::shared_ptr<detail::Pending>> queued;
  try {
    {
      std::lock_guard lock(state.mutex);
      queued.swap(state.queue);
      state.pending_tenants.clear();
    }
    for (const auto& pending : queued) Complete(pending, error);
  } catch (...) {
    RecordDrain(state,Error::IoFailure,JournalDrainStage::Exception);
    state.draining.store(true, std::memory_order_release);
  }
}

void WorkerLoop(std::shared_ptr<detail::JournalWriterState> state) noexcept {
  for (;;) {
    std::shared_ptr<detail::Pending> pending;
    try {
      std::unique_lock lock(state->mutex);
      state->work_cv.wait(lock, [&] {
        return state->stopping.load(std::memory_order_acquire) || !state->queue.empty();
      });
      if (state->stopping.load(std::memory_order_acquire)) {
        lock.unlock();
        RecordDrain(*state,Error::Draining,JournalDrainStage::Stop);
        state->draining.store(true, std::memory_order_release);
        FailQueued(*state, Error::Draining);
        return;
      }
      pending = std::move(state->queue.front());
      state->queue.pop_front();
    } catch (...) {
      RecordDrain(*state,Error::IoFailure,JournalDrainStage::Exception);
      state->draining.store(true, std::memory_order_release);
      FailQueued(*state, Error::IoFailure);
      return;
    }

    Error failure = Error::DurabilityUncertain;
    auto failure_stage=JournalDrainStage::Validation;
    bool durable = false;
    std::optional<DurableAck> ack_result;
    try {
      if (state->draining.load(std::memory_order_acquire) || state->stopping.load(std::memory_order_acquire)) {
        failure = Error::Draining;
        failure_stage=JournalDrainStage::Stop;
      } else if (!OwnerValid(*state->owner, state->header.binding.domain_id)) {
        failure = Error::OwnershipFailure;
        failure_stage=JournalDrainStage::Owner;
      } else if (!ClockMatches(*state->clock, state->clock_identity)) {
        failure = Error::ClockUnavailable;
        failure_stage=JournalDrainStage::Clock;
      } else {
        platform::MonoNanos now{};
        if (!ClockNow(*state->clock, now)) {
          failure = Error::ClockUnavailable;
          failure_stage=JournalDrainStage::Clock;
        } else if (pending->commit.commit_ns < state->header.genesis_ns ||
                   pending->commit.commit_ns > now.value) {
          failure = Error::StateMismatch;
          failure_stage=JournalDrainStage::CommitTime;
        } else if (now.value >= pending->deadline.value) {
          failure = Error::DurabilityUncertain;
          failure_stage=JournalDrainStage::QueueDeadline;
        } else if (!RevalidatePaths(*state->owner, state->root_fd.get(), state->epoch_fd.get(),
                                    state->epoch_name, state->journal_fd.get(), state->journal_name,
                                    state->header.binding.domain_id, state->header.binding.policy_digest,
                                    state->root_identity, state->epoch_identity, state->journal_identity)) {
          failure = Error::OwnershipFailure;
          failure_stage=JournalDrainStage::Paths;
        } else if (!ValidateJournalContents(state->journal_fd.get(), state->bytes_written,
                                            state->expected_header, state->last_record_bytes)) {
          failure = Error::DurabilityUncertain;
          failure_stage=JournalDrainStage::Contents;
        } else {
          const auto fingerprint = RequestFingerprint(pending->commit.request);
          const auto* request_fp = std::get_if<Digest>(&fingerprint);
          const auto payload_hash = PayloadHash(pending->commit);
          const auto* payload_fp = std::get_if<Digest>(&payload_hash);
          if (!request_fp || !payload_fp ||
              !ValidStrictCommit(state->header, state->policy_snapshot, pending->commit)) {
              // The seed's policy is validated at construction; the complete
              // request/state/hash check is performed by the state machine
              // before reaching this storage-only writer.
            failure = Error::StateMismatch;
          } else {
            std::optional<DurableAck> previous_ack;
            bool sequence_ok = true;
            {
              std::lock_guard lock(state->mutex);
              const auto it = state->acknowledgments.find(pending->commit.request.tenant_id);
              if (it != state->acknowledgments.end() && it->second) previous_ack = *it->second;
            }
            if (previous_ack) {
              const auto& previous_identity = previous_ack->identity();
              if (pending->commit.request.version == previous_identity.version &&
                  *request_fp == previous_identity.request_fingerprint &&
                  *payload_fp == previous_identity.payload_hash) {
                // Exact retry of the one retained durable transaction for
                // this tenant. Return its receipt without writing a second row.
                ack_result = *previous_ack;
              } else if (pending->commit.request.version == previous_identity.version) {
                failure = Error::FingerprintConflict;
                sequence_ok = false;
              } else if (pending->commit.request.version <= previous_identity.version) {
                failure = Error::StaleVersion;
                sequence_ok = false;
              } else if (previous_identity.version == std::numeric_limits<std::uint64_t>::max() ||
                         pending->commit.request.version != previous_identity.version + 1) {
                failure = Error::SkippedVersion;
                sequence_ok = false;
              }
            } else if (pending->commit.request.version != 1) {
              failure = pending->commit.request.version == 0 ? Error::StaleVersion : Error::SkippedVersion;
              sequence_ok = false;
            }
            if (!ack_result && sequence_ok && state->next_index == 0) {
              failure = Error::VersionExhausted;
              sequence_ok = false;
            }
            if (!ack_result && sequence_ok) {
              auto encoded_result = EncodeRecord(pending->commit, state->next_index, state->previous_record_hash);
              const auto* encoded = std::get_if<EncodedRecord>(&encoded_result);
              if (!encoded) {
                failure = std::get<Error>(encoded_result);
                failure_stage=JournalDrainStage::Encoding;
              } else if (encoded->bytes.empty() || encoded->bytes.size() > kMaxRecordBytes ||
                         encoded->bytes.size() > state->limits.max_journal_bytes - state->bytes_written ||
                         *payload_fp != encoded->payload_hash) {
                failure = Error::ResourceLimit;
              } else {
              std::vector<std::uint8_t> retained_record = encoded->bytes;
              TransactionIdentity identity{state->header.binding, pending->commit.request.tenant_id,
                  pending->commit.request.version, *request_fp, encoded->payload_hash};
              auto identity_ptr = std::make_shared<const TransactionIdentity>(std::move(identity));
              DurableAck proposed = detail::JournalWriterState::BuildAck(
                  identity_ptr, encoded->index, encoded->record_hash);
              bool ack_slot_created = false;
              {
                std::lock_guard lock(state->mutex);
                auto [it, inserted] = state->acknowledgments.try_emplace(
                    pending->commit.request.tenant_id, std::nullopt);
                (void)it;
                ack_slot_created = inserted;
              }
              const auto clear_ack_slot = [&]() noexcept {
                if (!ack_slot_created) return;
                try {
                  std::lock_guard lock(state->mutex);
                  const auto it = state->acknowledgments.find(pending->commit.request.tenant_id);
                  if (it != state->acknowledgments.end() && !it->second) state->acknowledgments.erase(it);
                } catch (...) { RecordDrain(*state,Error::IoFailure,JournalDrainStage::Exception); state->draining.store(true, std::memory_order_release); }
              };
              if (Fault(state->test_io, JournalIoPoint::BeforeRecordWrite)) {
                clear_ack_slot();
                failure = Error::IoFailure;
                failure_stage=JournalDrainStage::Write;
              } else if (Fault(state->test_io, JournalIoPoint::PartialRecordWrite)) {
                (void)WritePartialThenFail(state->journal_fd.get(), encoded->bytes.data(), encoded->bytes.size());
                clear_ack_slot();
                failure = Error::DurabilityUncertain;
                failure_stage=JournalDrainStage::Write;
              } else if (!WriteExact(state->journal_fd.get(), encoded->bytes.data(), encoded->bytes.size())) {
                clear_ack_slot();
                failure = Error::DurabilityUncertain;
                failure_stage=JournalDrainStage::Write;
              } else if (Fault(state->test_io, JournalIoPoint::BeforeRecordSync) ||
                         ::fsync(state->journal_fd.get()) != 0) {
                clear_ack_slot();
                failure = Error::DurabilityUncertain;
                failure_stage=JournalDrainStage::Sync;
              } else {
                durable = true;
                state->bytes_written += static_cast<std::uint64_t>(encoded->bytes.size());
                state->previous_record_hash = encoded->record_hash;
                state->last_record_bytes.swap(retained_record);
                if (state->next_index == std::numeric_limits<std::uint64_t>::max()) state->next_index = 0;
                else ++state->next_index;
                {
                  std::lock_guard lock(state->mutex);
                  auto it = state->acknowledgments.find(pending->commit.request.tenant_id);
                  if (it != state->acknowledgments.end()) it->second = proposed;
                }
                platform::MonoNanos final_now{};
                const bool paths_ok = RevalidatePaths(*state->owner, state->root_fd.get(), state->epoch_fd.get(),
                                    state->epoch_name, state->journal_fd.get(), state->journal_name,
                                    state->header.binding.domain_id, state->header.binding.policy_digest, state->root_identity, state->epoch_identity,
                                    state->journal_identity);
                if (!paths_ok) {
                  std::lock_guard lock(state->mutex);
                  const auto it = state->acknowledgments.find(pending->commit.request.tenant_id);
                  if (it != state->acknowledgments.end() && it->second &&
                      it->second->journal_index() == proposed.journal_index()) it->second.reset();
                }
                const bool final_ok = paths_ok && ClockMatches(*state->clock, state->clock_identity) &&
                    ClockNow(*state->clock, final_now) &&
                    final_now.value >= pending->commit.commit_ns &&
                    final_now.value >= state->header.genesis_ns &&
                    final_now.value < pending->deadline.value &&
                    RevalidatePaths(*state->owner, state->root_fd.get(), state->epoch_fd.get(),
                                    state->epoch_name, state->journal_fd.get(), state->journal_name,
                                    state->header.binding.domain_id, state->header.binding.policy_digest, state->root_identity, state->epoch_identity,
                                    state->journal_identity);
                if (!final_ok || Fault(state->test_io, JournalIoPoint::AfterRecordSyncBeforeAck)) {
                  failure_stage=!paths_ok?JournalDrainStage::AfterSyncPaths:
                      !final_ok?JournalDrainStage::AfterSyncChecks:JournalDrainStage::AfterSyncFault;
                  RecordDrain(*state,Error::DurabilityUncertain,failure_stage);
                  state->draining.store(true, std::memory_order_release);
                  failure = Error::DurabilityUncertain;
                } else {
                  ack_result = proposed;
                }
              }
              }
            }
          }
        }
      }
    } catch (const std::bad_alloc&) {
      failure = durable ? Error::DurabilityUncertain : Error::AllocationFailure;
      failure_stage=JournalDrainStage::Exception;
    } catch (...) {
      failure = durable ? Error::DurabilityUncertain : Error::IoFailure;
      failure_stage=JournalDrainStage::Exception;
    }

    if (!ack_result) {
      RecordDrain(*state,failure,failure_stage);
      state->draining.store(true, std::memory_order_release);
    }
    RemovePendingTenant(*state, pending->commit.request.tenant_id);
    if (ack_result) Complete(pending, *ack_result);
    else Complete(pending, failure);
    if (state->draining.load(std::memory_order_acquire)) FailQueued(*state, Error::Draining);
  }
}

}  // namespace

JournalWriter::~JournalWriter() {
  if (!state_) return;
  state_->stopping.store(true, std::memory_order_release);
  state_->work_cv.notify_all();
  if (state_->worker.joinable()) state_->worker.join();
}

Result<std::unique_ptr<JournalWriter>> JournalWriter::CreateNew(
    const IWitnessArtifactOwner& owner, const GenesisSeed& seed, platform::IClock& clock,
    IJournalIo* test_io, JournalWriterLimits limits) noexcept {
  bool journal_created = false;
  bool journal_synced = false;
  try {
  if (limits.max_journal_bytes < kFileHeaderBytes || limits.max_journal_bytes > kMaxJournalBytes ||
      limits.max_pending_records == 0 || limits.max_pending_records > kMaxPendingRecords)
    return Error::ResourceLimit;
  if (!owner.AllowsEpoch(seed.binding().epoch_id, seed.binding().policy_digest) || owner.mode() != RuntimeOwnerMode::Fresh || !OwnerValid(owner, seed.binding().domain_id) ||
      seed.binding().domain_id != owner.domain_id() || !seed.policy() ||
      seed.policy()->mode() != policy::Mode::Strict ||
      seed.policy()->epoch_id() != seed.binding().epoch_id ||
      seed.policy()->authority_incarnation() != seed.binding().authority_incarnation ||
      !ValidBinding(seed.binding())) return Error::OwnershipFailure;
  if (!ClockMatches(clock, seed.clock_identity())) return Error::ClockUnavailable;
  platform::MonoNanos initial_now{};
  if (!ClockNow(clock, initial_now) || initial_now.value < seed.header().genesis_ns)
    return Error::ClockUnavailable;

  auto header_bytes_result = EncodeHeader(seed.header());
  const auto* header_bytes = std::get_if<std::vector<std::uint8_t>>(&header_bytes_result);
  if (!header_bytes || header_bytes->size() != kFileHeaderBytes) return Error::EncodingFailure;
  auto epoch_name_result = epoch_layout_v1::FormatEpochDirectoryName(seed.binding().epoch_id);
  const auto* epoch_name_value = std::get_if<std::string>(&epoch_name_result);
  if (!epoch_name_value) return Error::InvalidDirectory;
  const std::string epoch_name = *epoch_name_value;

  // Allocate all writer-owned metadata and the worker before publishing the
  // journal file. A failure after the file and directory are synced must not
  // be misreported as a clean pre-creation allocation failure.
  auto state = std::make_shared<detail::JournalWriterState>();
  state->owner = &owner;
  state->clock = &clock;
  state->test_io = test_io;
  state->header = seed.header();
  state->policy_snapshot = seed.policy();
  state->clock_identity = seed.clock_identity();
  state->limits = limits;
  state->epoch_name = epoch_name;
  state->expected_header = *header_bytes;
  auto writer = std::unique_ptr<JournalWriter>(new JournalWriter(state));
  state->worker = std::thread([state] { WorkerLoop(state); });

  auto* native_owner=dynamic_cast<const RuntimeOwner*>(&owner);
  auto root_dup_result = native_owner ? native_owner->DuplicateRootFd() : DuplicateFdResult{RuntimeOwnerError::InvalidRoot};
  const auto* root_dup = std::get_if<int>(&root_dup_result);
  if (native_owner && (!root_dup || *root_dup < 0)) return Error::OwnershipFailure;
  Fd root_fd(root_dup ? *root_dup : -1);
  struct stat root_stat{};
  if (native_owner && (::fstat(root_fd.get(), &root_stat) != 0 || !IsPrivateDirectory(root_stat))) return Error::InvalidDirectory;
  const StatIdentity original_root_identity = IdentityOf(root_stat);

  auto delegated_epoch=owner.DuplicateEpochFd(seed.binding().epoch_id,seed.binding().policy_digest);
  const auto* delegated_fd=std::get_if<int>(&delegated_epoch);
  const int epoch_raw = native_owner ? ::openat(root_fd.get(), epoch_name.c_str(),
      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK) : (delegated_fd ? *delegated_fd : -1);
  if(native_owner && delegated_fd) ::close(*delegated_fd);
  if (epoch_raw < 0) return errno == ENOENT ? Error::InvalidDirectory : Error::OwnershipFailure;
  Fd epoch_fd(epoch_raw);
  struct stat epoch_stat{}, epoch_path_stat{};
  if (::fstat(epoch_fd.get(), &epoch_stat) != 0 || !IsPrivateDirectory(epoch_stat) ||
      (native_owner ? ::fstatat(root_fd.get(), epoch_name.c_str(), &epoch_path_stat, AT_SYMLINK_NOFOLLOW) : ::fstat(epoch_fd.get(),&epoch_path_stat)) != 0 ||
      !SameIdentity(epoch_stat, epoch_path_stat)) return Error::InvalidDirectory;
  const StatIdentity original_epoch_identity = IdentityOf(epoch_stat);

  const int journal_raw = ::openat(epoch_fd.get(), kJournalFileName,
      O_RDWR | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
  if (journal_raw < 0) return errno == EEXIST ? Error::AlreadyExists : Error::IoFailure;
  Fd journal_fd(journal_raw);
  journal_created = true;
  if (::fchmod(journal_fd.get(), 0600) != 0) return Error::IoFailure;
  struct stat journal_stat{}, journal_path_stat{};
  if (::fstat(journal_fd.get(), &journal_stat) != 0 || !IsPrivateJournal(journal_stat) ||
      ::fstatat(epoch_fd.get(), kJournalFileName, &journal_path_stat, AT_SYMLINK_NOFOLLOW) != 0 ||
      !SameIdentity(journal_stat, journal_path_stat)) return Error::InvalidDirectory;
  const StatIdentity original_journal_identity = IdentityOf(journal_stat);

  if (Fault(test_io, JournalIoPoint::BeforeHeaderWrite)) return Error::IoFailure;
  if (Fault(test_io, JournalIoPoint::PartialHeaderWrite)) {
    (void)WritePartialThenFail(journal_fd.get(), header_bytes->data(), header_bytes->size());
    return Error::DurabilityUncertain;
  }
  if (!WriteExact(journal_fd.get(), header_bytes->data(), header_bytes->size())) return Error::DurabilityUncertain;
  if (Fault(test_io, JournalIoPoint::BeforeHeaderSync) || ::fsync(journal_fd.get()) != 0)
    return Error::DurabilityUncertain;
  if (Fault(test_io, JournalIoPoint::BeforeDirectorySync) || ::fsync(epoch_fd.get()) != 0)
    return Error::DurabilityUncertain;
  journal_synced = true;
  platform::MonoNanos actual_now{};
  if (!OwnerValid(owner, seed.binding().domain_id) || !ClockMatches(clock, seed.clock_identity()) ||
      !ClockNow(clock, actual_now) || actual_now.value < seed.header().genesis_ns ||
      (native_owner && ::fstat(root_fd.get(), &root_stat) != 0) || ::fstat(epoch_fd.get(), &epoch_stat) != 0 ||
      ::fstat(journal_fd.get(), &journal_stat) != 0 ||
      (native_owner ? ::fstatat(root_fd.get(), epoch_name.c_str(), &epoch_path_stat, AT_SYMLINK_NOFOLLOW) : ::fstat(epoch_fd.get(),&epoch_path_stat)) != 0 ||
      ::fstatat(epoch_fd.get(), kJournalFileName, &journal_path_stat, AT_SYMLINK_NOFOLLOW) != 0 ||
      (native_owner && !SameIdentity(root_stat, original_root_identity)) || !SameIdentity(epoch_stat, original_epoch_identity) ||
      !SameIdentity(journal_stat, original_journal_identity) ||
      !SameIdentity(epoch_stat, epoch_path_stat) || !SameIdentity(journal_stat, journal_path_stat))
    return Error::DurabilityUncertain;

  state->root_identity = original_root_identity;
  state->epoch_identity = original_epoch_identity;
  state->journal_identity = original_journal_identity;
  state->root_fd = std::move(root_fd);
  state->epoch_fd = std::move(epoch_fd);
  state->journal_fd = std::move(journal_fd);
  return writer;
  } catch (const std::bad_alloc&) {
    return journal_created || journal_synced ? Error::DurabilityUncertain : Error::AllocationFailure;
  } catch (...) {
    return journal_created || journal_synced ? Error::DurabilityUncertain : Error::IoFailure;
  }
}

Result<DurableAck> JournalWriter::AppendAndFlush(
    const StrictCommit& commit, platform::MonoNanos deadline) noexcept try {
  if (!state_ || state_->draining.load(std::memory_order_acquire)) return Error::Draining;
  if (!MatchesStrictInput(state_->header, state_->policy_snapshot, commit)) return Error::InvalidRequest;

  if (!ClockMatches(*state_->clock, state_->clock_identity)) {
    RecordDrain(*state_,Error::ClockUnavailable,JournalDrainStage::CallerClock);
    state_->draining.store(true, std::memory_order_release);
    return Error::ClockUnavailable;
  }
  platform::MonoNanos now{};
  if (!ClockNow(*state_->clock, now)) {
    RecordDrain(*state_,Error::ClockUnavailable,JournalDrainStage::CallerClock);
    state_->draining.store(true, std::memory_order_release);
    return Error::ClockUnavailable;
  }
  if (commit.commit_ns < state_->header.genesis_ns || commit.commit_ns > now.value) {
    RecordDrain(*state_,Error::StateMismatch,JournalDrainStage::CallerCommitTime);
    state_->draining.store(true, std::memory_order_release);
    return Error::StateMismatch;
  }
  if (deadline.value <= now.value) {
    RecordDrain(*state_,Error::DurabilityUncertain,JournalDrainStage::CallerDeadlineBeforeQueue);
    state_->draining.store(true, std::memory_order_release);
    return Error::DurabilityUncertain;
  }
  const auto internal_deadline = now.value > std::numeric_limits<std::uint64_t>::max() - kCompletionNanos
      ? std::numeric_limits<std::uint64_t>::max() : now.value + kCompletionNanos;
  const platform::MonoNanos effective_deadline{std::min(deadline.value, internal_deadline)};

  std::shared_ptr<detail::Pending> pending;
  {
    std::lock_guard lock(state_->mutex);
    if (state_->stopping.load(std::memory_order_acquire) || state_->draining.load(std::memory_order_acquire))
      return Error::Draining;
    if (state_->pending_tenants.size() >= state_->limits.max_pending_records ||
        state_->pending_tenants.contains(commit.request.tenant_id)) return Error::Busy;
    state_->pending_tenants.insert(commit.request.tenant_id);
    try {
      pending = std::make_shared<detail::Pending>();
      pending->commit = commit;
      pending->deadline = effective_deadline;
    } catch (...) {
      state_->pending_tenants.erase(commit.request.tenant_id);
      throw;
    }
    state_->queue.push_back(pending);
  }
  state_->work_cv.notify_one();

  for (;;) {
    {
      std::unique_lock lock(pending->mutex);
      if (pending->complete && pending->result) return std::move(*pending->result);
      const auto wait_for = std::chrono::milliseconds(1);
      pending->cv.wait_for(lock, wait_for, [&] { return pending->complete; });
      if (pending->complete && pending->result) return std::move(*pending->result);
    }
    platform::MonoNanos current{};
    const bool clock_ok=ClockNow(*state_->clock, current);
    if (!clock_ok || current.value >= effective_deadline.value) {
      RecordDrain(*state_,Error::DurabilityUncertain,clock_ok?
          JournalDrainStage::CallerWait:JournalDrainStage::CallerClockWhileWaiting);
      {
        std::lock_guard lock(pending->mutex);
        pending->caller_timed_out = true;
      }
      state_->draining.store(true, std::memory_order_release);
      state_->work_cv.notify_all();
      return Error::DurabilityUncertain;
    }
  }
} catch (const std::bad_alloc&) {
  if (state_) {
    RecordDrain(*state_,Error::AllocationFailure,JournalDrainStage::Exception);
    state_->draining.store(true, std::memory_order_release);
  }
  return Error::AllocationFailure;
} catch (...) {
  if (state_) {
    RecordDrain(*state_,Error::IoFailure,JournalDrainStage::Exception);
    state_->draining.store(true, std::memory_order_release);
  }
  return Error::IoFailure;
}

AckQuery JournalWriter::QueryAck(const StrictCommit& commit) const noexcept try {
  if (!state_ || commit.request.binding != state_->header.binding) return {AckQueryState::Unknown, std::nullopt};
  const auto fingerprint = RequestFingerprint(commit.request);
  const auto* request_fp = std::get_if<Digest>(&fingerprint);
  const auto payload_hash = PayloadHash(commit);
  const auto* payload_fp = std::get_if<Digest>(&payload_hash);
  if (!request_fp || !payload_fp) return {AckQueryState::Unknown, std::nullopt};
  std::lock_guard lock(state_->mutex);
  const auto it = state_->acknowledgments.find(commit.request.tenant_id);
  if (it == state_->acknowledgments.end()) {
    return state_->pending_tenants.contains(commit.request.tenant_id) || draining()
        ? AckQuery{AckQueryState::Unknown, std::nullopt}
        : AckQuery{AckQueryState::NotFound, std::nullopt};
  }
  if (!it->second) return {AckQueryState::Unknown, std::nullopt};
  const auto& ack = *it->second;
  if (ack.identity().binding == commit.request.binding && ack.identity().tenant_id == commit.request.tenant_id &&
      ack.identity().version == commit.request.version && ack.identity().request_fingerprint == *request_fp &&
      ack.identity().payload_hash == *payload_fp) return {AckQueryState::Durable, ack};
  return {AckQueryState::Unknown, std::nullopt};
} catch (...) {
  return {AckQueryState::Unknown, std::nullopt};
}

const JournalHeader& JournalWriter::header() const noexcept {
  static const JournalHeader empty{};
  return state_ ? state_->header : empty;
}

bool JournalWriter::draining() const noexcept {
  return !state_ || state_->draining.load(std::memory_order_acquire);
}

std::optional<JournalDrainDiagnostic> JournalWriter::drain_diagnostic() const noexcept {
  if(!state_)return std::nullopt;
  const auto encoded=state_->first_drain.load(std::memory_order_acquire);
  if(!encoded)return std::nullopt;
  return JournalDrainDiagnostic{static_cast<JournalDrainStage>(encoded>>8U),
      static_cast<Error>(encoded&0xffU)};
}

JournalWriterLimits JournalWriter::limits() const noexcept {
  return state_ ? state_->limits : JournalWriterLimits{0,0};
}

bool JournalWriter::pristine() const noexcept try {
  if(!state_)return false;
  std::lock_guard lock(state_->mutex);
  if(state_->draining.load(std::memory_order_acquire)||
     !state_->pending_tenants.empty()||!state_->queue.empty())return false;
  return state_->next_index==1&&state_->bytes_written==kFileHeaderBytes;
} catch(...) { return false; }

}  // namespace rateguard::supervisor::witness_v1
