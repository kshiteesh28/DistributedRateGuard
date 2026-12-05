#include "policy/policy_loader.h"
#include "supervisor/epoch_artifact_layout.h"
#include "supervisor/witness_state.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <variant>

namespace {
using namespace rateguard::platform;
using namespace rateguard::policy;
using namespace rateguard::supervisor;
using namespace rateguard::supervisor::witness_v1;

int failures = 0;
#define CHECK(e) do { if (!(e)) { std::cerr << __FILE__ << ':' << __LINE__ << " CHECK failed: " #e "\n"; ++failures; } } while (false)

template<std::size_t N>
std::array<std::uint8_t, N> Fill(std::uint8_t value) {
  std::array<std::uint8_t, N> out{};
  out.fill(value);
  return out;
}

class StableClock final : public IClock {
 public:
  explicit StableClock(std::uint64_t start = 100) : now_(start) {}
  ClockResult<MonoNanos> Now() override {
    auto observed = now_.load(std::memory_order_relaxed);
    return MonoNanos{observed};
  }
  ClockResult<ClockIdentity> Provenance() override {
    ClockIdentity identity{};
    identity.boot_uuid = Fill<16>(0x11);
    identity.namespace_device = 1;
    identity.namespace_inode = 2;
    identity.clock_id = 1;
    if (bad_identity_.load(std::memory_order_relaxed)) identity.clock_id = 2;
    return identity;
  }
  bool Healthy() const override { return healthy_.load(std::memory_order_relaxed); }
  void SetNow(std::uint64_t value) { now_.store(value, std::memory_order_relaxed); }
  void SetHealthy(bool value) { healthy_.store(value, std::memory_order_relaxed); }
  void BreakIdentity() { bad_identity_.store(true, std::memory_order_relaxed); }
 private:
  std::atomic<std::uint64_t> now_;
  std::atomic<bool> healthy_{true};
  std::atomic<bool> bad_identity_{false};
};

std::string PolicyJson() {
  const std::string epoch(32, '2');
  const std::string authority(32, '3');
  const std::string trust(64, '4');
  const std::string replica(32, '5');
  return "{\"schema_version\":1,\"mode\":\"strict\",\"epoch_id\":\"" + epoch +
      "\",\"authority_incarnation\":\"" + authority + "\",\"trust_root_sha256\":\"" + trust +
      "\",\"replica_slots\":[{\"slot_id\":7,\"incarnation_id\":\"" + replica +
      "\"}],\"tenants\":[{\"tenant_id\":\"tenant-a\",\"capacity_units\":\"2\","
      "\"rate_units_per_second\":\"2\",\"operations\":[{\"operation_id\":\"read\","
      "\"cost_units\":\"1\"},{\"operation_id\":\"write\",\"cost_units\":\"2\"}]}],"
      "\"principals\":[{\"uri\":\"spiffe://rateguard.local/authority/" + authority +
      "\",\"role\":\"authority\",\"permissions\":[]},{\"uri\":\"spiffe://rateguard.local/replica/7/" +
      replica + "\",\"role\":\"replica\",\"slot_id\":7,\"permissions\":[]},{"
      "\"uri\":\"spiffe://rateguard.local/adapter/test\",\"role\":\"adapter\",\"permissions\":["
      "{\"tenant_id\":\"tenant-a\",\"operation_id\":\"read\"},{\"tenant_id\":\"tenant-a\","
      "\"operation_id\":\"write\"}]}]}";
}

class TempDir final {
 public:
  TempDir() {
    std::array<char, 64> path{};
    constexpr std::string_view pattern = "/tmp/rg007-independent-XXXXXX";
    std::copy(pattern.begin(), pattern.end(), path.begin());
    if (char* made = ::mkdtemp(path.data())) path_ = made;
  }
  ~TempDir() { if (!path_.empty()) std::filesystem::remove_all(path_); }
  const std::string& path() const { return path_; }
 private:
  std::string path_;
};

std::uint64_t FileSize(const std::string& path);

struct Fixture final {
  TempDir temp;
  std::unique_ptr<RuntimeOwner> owner;
  std::optional<InitialEpochClaim> claim;
  std::shared_ptr<const PolicySnapshot> policy;
  std::optional<GenesisSeed> seed;
  std::unique_ptr<WitnessStateMachine> machine;
  StableClock clock;
  bool ready{};

  explicit Fixture(IJournalIo* io = nullptr, JournalWriterLimits limits = {}) {
    if (temp.path().empty()) { CHECK(false); return; }
    auto loaded = PolicyLoader::Load(PolicyJson());
    if (auto* value = std::get_if<std::shared_ptr<const PolicySnapshot>>(&loaded)) policy = *value;
    else { CHECK(false); return; }

    auto opened = RuntimeOwner::CreateNew(temp.path() + "/runtime", Fill<16>(0x11));
    if (auto* value = std::get_if<std::unique_ptr<RuntimeOwner>>(&opened)) owner = std::move(*value);
    else { CHECK(false); return; }
    auto claim_result = owner->ClaimInitialEpoch(Fill<16>(0x22));
    if (auto* value = std::get_if<InitialEpochClaim>(&claim_result)) claim.emplace(std::move(*value));
    else { CHECK(false); return; }

    auto seed_result = GenesisSeed::Create(policy, Fill<16>(0x11), clock);
    if (auto* value = std::get_if<GenesisSeed>(&seed_result)) seed.emplace(std::move(*value));
    else { CHECK(false); return; }

    const auto name = epoch_layout_v1::FormatEpochDirectoryName(seed->binding().epoch_id);
    const auto* epoch_name = std::get_if<std::string>(&name);
    if (!epoch_name) { CHECK(false); return; }
    auto root_result = claim->DuplicateRootFd();
    const auto* root_fd = std::get_if<int>(&root_result);
    if (!root_fd || *root_fd < 0) { CHECK(false); return; }
    const bool made = ::mkdirat(*root_fd, epoch_name->c_str(), 0700) == 0;
    (void)::close(*root_fd);
    if (!made) { CHECK(false); return; }

    auto writer_result = JournalWriter::CreateNew(*owner, *seed, clock, io, limits);
    auto* writer_value = std::get_if<std::unique_ptr<JournalWriter>>(&writer_result);
    if (!writer_value) {
      if (const auto* e = std::get_if<Error>(&writer_result))
        std::cerr << "JournalWriter::CreateNew error " << static_cast<int>(*e) << "\n";
      CHECK(false); return;
    }
    auto state_result = WitnessStateMachine::Create(*seed, std::move(*writer_value));
    if (auto* value = std::get_if<std::unique_ptr<WitnessStateMachine>>(&state_result))
      machine = std::move(*value);
    else { CHECK(false); return; }
    ready = true;
  }

  std::string journal_path() const {
    const auto name = epoch_layout_v1::FormatEpochDirectoryName(seed->binding().epoch_id);
    return temp.path() + "/runtime/" + std::get<std::string>(name) + "/" + kJournalFileName;
  }
};

BucketImage Current(Fixture& f) {
  auto result = f.machine->ExpectedImage("tenant-a");
  if (auto* value = std::get_if<BucketImage>(&result)) return *value;
  CHECK(false);
  return {};
}

StrictCommit MakeCommit(Fixture& f, const BucketImage& before, std::string_view operation,
                        std::uint64_t cost, std::uint64_t now, Outcome outcome,
                        std::uint64_t balance, std::optional<std::uint64_t> retry,
                        std::uint8_t attempt_byte) {
  StrictCommit commit;
  commit.request.binding = f.seed->binding();
  commit.request.mode = Mode::Strict;
  commit.request.tenant_id = before.tenant_id;
  commit.request.version = before.version + 1;
  commit.request.attempt_id = Fill<16>(attempt_byte);
  commit.request.operation_id = std::string(operation);
  commit.request.cost_units = cost;
  commit.request.previous_state_hash = std::get<Digest>(StateHash(commit.request.binding, before));
  commit.commit_ns = now;
  commit.before = before;
  commit.after = BucketImage{before.tenant_id, before.version + 1, balance, now};
  commit.outcome = outcome;
  commit.retry_ns = retry;
  commit.new_state_hash = std::get<Digest>(StateHash(commit.request.binding, commit.after));
  return commit;
}

std::uint64_t FileSize(const std::string& path) {
  struct stat st{};
  if (::stat(path.c_str(), &st) != 0) return UINT64_MAX;
  return static_cast<std::uint64_t>(st.st_size);
}

void TestDurableAllowExactReplayAndLimitedAdvance() {
  Fixture f;
  CHECK(f.ready);
  if (!f.ready) return;
  const BucketImage genesis = Current(f);
  CHECK(genesis.version == 0 && genesis.balance_subunits == 2'000'000'000ULL && genesis.last_refill_ns == 100);

  auto request = StrictRequest{f.seed->binding(), Mode::Strict, "tenant-a", 1, Fill<16>(1),
                               "write", 2, std::get<Digest>(StateHash(f.seed->binding(), genesis))};
  auto reserved = f.machine->Validate(request, genesis);
  CHECK(std::holds_alternative<Reservation>(reserved));
  if (!std::holds_alternative<Reservation>(reserved)) return;
  auto commit = MakeCommit(f, genesis, "write", 2, 100, Outcome::Allow, 0, std::nullopt, 1);
  auto result = f.machine->Commit(std::get<Reservation>(reserved), commit, MonoNanos{1'000'000'000});
  CHECK(std::holds_alternative<DurableAck>(result));
  if (!std::holds_alternative<DurableAck>(result)) return;
  const auto first_ack = std::get<DurableAck>(result);
  CHECK(first_ack.journal_index() == 1);
  CHECK(!f.machine->draining());
  CHECK(Current(f) == commit.after);
  const auto size_after_first = FileSize(f.journal_path());
  CHECK(size_after_first > kFileHeaderBytes);

  auto replay_validation = f.machine->Validate(request, genesis);
  CHECK(std::holds_alternative<Reservation>(replay_validation));
  if (std::holds_alternative<Reservation>(replay_validation)) {
    auto replay = f.machine->Commit(std::get<Reservation>(replay_validation), commit,
                                    MonoNanos{1'000'000'000});
    CHECK(std::holds_alternative<DurableAck>(replay));
    if (auto* ack = std::get_if<DurableAck>(&replay)) {
      CHECK(ack->journal_index() == first_ack.journal_index());
      CHECK(ack->record_hash() == first_ack.record_hash());
    }
    CHECK(FileSize(f.journal_path()) == size_after_first);
  }
  auto changed_replay = commit;
  changed_replay.commit_ns += 1;
  auto replay_again = f.machine->Validate(request, genesis);
  CHECK(std::holds_alternative<Reservation>(replay_again));
  if (auto* proof = std::get_if<Reservation>(&replay_again)) {
    auto conflict = f.machine->Commit(*proof, changed_replay, MonoNanos{1'000'000'000});
    CHECK(std::holds_alternative<Error>(conflict));
    if (auto* e = std::get_if<Error>(&conflict)) CHECK(*e == Error::FingerprintConflict);
  }

  BucketImage empty = Current(f);
  auto request2 = StrictRequest{f.seed->binding(), Mode::Strict, "tenant-a", 2, Fill<16>(2),
      "read", 1, std::get<Digest>(StateHash(f.seed->binding(), empty))};
  auto proof2 = f.machine->Validate(request2, empty);
  CHECK(std::holds_alternative<Reservation>(proof2));
  if (!std::holds_alternative<Reservation>(proof2)) return;
  auto limited = MakeCommit(f, empty, "read", 1, 100, Outcome::Limited, 0, 500'000'000ULL, 2);
  auto limited_ack = f.machine->Commit(std::get<Reservation>(proof2), limited, MonoNanos{2'000'000'000});
  CHECK(std::holds_alternative<DurableAck>(limited_ack));
  if (!std::holds_alternative<DurableAck>(limited_ack)) return;
  CHECK(Current(f) == limited.after); // LIMITED advances version/time but does not debit.
  CHECK(Current(f).version == 2 && Current(f).last_refill_ns == 100);

  BucketImage before3 = Current(f);
  auto request3 = StrictRequest{f.seed->binding(), Mode::Strict, "tenant-a", 3, Fill<16>(3),
      "read", 1, std::get<Digest>(StateHash(f.seed->binding(), before3))};
  auto proof3 = f.machine->Validate(request3, before3);
  CHECK(std::holds_alternative<Reservation>(proof3));
  if (!std::holds_alternative<Reservation>(proof3)) return;
  // One nanosecond refills two 10^-9-unit subunits at r=2. This remains
  // LIMITED, and its retry estimate must round the remaining deficit up.
  auto one_ns_limited = MakeCommit(f, before3, "read", 1, 101, Outcome::Limited,
                                   2, 499'999'999ULL, 3);
  f.clock.SetNow(101);
  auto ack3 = f.machine->Commit(std::get<Reservation>(proof3), one_ns_limited,
                                MonoNanos{3'000'000'000});
  CHECK(std::holds_alternative<DurableAck>(ack3));
  CHECK(Current(f) == one_ns_limited.after);
  CHECK(Current(f).balance_subunits == 2);

  BucketImage before4 = Current(f);
  auto request4 = StrictRequest{f.seed->binding(), Mode::Strict, "tenant-a", 4, Fill<16>(4),
      "read", 1, std::get<Digest>(StateHash(f.seed->binding(), before4))};
  auto proof4 = f.machine->Validate(request4, before4);
  CHECK(std::holds_alternative<Reservation>(proof4));
  if (!std::holds_alternative<Reservation>(proof4)) return;
  // 499,999,999ns adds 999,999,998 subunits; with the retained two
  // subunits this reaches exactly one whole cost unit.
  auto allow4 = MakeCommit(f, before4, "read", 1, 500'000'100, Outcome::Allow,
                           0, std::nullopt, 4);
  f.clock.SetNow(500'000'100);
  auto ack4 = f.machine->Commit(std::get<Reservation>(proof4), allow4,
                                MonoNanos{4'000'000'000});
  CHECK(std::holds_alternative<DurableAck>(ack4));
  CHECK(Current(f) == allow4.after);

  BucketImage before5 = Current(f);
  auto request5 = StrictRequest{f.seed->binding(), Mode::Strict, "tenant-a", 5, Fill<16>(5),
      "write", 2, std::get<Digest>(StateHash(f.seed->binding(), before5))};
  auto proof5 = f.machine->Validate(request5, before5);
  CHECK(std::holds_alternative<Reservation>(proof5));
  if (!std::holds_alternative<Reservation>(proof5)) return;
  // The huge elapsed interval must saturate at capacity without overflowing
  // a uint64 product before the cost-2 debit.
  constexpr std::uint64_t near_max = UINT64_MAX - 1;
  auto max_time = MakeCommit(f, before5, "write", 2, near_max, Outcome::Allow,
                             0, std::nullopt, 5);
  f.clock.SetNow(near_max);
  auto ack5 = f.machine->Commit(std::get<Reservation>(proof5), max_time,
                                MonoNanos{UINT64_MAX});
  CHECK(std::holds_alternative<DurableAck>(ack5));
  CHECK(Current(f) == max_time.after);
  CHECK(!f.machine->draining());
}

void TestFutureCommitTimestampIsRejectedWithoutAppend() {
  Fixture f;
  CHECK(f.ready);
  if (!f.ready) return;
  const auto before = Current(f);
  StrictRequest request{f.seed->binding(), Mode::Strict, "tenant-a", 1, Fill<16>(0x37),
      "read", 1, std::get<Digest>(StateHash(f.seed->binding(), before))};
  auto proof = f.machine->Validate(request, before);
  CHECK(std::holds_alternative<Reservation>(proof));
  if (!std::holds_alternative<Reservation>(proof)) return;

  // The candidate's arithmetic and hash are internally consistent, but its
  // timestamp is later than the clock sample used by the journal writer.
  auto candidate = MakeCommit(f, before, "read", 1, 101, Outcome::Allow,
                              1'000'000'000ULL, std::nullopt, 0x37);
  auto result = f.machine->Commit(std::get<Reservation>(proof), candidate,
                                  MonoNanos{1'000'000'000});
  CHECK(std::holds_alternative<Error>(result));
  if (const auto* error = std::get_if<Error>(&result)) CHECK(*error == Error::StateMismatch);
  CHECK(f.machine->draining());
  CHECK(Current(f) == before);
  CHECK(FileSize(f.journal_path()) == kFileHeaderBytes);
  CHECK(f.machine->QueryAck(candidate).state != AckQueryState::Durable);
}

class OneShotFault final : public IJournalIo {
 public:
  explicit OneShotFault(JournalIoPoint point) : point_(point) {}
  bool FailAt(JournalIoPoint point) noexcept override {
    if (point != point_) return false;
    bool expected = false;
    return fired_.compare_exchange_strong(expected, true);
  }
  bool fired() const { return fired_.load(); }
 private:
  JournalIoPoint point_;
  std::atomic<bool> fired_{false};
};

void TestJournalUncertainCommitNeverPublishesExpectedImage() {
  for (const auto point : {JournalIoPoint::PartialRecordWrite,
                           JournalIoPoint::BeforeRecordSync,
                           JournalIoPoint::AfterRecordSyncBeforeAck}) {
    OneShotFault fault(point);
    Fixture f(&fault);
    CHECK(f.ready);
    if (!f.ready) continue;
    BucketImage before = Current(f);
    auto request = StrictRequest{f.seed->binding(), Mode::Strict, "tenant-a", 1, Fill<16>(0x41),
        "read", 1, std::get<Digest>(StateHash(f.seed->binding(), before))};
    auto proof = f.machine->Validate(request, before);
    CHECK(std::holds_alternative<Reservation>(proof));
    if (!std::holds_alternative<Reservation>(proof)) continue;
    auto candidate = MakeCommit(f, before, "read", 1, 100, Outcome::Allow,
                                1'000'000'000ULL, std::nullopt, 0x41);
    auto commit_result = f.machine->Commit(std::get<Reservation>(proof), candidate,
                                           MonoNanos{1'000'000'000});
    CHECK(std::holds_alternative<Error>(commit_result));
    CHECK(fault.fired());
    CHECK(f.machine->draining());
    CHECK(Current(f) == before); // no unacknowledged append is published as authority state.
    const auto query = f.machine->QueryAck(candidate);
    if (point == JournalIoPoint::AfterRecordSyncBeforeAck) {
      CHECK(query.state == AckQueryState::Durable && query.ack.has_value());
    } else {
      CHECK(query.state != AckQueryState::Durable);
    }
    CHECK(std::holds_alternative<Error>(f.machine->Validate(
        StrictRequest{f.seed->binding(), Mode::Strict, "tenant-a", 1, Fill<16>(0x42),
          "read", 1, std::get<Digest>(StateHash(f.seed->binding(), before))}, before)));
    // AfterRecordSyncBeforeAck may report a durable record from this live
    // writer, but the witness remains draining with its image unchanged.
  }
}

void TestJournalByteLimitFailsClosedWithoutWritingRecord() {
  Fixture f(nullptr, JournalWriterLimits{kFileHeaderBytes, 1});
  CHECK(f.ready);
  if (!f.ready) return;
  const auto before = Current(f);
  StrictRequest request{f.seed->binding(), Mode::Strict, "tenant-a", 1, Fill<16>(0x49),
      "read", 1, std::get<Digest>(StateHash(f.seed->binding(), before))};
  auto proof = f.machine->Validate(request, before);
  CHECK(std::holds_alternative<Error>(proof));
  if (const auto* error = std::get_if<Error>(&proof)) CHECK(*error == Error::ResourceLimit);
  CHECK(f.machine->draining());
  CHECK(Current(f) == before);
  CHECK(FileSize(f.journal_path()) == kFileHeaderBytes);
  auto candidate = MakeCommit(f, before, "read", 1, 100, Outcome::Allow,
                              1'000'000'000ULL, std::nullopt, 0x49);
  const auto query = f.machine->QueryAck(candidate);
  CHECK(query.state != AckQueryState::Durable); // resource exhaustion cannot mint a receipt.
}

void TestRejectedCandidatesAndReservationIsolation() {
  Fixture f;
  CHECK(f.ready);
  if (!f.ready) return;
  const auto before = Current(f);
  const auto before_hash = std::get<Digest>(StateHash(f.seed->binding(), before));
  auto base_request = StrictRequest{f.seed->binding(), Mode::Strict, "tenant-a", 1, Fill<16>(0x51),
      "read", 1, before_hash};

  auto unknown = base_request;
  unknown.tenant_id = "tenant-missing";
  CHECK(std::holds_alternative<Error>(f.machine->Validate(unknown, before)));
  auto wrong_cost = base_request;
  wrong_cost.cost_units = 2;
  CHECK(std::holds_alternative<Error>(f.machine->Validate(wrong_cost, before)));

  auto proof = f.machine->Validate(base_request, before);
  CHECK(std::holds_alternative<Reservation>(proof));
  if (!std::holds_alternative<Reservation>(proof)) return;
  CHECK(std::holds_alternative<Reservation>(f.machine->Validate(base_request, before))); // exact retry reuses the reservation.
  CHECK(std::holds_alternative<std::monostate>(f.machine->AbortBeforeCommit(std::get<Reservation>(proof))));
  auto retry_proof = f.machine->Validate(base_request, before);
  CHECK(std::holds_alternative<Reservation>(retry_proof));
  CHECK(!f.machine->draining());

  // A valid-shaped but stale authority image is an integrity disagreement,
  // so it latches this witness rather than acting as an ordinary bad request.
  Fixture mismatch;
  CHECK(mismatch.ready);
  if (!mismatch.ready) return;
  auto mismatch_before = Current(mismatch);
  auto mismatch_request = StrictRequest{mismatch.seed->binding(), Mode::Strict, "tenant-a", 1,
      Fill<16>(0x61), "read", 1,
      std::get<Digest>(StateHash(mismatch.seed->binding(), mismatch_before))};
  auto impossible_image = mismatch_before;
  ++impossible_image.balance_subunits;
  auto mismatch_result = mismatch.machine->Validate(mismatch_request, impossible_image);
  CHECK(std::holds_alternative<Error>(mismatch_result));
  CHECK(mismatch.machine->draining());
  CHECK(Current(mismatch) == mismatch_before);
}

void TestIndependentTransitionOracleRejectsWellFormedWrongCandidates() {
  struct Mutation final { const char* name; void (*change)(StrictCommit&); };
  const auto no_debit = +[](StrictCommit& c) {
    c.after.balance_subunits = c.before.balance_subunits;
    c.outcome = Outcome::Limited;
    c.retry_ns = 1;
    c.new_state_hash = std::get<Digest>(StateHash(c.request.binding, c.after));
  };
  const auto double_debit = +[](StrictCommit& c) {
    c.after.balance_subunits = 0;
    c.new_state_hash = std::get<Digest>(StateHash(c.request.binding, c.after));
  };
  const auto wrong_limited_retry = +[](StrictCommit& c) {
    c.after.balance_subunits = 0;
    c.outcome = Outcome::Limited;
    c.retry_ns = 499'999'999;
    c.new_state_hash = std::get<Digest>(StateHash(c.request.binding, c.after));
  };
  const auto wrong_new_hash = +[](StrictCommit& c) { c.new_state_hash[0] ^= 1U; };
  const std::array<Mutation, 4> mutations{{
      {"reject-all/no-debit", no_debit},
      {"double-debit", double_debit},
      {"off-by-one-LIMITED-retry", wrong_limited_retry},
      {"new-state-hash-mismatch", wrong_new_hash},
  }};
  for (const auto& mutation : mutations) {
    Fixture f;
    CHECK(f.ready);
    if (!f.ready) continue;
    const auto before = Current(f);
    StrictRequest request{f.seed->binding(), Mode::Strict, "tenant-a", 1,
      Fill<16>(0x71), "read", 1,
      std::get<Digest>(StateHash(f.seed->binding(), before))};
    auto proof = f.machine->Validate(request, before);
    CHECK(std::holds_alternative<Reservation>(proof));
    if (!std::holds_alternative<Reservation>(proof)) continue;
    auto bad = MakeCommit(f, before, "read", 1, 100, Outcome::Allow,
                          1'000'000'000ULL, std::nullopt, 0x71);
    mutation.change(bad);
    auto rejected = f.machine->Commit(std::get<Reservation>(proof), bad,
                                      MonoNanos{1'000'000'000});
    if (std::holds_alternative<DurableAck>(rejected))
      std::cerr << "unsafe transition was durably acknowledged: " << mutation.name << "\n";
    CHECK(std::holds_alternative<Error>(rejected));
    CHECK(f.machine->draining());
    CHECK(Current(f) == before);
    CHECK(FileSize(f.journal_path()) == kFileHeaderBytes);
  }
}

void TestGenesisAndWriterClockIdentityFailures() {
  auto loaded = PolicyLoader::Load(PolicyJson());
  CHECK(std::holds_alternative<std::shared_ptr<const PolicySnapshot>>(loaded));
  if (!std::holds_alternative<std::shared_ptr<const PolicySnapshot>>(loaded)) return;
  const auto policy = std::get<std::shared_ptr<const PolicySnapshot>>(loaded);

  StableClock unhealthy;
  unhealthy.SetHealthy(false);
  auto no_seed = GenesisSeed::Create(policy, Fill<16>(0x11), unhealthy);
  CHECK(std::holds_alternative<Error>(no_seed));
  if (const auto* e = std::get_if<Error>(&no_seed)) CHECK(*e == Error::ClockUnavailable);

  StableClock malformed;
  malformed.BreakIdentity();
  auto mismatch_seed = GenesisSeed::Create(policy, Fill<16>(0x11), malformed);
  CHECK(std::holds_alternative<Error>(mismatch_seed));
  if (const auto* e = std::get_if<Error>(&mismatch_seed)) CHECK(*e == Error::ClockUnavailable);

  Fixture f;
  CHECK(f.ready);
  if (!f.ready) return;
  f.clock.BreakIdentity();
  auto second_writer = JournalWriter::CreateNew(*f.owner, *f.seed, f.clock);
  CHECK(std::holds_alternative<Error>(second_writer));
  if (const auto* e = std::get_if<Error>(&second_writer)) CHECK(*e == Error::ClockUnavailable);
  CHECK(!f.machine->draining()); // The unused second factory attempt cannot affect the live writer.
}

void TestIdempotentReservationsAndExactByteBudget() {
  // tenant-a/read has a 390-byte maximum record including optional retry.
  Fixture f(nullptr,JournalWriterLimits{kFileHeaderBytes+390+382,1});
  CHECK(f.ready);if(!f.ready)return;
  auto before=Current(f);
  StrictRequest r{f.seed->binding(),Mode::Strict,"tenant-a",1,Fill<16>(0x61),
    "read",1,std::get<Digest>(StateHash(f.seed->binding(),before))};
  const auto root=GenesisRoot(*f.seed->policy(),f.seed->binding(),f.seed->header().genesis_ns);
  CHECK(std::holds_alternative<Digest>(root));
  if(auto* h=std::get_if<Digest>(&root))CHECK(*h==f.seed->header().genesis_root);
  const auto maximum=MaxEncodedRecordBytes(r);
  CHECK(std::holds_alternative<std::size_t>(maximum));
  if(auto* n=std::get_if<std::size_t>(&maximum))CHECK(*n==390);
  auto first=f.machine->Validate(r,before),duplicate=f.machine->Validate(r,before);
  CHECK(std::holds_alternative<Reservation>(first)&&std::holds_alternative<Reservation>(duplicate));
  if(!std::holds_alternative<Reservation>(first)||!std::holds_alternative<Reservation>(duplicate))return;
  CHECK(std::holds_alternative<std::monostate>(f.machine->AbortBeforeCommit(std::get<Reservation>(duplicate))));
  CHECK(std::holds_alternative<Error>(f.machine->AbortBeforeCommit(std::get<Reservation>(first))));
  auto fresh=f.machine->Validate(r,before);
  CHECK(std::holds_alternative<Reservation>(fresh));if(!std::holds_alternative<Reservation>(fresh))return;
  CHECK(std::holds_alternative<Error>(f.machine->AbortBeforeCommit(std::get<Reservation>(first))));
  auto c=MakeCommit(f,before,"read",1,100,Outcome::Allow,1'000'000'000ULL,std::nullopt,0x61);
  auto ack=f.machine->Commit(std::get<Reservation>(fresh),c,MonoNanos{1'000'000});
  CHECK(std::holds_alternative<DurableAck>(ack));
  CHECK(FileSize(f.journal_path())==kFileHeaderBytes+382);
  before=Current(f);r.version=2;r.attempt_id=Fill<16>(0x62);
  r.previous_state_hash=std::get<Digest>(StateHash(f.seed->binding(),before));
  auto second=f.machine->Validate(r,before);
  CHECK(std::holds_alternative<Reservation>(second));if(!std::holds_alternative<Reservation>(second))return;
  c=MakeCommit(f,before,"read",1,100,Outcome::Allow,0,std::nullopt,0x62);
  ack=f.machine->Commit(std::get<Reservation>(second),c,MonoNanos{1'000'000});
  CHECK(std::holds_alternative<DurableAck>(ack));
  CHECK(FileSize(f.journal_path())==kFileHeaderBytes+764);
  CHECK(!f.machine->draining());
}

}  // namespace

int main() {
  TestIdempotentReservationsAndExactByteBudget();
  TestDurableAllowExactReplayAndLimitedAdvance();
  TestFutureCommitTimestampIsRejectedWithoutAppend();
  TestJournalUncertainCommitNeverPublishesExpectedImage();
  TestJournalByteLimitFailsClosedWithoutWritingRecord();
  TestRejectedCandidatesAndReservationIsolation();
  TestIndependentTransitionOracleRejectsWellFormedWrongCandidates();
  TestGenesisAndWriterClockIdentityFailures();
  if (failures != 0) {
    std::cerr << failures << " independent witness state/journal checks failed\n";
    return 1;
  }
  std::cout << "independent witness state/journal checks passed (local filesystem only)\n";
  return 0;
}
