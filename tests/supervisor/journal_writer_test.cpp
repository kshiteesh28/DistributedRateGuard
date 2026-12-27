#include "policy/canonical_codec.h"
#include "policy/policy_loader.h"
#include "supervisor/bootstrap_store.h"
#include "supervisor/epoch_artifact_layout.h"
#include "supervisor/journal_writer.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <future>
#include <iterator>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <span>
#include <sys/stat.h>
#include <variant>
#include <vector>
#include <unistd.h>

namespace {
using namespace rateguard;
using namespace rateguard::supervisor;
using namespace rateguard::supervisor::witness_v1;

static_assert(static_cast<unsigned>(JournalDrainStage::CallerWait)==14);
static_assert(static_cast<unsigned>(JournalDrainStage::Stop)==18);
static_assert(static_cast<unsigned>(JournalDrainStage::CallerDeadlineBeforeQueue)==19);
static_assert(static_cast<unsigned>(JournalDrainStage::CallerClockWhileWaiting)==20);

int failures = 0;
#define CHECK(expr) do { if (!(expr)) { std::cerr << __FILE__ << ':' << __LINE__ \
  << ": CHECK failed: " #expr "\n"; ++failures; } } while (false)

template <std::size_t N>
std::array<std::uint8_t, N> Fill(std::uint8_t value) {
  std::array<std::uint8_t, N> result{};
  result.fill(value);
  return result;
}

class FixedClock final : public platform::IClock {
 public:
  platform::ClockResult<platform::MonoNanos> Now() override {
    return platform::MonoNanos{now_.load(std::memory_order_relaxed)};
  }
  platform::ClockResult<platform::ClockIdentity> Provenance() override {
    return Identity();
  }
  bool Healthy() const override { return healthy_.load(std::memory_order_relaxed); }
  static platform::ClockIdentity Identity() {
    platform::ClockIdentity identity{};
    identity.boot_uuid = Fill<16>(0x11);
    identity.namespace_device = 7;
    identity.namespace_inode = 9;
    identity.clock_id = 1;
    return identity;
  }
  void Set(std::uint64_t value) noexcept { now_.store(value, std::memory_order_relaxed); }
  void SetHealthy(bool value) noexcept { healthy_.store(value, std::memory_order_relaxed); }
 private:
  std::atomic<std::uint64_t> now_{100};
  std::atomic<bool> healthy_{true};
};

class OneFault final : public IJournalIo {
 public:
  explicit OneFault(JournalIoPoint target) : target_(target) {}
  bool FailAt(JournalIoPoint point) noexcept override {
    return point == target_ && !fired_.exchange(true, std::memory_order_relaxed);
  }
 private:
  JournalIoPoint target_;
  std::atomic<bool> fired_{false};
};

// Deterministically hold the worker after dequeue without using sleep timing.
// This changes no production deadline; the wall-clock wait is a test watchdog.
class HoldBeforeWrite final : public IJournalIo {
 public:
  bool FailAt(JournalIoPoint point) noexcept override {
    if(point!=JournalIoPoint::BeforeRecordWrite)return false;
    std::unique_lock lock(mutex_);
    entered_=true;
    cv_.notify_all();
    cv_.wait(lock,[&]{return released_;});
    return false;
  }
  bool WaitUntilEntered() {
    std::unique_lock lock(mutex_);
    return cv_.wait_for(lock,std::chrono::seconds(5),[&]{return entered_;});
  }
  void Release() {
    std::lock_guard lock(mutex_);
    released_=true;
    cv_.notify_all();
  }
 private:
  std::mutex mutex_;
  std::condition_variable cv_;
  bool entered_{},released_{};
};

std::string PolicyJson() {
  const std::string epoch(32, '2');
  const std::string authority(32, '3');
  return "{\"schema_version\":1,\"mode\":\"strict\",\"epoch_id\":\"" + epoch +
      "\",\"authority_incarnation\":\"" + authority +
      "\",\"trust_root_sha256\":\"" + std::string(64, '4') +
      "\",\"replica_slots\":[{\"slot_id\":0,\"incarnation_id\":\"" + std::string(32, '5') +
      "\"}],\"tenants\":[{\"tenant_id\":\"tenant-a\",\"capacity_units\":\"1000000000\","
      "\"rate_units_per_second\":\"3\",\"operations\":[{\"operation_id\":\"read\","
      "\"cost_units\":\"1\"}]}],\"principals\":["
      "{\"uri\":\"spiffe://rateguard.local/authority/" + authority +
      "\",\"role\":\"authority\",\"permissions\":[]},"
      "{\"uri\":\"spiffe://rateguard.local/replica/0/" + std::string(32, '5') +
      "\",\"role\":\"replica\",\"slot_id\":0,\"permissions\":[]},"
      "{\"uri\":\"spiffe://rateguard.local/adapter/adapter-a\",\"role\":\"adapter\","
      "\"permissions\":[{\"tenant_id\":\"tenant-a\",\"operation_id\":\"read\"}]}]}";
}

struct Fixture final {
  std::string root;
  std::string temp_root;
  std::unique_ptr<RuntimeOwner> owner;
  std::shared_ptr<const policy::PolicySnapshot> policy;
  std::optional<GenesisSeed> seed;
  FixedClock clock;
  bool ready{};

  Fixture() {
    std::array<char, 64> path{};
    constexpr std::string_view prefix = "/tmp/rg007-journal-writer-XXXXXX";
    std::copy(prefix.begin(), prefix.end(), path.begin());
    const auto* made = ::mkdtemp(path.data());
    CHECK(made != nullptr);
    if (made == nullptr) return;
    temp_root = made;
    root = temp_root + "/runtime";

    const auto policy_result = policy::PolicyLoader::Load(PolicyJson());
    if (const auto* loaded = std::get_if<std::shared_ptr<const policy::PolicySnapshot>>(&policy_result))
      policy = *loaded;
    else { const auto& e = std::get<policy::PolicyError>(policy_result); std::cerr << "policy: " << e.message << "\n"; CHECK(false); return; }

    auto owner_result = RuntimeOwner::CreateNew(root, Fill<16>(0x11));
    if (auto* value = std::get_if<std::unique_ptr<RuntimeOwner>>(&owner_result)) owner = std::move(*value);
    else { std::cerr << "owner create code=" << static_cast<int>(std::get<RuntimeOwnerError>(owner_result)) << "\n"; CHECK(false); return; }

    const auto seed_result = GenesisSeed::Create(policy, Fill<16>(0x11), clock);
    if (const auto* value = std::get_if<GenesisSeed>(&seed_result)) seed.emplace(*value);
    else { CHECK(false); return; }

    // The production bootstrap store creates this fixed epoch directory. This
    // component test uses the same durable store path to establish its input.
    BootstrapPlan plan;
    plan.domain_id = Fill<16>(0x11);
    plan.epoch_id = seed->binding().epoch_id;
    plan.authority_incarnation = seed->binding().authority_incarnation;
    plan.policy_digest = seed->binding().policy_digest;
    plan.expected_clock_identity = FixedClock::Identity();
    auto participant = [&](ParticipantRole role, std::uint32_t slot, std::string id,
                           std::uint8_t incarnation, char suffix) {
      PlannedParticipant value;
      value.role = role; value.slot_id = slot; value.participant_id = std::move(id);
      value.incarnation = Fill<16>(incarnation); value.container_id = std::string(63, 'a') + suffix;
      return value;
    };
    plan.participants = {
        participant(ParticipantRole::Authority, 0, "authority", 0x33, '1'),
        participant(ParticipantRole::Replica, 0, "replica", 0x55, '2'),
        participant(ParticipantRole::Adapter, 0, "adapter", 0x66, '3'),
        participant(ParticipantRole::Witness, 0, "witness", 0x77, '4'),
    };
    auto claim_result = owner->ClaimInitialEpoch(plan.epoch_id);
    if (!std::holds_alternative<InitialEpochClaim>(claim_result)) { CHECK(false); return; }
    auto bootstrap = BootstrapStore::CreateNew(std::move(std::get<InitialEpochClaim>(claim_result)), plan);
    CHECK(bootstrap.ok() && bootstrap.visibility == BootstrapVisibility::Durable);
    if (!bootstrap.ok()) return;
    for (std::size_t i = 0; i < plan.participants.size(); ++i) {
      const auto previous = bootstrap.store->Snapshot();
      const auto digest = BootstrapDigestV1(*previous);
      if (!std::holds_alternative<std::array<std::uint8_t, 32>>(digest)) { CHECK(false); return; }
      const ObservedBootstrapIdentity observed{plan.participants[i], 500 + i, 800 + i,
                                                plan.expected_clock_identity};
      const auto update = bootstrap.store->RecordIdentity(previous->revision(),
          std::get<std::array<std::uint8_t, 32>>(digest), observed);
      if (update.store_error != BootstrapStoreError::None ||
          update.visibility != BootstrapVisibility::Durable) { CHECK(false); return; }
    }
    CHECK(std::holds_alternative<EpochCandidate>(bootstrap.store->Snapshot()->ReadyCandidate()));
    bootstrap.store.reset();
    ready = true;
  }

  ~Fixture() {
    owner.reset();
    if (!temp_root.empty()) std::filesystem::remove_all(temp_root);
  }

  StrictCommit Commit() const {
    StrictCommit commit;
    commit.request.binding = seed->binding();
    commit.request.mode = policy::Mode::Strict;
    commit.request.tenant_id = "tenant-a";
    commit.request.version = 1;
    commit.request.attempt_id = Fill<16>(0x91);
    commit.request.operation_id = "read";
    commit.request.cost_units = 1;
    commit.before = BucketImage{"tenant-a", 0, 1'000'000'000'000'000'000ULL, seed->header().genesis_ns};
    commit.after = BucketImage{"tenant-a", 1, 999'000'000'000'000'000ULL, 100};
    commit.commit_ns = 100;
    commit.outcome = Outcome::Allow;
    const auto before_hash = StateHash(commit.request.binding, commit.before);
    const auto after_hash = StateHash(commit.request.binding, commit.after);
    CHECK(std::holds_alternative<Digest>(before_hash));
    CHECK(std::holds_alternative<Digest>(after_hash));
    if (const auto* hash = std::get_if<Digest>(&before_hash)) commit.request.previous_state_hash = *hash;
    if (const auto* hash = std::get_if<Digest>(&after_hash)) commit.new_state_hash = *hash;
    return commit;
  }

  std::string JournalPath() const {
    const auto epoch = epoch_layout_v1::FormatEpochDirectoryName(seed->binding().epoch_id);
    CHECK(std::holds_alternative<std::string>(epoch));
    return root + "/" + std::get<std::string>(epoch) + "/" + kJournalFileName;
  }
};

std::vector<std::uint8_t> ReadFile(const std::string& path) {
  std::ifstream stream(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}

// A directory-only owner exercises the production delegated (no root-fd)
// branch, with independently counted fresh proofs and mutable failure state.
class DirectoryOwner : public IWitnessArtifactOwner {
 public:
  explicit DirectoryOwner(RuntimeOwner& owner):owner_(owner){}
  RuntimeOwnerMode mode() const noexcept override{return owner_.mode();}
  const RuntimeDomainId& domain_id() const noexcept override{return owner_.domain_id();}
  RuntimeOwnerCheck ValidateOwnership() const noexcept override{
    ++proofs;
    if(invalid.load())return RuntimeOwnerError::OwnerProcessChanged;
    return owner_.ValidateOwnership();
  }
  DuplicateFdResult DuplicateEpochFd(const EpochId& epoch,const PolicyDigest& digest) const noexcept override{
    ++duplicates;
    const auto proof=ValidateOwnership();
    if(const auto* error=std::get_if<RuntimeOwnerError>(&proof))return *error;
    return owner_.DuplicateEpochFd(epoch,digest);
  }
  std::string EpochPath(const EpochId& epoch) const override{return owner_.EpochPath(epoch);}
  mutable std::atomic<unsigned> proofs{0},duplicates{0};
  std::atomic_bool invalid{false};
 private:
  RuntimeOwner& owner_;
};
class FusedDirectoryOwner final : public DirectoryOwner {
 public:
  using DirectoryOwner::DirectoryOwner;
  DuplicateFdResult DuplicateVerifiedEpochFd(const EpochId& epoch,const PolicyDigest& digest) const noexcept override{
    ++combined;
    return DuplicateEpochFd(epoch,digest);
  }
  mutable std::atomic<unsigned> combined{0};
};
class InvalidateAfterWrite final : public IJournalIo {
 public:
  explicit InvalidateAfterWrite(DirectoryOwner& owner):owner_(owner){}
  bool FailAt(JournalIoPoint point) noexcept override{
    if(point==JournalIoPoint::BeforeRecordSync)owner_.invalid.store(true);
    return false;
  }
 private:
  DirectoryOwner& owner_;
};

void TestFreshCombinedOwnershipProof() {
  Fixture fixture;
  CHECK(fixture.ready);
  if(!fixture.ready)return;
  DirectoryOwner fallback(*fixture.owner);
  auto first=fallback.DuplicateVerifiedEpochFd(fixture.seed->binding().epoch_id,fixture.seed->binding().policy_digest);
  CHECK(std::holds_alternative<int>(first));
  if(auto* fd=std::get_if<int>(&first))::close(*fd);
  CHECK(fallback.proofs.load()==2&&fallback.duplicates.load()==1);
  fallback.invalid.store(true);
  const auto rejected=fallback.DuplicateVerifiedEpochFd(fixture.seed->binding().epoch_id,fixture.seed->binding().policy_digest);
  CHECK(std::get<RuntimeOwnerError>(rejected)==RuntimeOwnerError::OwnerProcessChanged);
  CHECK(fallback.duplicates.load()==1); // Failed proof never reaches duplicate.

  FusedDirectoryOwner owner(*fixture.owner);
  auto created=JournalWriter::CreateNew(owner,*fixture.seed,fixture.clock);
  CHECK(std::holds_alternative<std::unique_ptr<JournalWriter>>(created));
  if(!std::holds_alternative<std::unique_ptr<JournalWriter>>(created))return;
  auto writer=std::move(std::get<std::unique_ptr<JournalWriter>>(created));
  owner.proofs.store(0);owner.duplicates.store(0);owner.combined.store(0);
  CHECK(!writer->drain_diagnostic());
  CHECK(std::holds_alternative<DurableAck>(writer->AppendAndFlush(fixture.Commit(),platform::MonoNanos{1'000'000})));
  CHECK(owner.combined.load()==3); // Pre-write and both post-fsync path proofs retained.
  CHECK(owner.proofs.load()==4); // One entry proof plus three fresh combined proofs.
  CHECK(owner.duplicates.load()==3);
  CHECK(!writer->drain_diagnostic());
}

void TestCombinedProofIsFreshAfterDurableIo() {
  Fixture fixture;
  CHECK(fixture.ready);
  if(!fixture.ready)return;
  FusedDirectoryOwner owner(*fixture.owner);
  InvalidateAfterWrite fault(owner);
  auto created=JournalWriter::CreateNew(owner,*fixture.seed,fixture.clock,&fault);
  CHECK(std::holds_alternative<std::unique_ptr<JournalWriter>>(created));
  if(!std::holds_alternative<std::unique_ptr<JournalWriter>>(created))return;
  auto writer=std::move(std::get<std::unique_ptr<JournalWriter>>(created));
  const auto commit=fixture.Commit();
  CHECK(std::get<Error>(writer->AppendAndFlush(commit,platform::MonoNanos{1'000'000}))==Error::DurabilityUncertain);
  CHECK(writer->draining());
  CHECK(writer->QueryAck(commit).state==AckQueryState::Unknown);
  const auto first=writer->drain_diagnostic();
  CHECK(first&&first->stage==JournalDrainStage::AfterSyncPaths&&first->error==Error::DurabilityUncertain);
  owner.invalid.store(false);
  CHECK(std::get<Error>(writer->AppendAndFlush(commit,platform::MonoNanos{1'000'000}))==Error::Draining);
  const auto retained=writer->drain_diagnostic();
  CHECK(retained&&first&&retained->stage==first->stage&&retained->error==first->error);
}

void TestDurableAppendAndQuery() {
  Fixture fixture;
  CHECK(fixture.ready);
  if (!fixture.ready) return;
  auto writer_result = JournalWriter::CreateNew(*fixture.owner, *fixture.seed, fixture.clock);
  CHECK(std::holds_alternative<std::unique_ptr<JournalWriter>>(writer_result));
  if (!std::holds_alternative<std::unique_ptr<JournalWriter>>(writer_result)) return;
  auto writer = std::move(std::get<std::unique_ptr<JournalWriter>>(writer_result));
  const auto commit = fixture.Commit();
  auto result = writer->AppendAndFlush(commit, platform::MonoNanos{1'000'000});
  CHECK(std::holds_alternative<DurableAck>(result));
  if (const auto* ack = std::get_if<DurableAck>(&result)) {
    CHECK(ack->journal_index() == 1);
    CHECK(ack->identity().binding == commit.request.binding);
    CHECK(ack->identity().tenant_id == commit.request.tenant_id);
    CHECK(ack->identity().version == commit.request.version);
    const auto query = writer->QueryAck(commit);
    CHECK(query.state == AckQueryState::Durable && query.ack.has_value());
    if (query.ack) CHECK(query.ack->record_hash() == ack->record_hash());
  }
  const auto bytes = ReadFile(fixture.JournalPath());
  CHECK(bytes.size() > kFileHeaderBytes);
  if (bytes.size() > kFileHeaderBytes) {
    const auto header = DecodeHeader(std::span<const std::uint8_t>(bytes).first(kFileHeaderBytes));
    CHECK(std::holds_alternative<JournalHeader>(header));
    const auto record = DecodeRecord(std::span<const std::uint8_t>(bytes).subspan(kFileHeaderBytes),
                                     fixture.seed->binding());
    CHECK(std::holds_alternative<DecodedRecord>(record));
    if (const auto* decoded = std::get_if<DecodedRecord>(&record)) {
      CHECK(decoded->index == 1);
      CHECK(decoded->commit.request.attempt_id == commit.request.attempt_id);
    }
  }
  struct stat st{};
  CHECK(::stat(fixture.JournalPath().c_str(), &st) == 0);
  if (::stat(fixture.JournalPath().c_str(), &st) == 0)
    CHECK((st.st_mode & 07777) == 0600 && st.st_nlink == 1 &&
          st.st_size >= 0 && static_cast<std::uint64_t>(st.st_size) == bytes.size());
  const auto duplicate = writer->AppendAndFlush(commit, platform::MonoNanos{1'000'000});
  CHECK(std::holds_alternative<DurableAck>(duplicate));
  if (const auto* repeated = std::get_if<DurableAck>(&duplicate)) CHECK(repeated->journal_index() == 1);
  CHECK(ReadFile(fixture.JournalPath()).size() == bytes.size());
  auto second = commit;
  second.request.version = 2;
  second.request.attempt_id = Fill<16>(0x92);
  second.before = commit.after;
  second.after = BucketImage{"tenant-a", 2, 998'000'000'000'000'000ULL, 100};
  const auto second_before = StateHash(second.request.binding, second.before);
  const auto second_after = StateHash(second.request.binding, second.after);
  if (const auto* hash = std::get_if<Digest>(&second_before)) second.request.previous_state_hash = *hash;
  if (const auto* hash = std::get_if<Digest>(&second_after)) second.new_state_hash = *hash;
  const auto second_ack = writer->AppendAndFlush(second, platform::MonoNanos{1'000'000});
  CHECK(std::holds_alternative<DurableAck>(second_ack));
  if (const auto* ack = std::get_if<DurableAck>(&second_ack)) CHECK(ack->journal_index() == 2);
  writer.reset();
  auto collision = JournalWriter::CreateNew(*fixture.owner, *fixture.seed, fixture.clock);
  CHECK(std::holds_alternative<Error>(collision));
  if (const auto* error = std::get_if<Error>(&collision)) CHECK(*error == Error::AlreadyExists);
}

void TestHeaderFaultsDoNotReturnWriter() {
  const std::array points{JournalIoPoint::BeforeHeaderWrite, JournalIoPoint::PartialHeaderWrite,
      JournalIoPoint::BeforeHeaderSync, JournalIoPoint::BeforeDirectorySync};
  for (const auto point : points) {
    Fixture fixture;
    CHECK(fixture.ready);
    if (!fixture.ready) continue;
    OneFault fault(point);
    auto result = JournalWriter::CreateNew(*fixture.owner, *fixture.seed, fixture.clock, &fault);
    CHECK(std::holds_alternative<Error>(result));
    if (const auto* error = std::get_if<Error>(&result))
      CHECK(*error == (point == JournalIoPoint::BeforeHeaderWrite ? Error::IoFailure : Error::DurabilityUncertain));
    CHECK(std::filesystem::exists(fixture.JournalPath()));
  }
}

void TestRecordFaultsAndPostSyncQuery() {
  const std::array pre_durable{JournalIoPoint::BeforeRecordWrite,
      JournalIoPoint::PartialRecordWrite, JournalIoPoint::BeforeRecordSync};
  for (const auto point : pre_durable) {
    Fixture fixture;
    CHECK(fixture.ready);
    if (!fixture.ready) continue;
    OneFault fault(point);
    auto writer_result = JournalWriter::CreateNew(*fixture.owner, *fixture.seed, fixture.clock, &fault);
    CHECK(std::holds_alternative<std::unique_ptr<JournalWriter>>(writer_result));
    if (!std::holds_alternative<std::unique_ptr<JournalWriter>>(writer_result)) continue;
    auto writer = std::move(std::get<std::unique_ptr<JournalWriter>>(writer_result));
    const auto commit = fixture.Commit();
    const auto result = writer->AppendAndFlush(commit, platform::MonoNanos{1'000'000});
    CHECK(std::holds_alternative<Error>(result));
    CHECK(writer->draining());
    const auto diagnostic=writer->drain_diagnostic();
    CHECK(diagnostic.has_value());
    if(diagnostic)CHECK(diagnostic->stage==(point==JournalIoPoint::BeforeRecordSync?JournalDrainStage::Sync:JournalDrainStage::Write));
    CHECK(writer->QueryAck(commit).state == AckQueryState::Unknown);
  }
  Fixture fixture;
  CHECK(fixture.ready);
  if (!fixture.ready) return;
  OneFault fault(JournalIoPoint::AfterRecordSyncBeforeAck);
  auto writer_result = JournalWriter::CreateNew(*fixture.owner, *fixture.seed, fixture.clock, &fault);
  CHECK(std::holds_alternative<std::unique_ptr<JournalWriter>>(writer_result));
  if (!std::holds_alternative<std::unique_ptr<JournalWriter>>(writer_result)) return;
  auto writer = std::move(std::get<std::unique_ptr<JournalWriter>>(writer_result));
  const auto commit = fixture.Commit();
  const auto result = writer->AppendAndFlush(commit, platform::MonoNanos{1'000'000});
  CHECK(std::holds_alternative<Error>(result));
  CHECK(writer->draining());
  const auto diagnostic=writer->drain_diagnostic();
  CHECK(diagnostic&&diagnostic->stage==JournalDrainStage::AfterSyncFault);
  const auto query = writer->QueryAck(commit);
  CHECK(query.state == AckQueryState::Durable && query.ack.has_value());
  const auto bytes = ReadFile(fixture.JournalPath());
  CHECK(bytes.size() > kFileHeaderBytes);
}

void TestRejectsInvalidInputBeforeQueueing() {
  Fixture fixture;
  CHECK(fixture.ready);
  if (!fixture.ready) return;
  auto writer_result = JournalWriter::CreateNew(*fixture.owner, *fixture.seed, fixture.clock);
  CHECK(std::holds_alternative<std::unique_ptr<JournalWriter>>(writer_result));
  if (!std::holds_alternative<std::unique_ptr<JournalWriter>>(writer_result)) return;
  auto writer = std::move(std::get<std::unique_ptr<JournalWriter>>(writer_result));
  auto invalid = fixture.Commit();
  invalid.request.operation_id = "unknown-op";
  CHECK(std::get<Error>(writer->AppendAndFlush(invalid, platform::MonoNanos{1'000'000})) == Error::InvalidRequest);
  CHECK(!writer->draining());
  auto stale = fixture.Commit();
  stale.request.tenant_id = "unknown-tenant";
  stale.before.tenant_id = stale.request.tenant_id;
  stale.after.tenant_id = stale.request.tenant_id;
  CHECK(std::get<Error>(writer->AppendAndFlush(stale, platform::MonoNanos{1'000'000})) == Error::InvalidRequest);
  CHECK(!writer->draining());
}

void TestDeadlineBeforeQueueIsDistinctAndDrains() {
  // Exact equality is expired, as is an earlier deadline. Neither is enqueued.
  for(const auto deadline:{99ULL,100ULL}) {
    Fixture fixture;
    CHECK(fixture.ready);
    if(!fixture.ready)return;
    auto created=JournalWriter::CreateNew(*fixture.owner,*fixture.seed,fixture.clock);
    CHECK(std::holds_alternative<std::unique_ptr<JournalWriter>>(created));
    if(!std::holds_alternative<std::unique_ptr<JournalWriter>>(created))return;
    auto writer=std::move(std::get<std::unique_ptr<JournalWriter>>(created));
    const auto commit=fixture.Commit();
    const auto result=writer->AppendAndFlush(commit,platform::MonoNanos{deadline});
    CHECK(std::holds_alternative<Error>(result));
    if(const auto* error=std::get_if<Error>(&result))CHECK(*error==Error::DurabilityUncertain);
    CHECK(writer->draining());
    CHECK(ReadFile(fixture.JournalPath()).size()==kFileHeaderBytes);
    const auto first=writer->drain_diagnostic();
    CHECK(first&&first->stage==JournalDrainStage::CallerDeadlineBeforeQueue&&
          first->error==Error::DurabilityUncertain);
    CHECK(writer->QueryAck(commit).state==AckQueryState::Unknown);
    CHECK(std::get<Error>(writer->AppendAndFlush(commit,platform::MonoNanos{50'000'100}))==Error::Draining);
    const auto retained=writer->drain_diagnostic();
    CHECK(retained&&first&&retained->stage==first->stage&&retained->error==first->error);
  }
}

void TestQueuedCallerExpiryAndClockFailureAreDistinct() {
  for(const bool clock_failure:{false,true}) {
    Fixture fixture;
    CHECK(fixture.ready);
    if(!fixture.ready)return;
    HoldBeforeWrite hold;
    auto created=JournalWriter::CreateNew(*fixture.owner,*fixture.seed,fixture.clock,&hold);
    CHECK(std::holds_alternative<std::unique_ptr<JournalWriter>>(created));
    if(!std::holds_alternative<std::unique_ptr<JournalWriter>>(created))return;
    auto writer=std::move(std::get<std::unique_ptr<JournalWriter>>(created));
    const auto commit=fixture.Commit();
    auto caller=std::async(std::launch::async,[&]{
      return writer->AppendAndFlush(commit,platform::MonoNanos{50'000'100});
    });
    const bool entered=hold.WaitUntilEntered();
    CHECK(entered);
    if(entered) {
      if(clock_failure)fixture.clock.SetHealthy(false);
      // Incoming deadline is still future: equality to the original internal
      // 20 ms completion bound must expire without extending that bound.
      else fixture.clock.Set(20'000'100);
    }
    const bool finished=caller.wait_for(std::chrono::seconds(5))==std::future_status::ready;
    CHECK(finished);
    const auto first=writer->drain_diagnostic();
    const auto expected=clock_failure?JournalDrainStage::CallerClockWhileWaiting:
        JournalDrainStage::CallerWait;
    if(entered&&finished) {
      CHECK(first&&first->stage==expected&&first->error==Error::DurabilityUncertain);
      CHECK(writer->draining());
      CHECK(ReadFile(fixture.JournalPath()).size()==kFileHeaderBytes);
      CHECK(writer->QueryAck(commit).state==AckQueryState::Unknown);
    }
    // Always release before waiting for writer destruction, including failures.
    hold.Release();
    const auto result=caller.get();
    CHECK(std::holds_alternative<Error>(result));
    if(const auto* error=std::get_if<Error>(&result))CHECK(*error==Error::DurabilityUncertain);
    CHECK(std::get<Error>(writer->AppendAndFlush(commit,platform::MonoNanos{50'000'100}))==Error::Draining);
    const auto retained=writer->drain_diagnostic();
    if(entered&&finished)CHECK(retained&&first&&retained->stage==first->stage&&retained->error==first->error);
  }
}

void TestClockRegressionAndJournalMutationFailClosed() {
  {
    Fixture fixture;
    CHECK(fixture.ready);
    if (!fixture.ready) return;
    fixture.clock.Set(99);
    const auto result = JournalWriter::CreateNew(*fixture.owner, *fixture.seed, fixture.clock);
    CHECK(std::holds_alternative<Error>(result));
    if (const auto* error = std::get_if<Error>(&result)) CHECK(*error == Error::ClockUnavailable);
    CHECK(!std::filesystem::exists(fixture.JournalPath()));
  }
  {
    Fixture fixture;
    CHECK(fixture.ready);
    if (!fixture.ready) return;
    auto writer_result = JournalWriter::CreateNew(*fixture.owner, *fixture.seed, fixture.clock);
    CHECK(std::holds_alternative<std::unique_ptr<JournalWriter>>(writer_result));
    if (!std::holds_alternative<std::unique_ptr<JournalWriter>>(writer_result)) return;
    auto writer = std::move(std::get<std::unique_ptr<JournalWriter>>(writer_result));
    const auto first = fixture.Commit();
    const auto first_result = writer->AppendAndFlush(first, platform::MonoNanos{1'000'000});
    CHECK(std::holds_alternative<DurableAck>(first_result));
    const int fd = ::open(fixture.JournalPath().c_str(), O_RDWR | O_CLOEXEC);
    CHECK(fd >= 0);
    if (fd >= 0) {
      const std::uint8_t corrupt = 0xff;
      CHECK(::pwrite(fd, &corrupt, 1, static_cast<off_t>(kFileHeaderBytes + 8)) == 1);
      CHECK(::fsync(fd) == 0);
      (void)::close(fd);
    }
    auto second = first;
    second.request.version = 2;
    second.request.attempt_id = Fill<16>(0x93);
    second.before = first.after;
    second.after = BucketImage{"tenant-a", 2, 98'000'000'000ULL, 100};
    const auto second_before = StateHash(second.request.binding, second.before);
    if (const auto* hash = std::get_if<Digest>(&second_before)) second.request.previous_state_hash = *hash;
    const auto second_after = StateHash(second.request.binding, second.after);
    if (const auto* hash = std::get_if<Digest>(&second_after)) second.new_state_hash = *hash;
    const auto rejected = writer->AppendAndFlush(second, platform::MonoNanos{1'000'000});
    CHECK(std::holds_alternative<Error>(rejected));
    CHECK(writer->draining());
  }
}

void TestTruncatedJournalFailsClosed() {
  Fixture fixture;
  CHECK(fixture.ready);
  if (!fixture.ready) return;
  auto writer_result = JournalWriter::CreateNew(*fixture.owner, *fixture.seed, fixture.clock);
  CHECK(std::holds_alternative<std::unique_ptr<JournalWriter>>(writer_result));
  if (!std::holds_alternative<std::unique_ptr<JournalWriter>>(writer_result)) return;
  auto writer = std::move(std::get<std::unique_ptr<JournalWriter>>(writer_result));
  const auto first = fixture.Commit();
  const auto first_result = writer->AppendAndFlush(first, platform::MonoNanos{1'000'000});
  CHECK(std::holds_alternative<DurableAck>(first_result));
  const auto existing = ReadFile(fixture.JournalPath());
  CHECK(existing.size() > kFileHeaderBytes + 1);
  if (existing.size() > kFileHeaderBytes + 1)
    CHECK(::truncate(fixture.JournalPath().c_str(), static_cast<off_t>(existing.size() - 1)) == 0);
  auto second = first;
  second.request.version = 2;
  second.request.attempt_id = Fill<16>(0x94);
  second.before = first.after;
  second.after = BucketImage{"tenant-a", 2, 998'000'000'000'000'000ULL, 100};
  const auto before_hash = StateHash(second.request.binding, second.before);
  const auto after_hash = StateHash(second.request.binding, second.after);
  if (const auto* hash = std::get_if<Digest>(&before_hash)) second.request.previous_state_hash = *hash;
  if (const auto* hash = std::get_if<Digest>(&after_hash)) second.new_state_hash = *hash;
  const auto rejected = writer->AppendAndFlush(second, platform::MonoNanos{1'000'000});
  CHECK(std::holds_alternative<Error>(rejected));
  CHECK(writer->draining());
}

}  // namespace

int main() {
  TestFreshCombinedOwnershipProof();
  TestCombinedProofIsFreshAfterDurableIo();
  TestDurableAppendAndQuery();
  TestHeaderFaultsDoNotReturnWriter();
  TestRecordFaultsAndPostSyncQuery();
  TestRejectsInvalidInputBeforeQueueing();
  TestDeadlineBeforeQueueIsDistinctAndDrains();
  TestQueuedCallerExpiryAndClockFailureAreDistinct();
  TestClockRegressionAndJournalMutationFailClosed();
  TestTruncatedJournalFailsClosed();
  return failures == 0 ? 0 : 1;
}
