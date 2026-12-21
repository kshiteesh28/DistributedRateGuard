#include "policy/policy_loader.h"
#include "supervisor/bootstrap_store.h"
#include "supervisor/witness_state.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <variant>
#include <vector>

namespace {
using namespace rateguard::supervisor;
using namespace rateguard::supervisor::witness_v1;
using namespace rateguard::platform;
using rateguard::policy::PolicyLoader;
using rateguard::policy::PolicySnapshot;
int failures = 0;
#define CHECK(e) do { if (!(e)) { std::cerr << __FILE__ << ':' << __LINE__ << " CHECK failed: " #e "\n"; ++failures; } } while (false)

template<std::size_t N>
std::array<std::uint8_t, N> Fill(std::uint8_t x) {
  std::array<std::uint8_t, N> out{};
  out.fill(x);
  return out;
}

class FixedClock final : public IClock {
 public:
  ClockResult<MonoNanos> Now() override { return MonoNanos{now_.load(std::memory_order_relaxed)}; }
  void SetNow(std::uint64_t value) noexcept { now_.store(value, std::memory_order_relaxed); }
  ClockResult<ClockIdentity> Provenance() override {
    ClockIdentity value{};
    value.boot_uuid = Fill<16>(1);
    value.namespace_device = 1;
    value.namespace_inode = 2;
    value.clock_id = 1;
    return value;
  }
  bool Healthy() const override { return true; }
 private:
  std::atomic<std::uint64_t> now_{100};
};

std::string PolicyJson(std::size_t tenant_count = 2, std::string_view mode = "strict") {
  const std::string epoch(32, '2');
  const std::string authority(32, '3');
  const std::string trust(64, '4');
  std::string tenants;
  for (std::size_t i = 0; i < tenant_count; ++i) {
    if (i != 0) tenants.push_back(',');
    const std::string id = i == 0 ? "tenant-a" : (i == 1 ? "tenant-b" : "tenant-" + std::to_string(i));
    tenants += "{\"tenant_id\":\"" + id + "\",\"capacity_units\":\"2\",\"rate_units_per_second\":\"3\",\"operations\":[{\"operation_id\":\"read\",\"cost_units\":\"1\"}";
    if (i == 0) tenants += ",{\"operation_id\":\"write\",\"cost_units\":\"2\"}";
    tenants += "]}";
  }
  return "{\"schema_version\":1,\"mode\":\"" + std::string(mode) + "\",\"epoch_id\":\"" + epoch +
      "\",\"authority_incarnation\":\"" + authority + "\",\"trust_root_sha256\":\"" + trust +
      "\",\"replica_slots\":[{\"slot_id\":0,\"incarnation_id\":\"" + std::string(32,'5') +
      "\"}],\"tenants\":[" + tenants +
      "],\"principals\":[{\"uri\":\"spiffe://rateguard.local/authority/" + authority +
      "\",\"role\":\"authority\",\"permissions\":[]},{\"uri\":\"spiffe://rateguard.local/adapter/adapter-a\",\"role\":\"adapter\",\"permissions\":[{\"tenant_id\":\"tenant-a\",\"operation_id\":\"read\"},{\"tenant_id\":\"tenant-a\",\"operation_id\":\"write\"},{\"tenant_id\":\"tenant-b\",\"operation_id\":\"read\"}]},{\"uri\":\"spiffe://rateguard.local/replica/0/" + std::string(32, '5') + "\",\"role\":\"replica\",\"slot_id\":0,\"permissions\":[]}]}";
}

struct Fixture final {
  std::string temporary_parent;
  std::string root;
  std::unique_ptr<RuntimeOwner> owner;
  std::unique_ptr<BootstrapStore> bootstrap_store;
  std::shared_ptr<const PolicySnapshot> policy;
  std::optional<GenesisSeed> seed;
  std::unique_ptr<JournalWriter> writer;
  std::unique_ptr<WitnessStateMachine> machine;
  FixedClock clock;

  explicit Fixture(bool two_tenants = false, std::string_view mode = "strict",
                   IJournalIo* journal_io = nullptr, std::size_t tenant_count = 2) {
    (void)two_tenants;
    std::array<char, 64> path{};
    constexpr std::string_view prefix = "/tmp/rg007-witness-state-XXXXXX";
    std::copy(prefix.begin(), prefix.end(), path.begin());
    char* made = ::mkdtemp(path.data());
    CHECK(made != nullptr);
    if (!made) return;
    temporary_parent = made;
    root = temporary_parent + "/runtime";
    auto p = PolicyLoader::Load(PolicyJson(tenant_count, mode));
    if (const auto* loaded = std::get_if<std::shared_ptr<const PolicySnapshot>>(&p)) policy = *loaded;
    else { std::cerr << "policy fixture: " << std::get<rateguard::policy::PolicyError>(p).message << "\n"; CHECK(false); return; }
    auto owner_result = RuntimeOwner::CreateNew(root, Fill<16>(1));
    if (auto* value = std::get_if<std::unique_ptr<RuntimeOwner>>(&owner_result)) owner = std::move(*value);
    else { CHECK(false); return; }
    auto s = GenesisSeed::Create(policy, Fill<16>(1), clock);
    if (auto* value = std::get_if<GenesisSeed>(&s)) seed.emplace(std::move(*value));
    else { std::cerr << "genesis seed error " << static_cast<int>(std::get<Error>(s)) << "\n"; CHECK(false); return; }
    auto claim_result = owner->ClaimInitialEpoch(seed->binding().epoch_id);
    auto* claim = std::get_if<InitialEpochClaim>(&claim_result);
    if (!claim) { CHECK(false); return; }
    BootstrapPlan plan;
    plan.domain_id = seed->binding().domain_id;
    plan.epoch_id = seed->binding().epoch_id;
    plan.authority_incarnation = seed->binding().authority_incarnation;
    plan.policy_digest = seed->binding().policy_digest;
    plan.expected_clock_identity = seed->clock_identity();
    plan.participants = {
      {ParticipantRole::Authority, 0, "authority", seed->binding().authority_incarnation, std::string(64, 'a')},
      {ParticipantRole::Replica, 0, "replica0", Fill<16>(5), std::string(64, 'b')},
      {ParticipantRole::Adapter, 0, "adapter0", Fill<16>(6), std::string(64, 'c')},
      {ParticipantRole::Witness, 0, "witness", Fill<16>(7), std::string(64, 'd')},
    };
    auto bootstrap = BootstrapStore::CreateNew(std::move(*claim), plan);
    if (!bootstrap.ok()) { std::cerr << "bootstrap create error " << static_cast<int>(bootstrap.error) << "\n"; CHECK(false); return; }
    bootstrap_store = std::move(bootstrap.store);
    auto w = JournalWriter::CreateNew(*owner, *seed, clock, journal_io);
    if (auto* value = std::get_if<std::unique_ptr<JournalWriter>>(&w)) writer = std::move(*value);
    else { std::cerr << "writer create error " << static_cast<int>(std::get<Error>(w)) << "\n"; CHECK(false); return; }
    auto m = WitnessStateMachine::Create(*seed, std::move(writer));
    if (auto* value = std::get_if<std::unique_ptr<WitnessStateMachine>>(&m)) machine = std::move(*value);
    else CHECK(false);
  }
  ~Fixture() {
    machine.reset();
    writer.reset();
    bootstrap_store.reset();
    owner.reset();
    if (!temporary_parent.empty()) std::filesystem::remove_all(temporary_parent);
  }
};

BucketImage Image(Fixture& f, std::string_view tenant = "tenant-a") {
  auto result = f.machine->ExpectedImage(tenant);
  if (auto* value = std::get_if<BucketImage>(&result)) return *value;
  CHECK(false);
  return {};
}

StrictCommit Candidate(Fixture& f, const BucketImage& before, std::string_view operation,
                       std::uint64_t cost, std::uint64_t now, Outcome outcome,
                       std::uint64_t balance, std::optional<std::uint64_t> retry,
                       const Id16& attempt_id = Fill<16>(9)) {
  f.clock.SetNow(now);
  StrictCommit commit;
  commit.request.binding = f.seed->binding();
  commit.request.mode = rateguard::policy::Mode::Strict;
  commit.request.tenant_id = before.tenant_id;
  commit.request.version = before.version + 1;
  commit.request.attempt_id = attempt_id;
  commit.request.operation_id = operation;
  commit.request.cost_units = cost;
  auto previous = StateHash(commit.request.binding, before);
  if (const auto* value = std::get_if<Digest>(&previous)) commit.request.previous_state_hash = *value;
  else CHECK(false);
  commit.commit_ns = now;
  commit.before = before;
  commit.after = BucketImage{before.tenant_id, commit.request.version, balance, now};
  commit.outcome = outcome;
  commit.retry_ns = retry;
  auto hash = StateHash(commit.request.binding, commit.after);
  if (const auto* value = std::get_if<Digest>(&hash)) commit.new_state_hash = *value;
  else CHECK(false);
  return commit;
}

void TestGenesisAndStrictAllowReplay() {
  Fixture f;
  CHECK(f.machine != nullptr);
  if (!f.machine) return;
  auto before = Image(f);
  CHECK(before.version == 0 && before.balance_subunits == 2'000'000'000ULL && before.last_refill_ns == 100);
  auto hash = StateHash(f.seed->binding(), before);
  CHECK(std::holds_alternative<Digest>(hash));
  StrictRequest req;
  req.binding = f.seed->binding(); req.mode = rateguard::policy::Mode::Strict;
  req.tenant_id = "tenant-a"; req.version = 1; req.attempt_id = Fill<16>(9);
  req.operation_id = "read"; req.cost_units = 1; req.previous_state_hash = std::get<Digest>(hash);
  auto reservation_result = f.machine->Validate(req, before);
  CHECK(std::holds_alternative<Reservation>(reservation_result));
  if (!std::holds_alternative<Reservation>(reservation_result)) return;
  auto reservation = std::get<Reservation>(reservation_result);
  auto commit = Candidate(f, before, "read", 1, 100, Outcome::Allow, 1'000'000'000ULL, std::nullopt);
  CHECK(std::get<Error>(f.machine->ResolveTimedOutCommit(commit))==Error::Busy);
  auto ack_result = f.machine->Commit(reservation, commit, MonoNanos{1'000'000});
  CHECK(std::holds_alternative<DurableAck>(ack_result));
  if (!std::holds_alternative<DurableAck>(ack_result)) return;
  const auto first_index = std::get<DurableAck>(ack_result).journal_index();
  CHECK(first_index == 1);
  auto continuity=f.machine->ResolveTimedOutCommit(commit);
  CHECK(std::holds_alternative<DurableAck>(continuity));
  if(const auto* ack=std::get_if<DurableAck>(&continuity))CHECK(ack->journal_index()==first_index);
  auto changed=commit;changed.after.balance_subunits+=1;
  CHECK(std::get<Error>(f.machine->ResolveTimedOutCommit(changed))==Error::StateMismatch);
  CHECK(!f.machine->draining()); // Failed read-only proof never repairs/mutates state.
  auto after = Image(f);
  CHECK(after.version == 1 && after.balance_subunits == 1'000'000'000ULL && after.last_refill_ns == 100);
  auto duplicate = f.machine->Commit(reservation, commit, MonoNanos{1'000'000});
  CHECK(std::holds_alternative<DurableAck>(duplicate));
  if (auto* ack = std::get_if<DurableAck>(&duplicate)) CHECK(ack->journal_index() == first_index);
  auto replay_reservation = f.machine->Validate(req, before);
  CHECK(std::holds_alternative<Reservation>(replay_reservation));
  if (auto* replay = std::get_if<Reservation>(&replay_reservation)) {
    auto replay_ack = f.machine->Commit(*replay, commit, MonoNanos{1'000'000});
    CHECK(std::holds_alternative<DurableAck>(replay_ack));
    if (auto* ack = std::get_if<DurableAck>(&replay_ack)) CHECK(ack->journal_index() == first_index);
  }
  CHECK(!f.machine->draining());
}

void TestLimitedRetryAndIndependentRefill() {
  Fixture f;
  auto before = Image(f);
  auto h = StateHash(f.seed->binding(), before);
  StrictRequest first{f.seed->binding(), rateguard::policy::Mode::Strict, "tenant-a", 1,
      Fill<16>(1), "write", 2, std::get<Digest>(h)};
  auto r1 = f.machine->Validate(first, before);
  CHECK(std::holds_alternative<Reservation>(r1));
  auto c1 = Candidate(f, before, "write", 2, 100, Outcome::Allow, 0, std::nullopt, Fill<16>(1));
  auto a1 = f.machine->Commit(std::get<Reservation>(r1), c1, MonoNanos{1'000'000});
  if (auto* error = std::get_if<Error>(&a1)) std::cerr << "limited first commit error=" << static_cast<int>(*error) << "\n";
  CHECK(std::holds_alternative<DurableAck>(a1));
  auto limited_before = Image(f);
  auto h2 = StateHash(f.seed->binding(), limited_before);
  StrictRequest second{f.seed->binding(), rateguard::policy::Mode::Strict, "tenant-a", 2,
      Fill<16>(2), "read", 1, std::get<Digest>(h2)};
  auto r2 = f.machine->Validate(second, limited_before);
  CHECK(std::holds_alternative<Reservation>(r2));
  auto limited = Candidate(f, limited_before, "read", 1, 100, Outcome::Limited, 0, 333'333'334ULL, Fill<16>(2));
  auto a2 = f.machine->Commit(std::get<Reservation>(r2), limited, MonoNanos{1'000'000});
  CHECK(std::holds_alternative<DurableAck>(a2));
  auto refilled_before = Image(f);
  auto h3 = StateHash(f.seed->binding(), refilled_before);
  StrictRequest third{f.seed->binding(), rateguard::policy::Mode::Strict, "tenant-a", 3,
      Fill<16>(3), "read", 1, std::get<Digest>(h3)};
  auto r3 = f.machine->Validate(third, refilled_before);
  CHECK(std::holds_alternative<Reservation>(r3));
  auto refilled = Candidate(f, refilled_before, "read", 1, 1'000'000'100ULL,
                            Outcome::Allow, 1'000'000'000ULL, std::nullopt, Fill<16>(3));
  auto a3 = f.machine->Commit(std::get<Reservation>(r3), refilled, MonoNanos{2'000'000'000ULL});
  CHECK(std::holds_alternative<DurableAck>(a3));
  CHECK(Image(f).version == 3 && Image(f).balance_subunits == 1'000'000'000ULL);
}

void TestRejectForgedTransitionAndLatch() {
  Fixture f;
  auto before = Image(f);
  auto h = StateHash(f.seed->binding(), before);
  StrictRequest req{f.seed->binding(), rateguard::policy::Mode::Strict, "tenant-a", 1,
      Fill<16>(7), "read", 1, std::get<Digest>(h)};
  auto reservation = f.machine->Validate(req, before);
  CHECK(std::holds_alternative<Reservation>(reservation));
  auto forged = Candidate(f, before, "read", 1, 100, Outcome::Allow, 0, std::nullopt, Fill<16>(7));
  auto result = f.machine->Commit(std::get<Reservation>(reservation), forged, MonoNanos{1'000'000});
  CHECK(std::holds_alternative<Error>(result));
  CHECK(f.machine->draining());
  CHECK(Image(f).version == 0 && Image(f).balance_subunits == 2'000'000'000ULL);
}

void TestWrongOperationCostTenantAndMode() {
  Fixture f(true);
  auto before = Image(f);
  auto h = StateHash(f.seed->binding(), before);
  StrictRequest req{f.seed->binding(), rateguard::policy::Mode::Strict, "tenant-a", 1,
      Fill<16>(8), "read", 2, std::get<Digest>(h)};
  auto wrong_cost = f.machine->Validate(req, before);
  CHECK(std::holds_alternative<Error>(wrong_cost));
  CHECK(std::get<Error>(wrong_cost) == Error::InvalidRequest);
  req.cost_units = 1; req.mode = rateguard::policy::Mode::Credit;
  auto credit = f.machine->Validate(req, before);
  CHECK(std::holds_alternative<Error>(credit));
  CHECK(std::get<Error>(credit) == Error::UnsupportedMode);
  req.mode = rateguard::policy::Mode::Strict; req.tenant_id = "unknown";
  auto unknown = f.machine->Validate(req, BucketImage{"unknown",0,0,100});
  CHECK(std::holds_alternative<Error>(unknown));
  CHECK(std::get<Error>(unknown) == Error::InvalidRequest);
  CHECK(std::holds_alternative<Error>(f.machine->ExpectedImage("unknown")));
}

void TestSameTenantReservationAndDifferentTenantProgress() {
  Fixture f(true);
  auto a = Image(f, "tenant-a");
  auto ah = StateHash(f.seed->binding(), a);
  StrictRequest ra{f.seed->binding(), rateguard::policy::Mode::Strict, "tenant-a", 1,
      Fill<16>(1), "read", 1, std::get<Digest>(ah)};
  auto held = f.machine->Validate(ra, a);
  CHECK(std::holds_alternative<Reservation>(held));
  auto busy = f.machine->Validate(ra, a);
  CHECK(std::holds_alternative<Reservation>(busy)); // lost Validate response replays one permit
  auto b = Image(f, "tenant-b");
  auto bh = StateHash(f.seed->binding(), b);
  StrictRequest rb{f.seed->binding(), rateguard::policy::Mode::Strict, "tenant-b", 1,
      Fill<16>(2), "read", 1, std::get<Digest>(bh)};
  auto independent = f.machine->Validate(rb, b);
  CHECK(std::holds_alternative<Reservation>(independent));
  CHECK(std::holds_alternative<std::monostate>(f.machine->AbortBeforeCommit(std::get<Reservation>(held))));
  CHECK(std::holds_alternative<std::monostate>(f.machine->AbortBeforeCommit(std::get<Reservation>(independent))));
}

void TestChangedRetryConflictsWithoutSecondAppend() {
  Fixture f;
  auto before = Image(f);
  auto h = StateHash(f.seed->binding(), before);
  StrictRequest req{f.seed->binding(), rateguard::policy::Mode::Strict, "tenant-a", 1,
      Fill<16>(8), "read", 1, std::get<Digest>(h)};
  auto reservation = f.machine->Validate(req, before);
  auto commit = Candidate(f, before, "read", 1, 100, Outcome::Allow, 1'000'000'000ULL, std::nullopt, Fill<16>(8));
  auto first = f.machine->Commit(std::get<Reservation>(reservation), commit, MonoNanos{1'000'000});
  CHECK(std::holds_alternative<DurableAck>(first));
  auto changed = commit;
  changed.commit_ns++;
  changed.after.last_refill_ns++;
  auto changed_hash = StateHash(changed.request.binding, changed.after);
  changed.new_state_hash = std::get<Digest>(changed_hash);
  auto conflict = f.machine->Commit(std::get<Reservation>(reservation), changed, MonoNanos{1'000'000});
  CHECK(std::holds_alternative<Error>(conflict));
  CHECK(std::get<Error>(conflict) == Error::FingerprintConflict);
  CHECK(!f.machine->draining());
  CHECK(Image(f).version == 1);
}

class FailBeforeRecord final : public IJournalIo {
 public:
  bool FailAt(JournalIoPoint point) noexcept override {
    return point == JournalIoPoint::BeforeRecordWrite;
  }
};

void TestJournalFailureKeepsUnknownAndDrains() {
  FailBeforeRecord failure;
  Fixture f(false, "strict", &failure);
  auto before = Image(f);
  auto h = StateHash(f.seed->binding(), before);
  StrictRequest req{f.seed->binding(), rateguard::policy::Mode::Strict, "tenant-a", 1,
      Fill<16>(8), "read", 1, std::get<Digest>(h)};
  auto reservation = f.machine->Validate(req, before);
  auto commit = Candidate(f, before, "read", 1, 100, Outcome::Allow, 1'000'000'000ULL, std::nullopt, Fill<16>(8));
  auto result = f.machine->Commit(std::get<Reservation>(reservation), commit, MonoNanos{1'000'000});
  CHECK(std::holds_alternative<Error>(result));
  CHECK(f.machine->draining());
  CHECK(Image(f).version == 0);
  auto query = f.machine->QueryAck(commit);
  CHECK(query.state != AckQueryState::Durable);
  CHECK(std::holds_alternative<Error>(f.machine->AbortBeforeCommit(std::get<Reservation>(reservation))));
  auto retry_validation = f.machine->Validate(req, before);
  CHECK(std::holds_alternative<Reservation>(retry_validation));
  if (auto* replay = std::get_if<Reservation>(&retry_validation)) {
    auto retry = f.machine->Commit(*replay, commit, MonoNanos{2'000'000});
    CHECK(std::holds_alternative<Error>(retry));
    CHECK(std::get<Error>(retry) == Error::DurabilityUncertain);
  }
  CHECK(Image(f).version == 0 && f.machine->draining());
}

void TestDifferentTenantCommitsCanProgressConcurrently() {
  Fixture f(true);
  auto a = Image(f, "tenant-a");
  auto ah = StateHash(f.seed->binding(), a);
  StrictRequest ra{f.seed->binding(), rateguard::policy::Mode::Strict, "tenant-a", 1,
      Fill<16>(11), "read", 1, std::get<Digest>(ah)};
  auto ar = f.machine->Validate(ra, a);
  auto ac = Candidate(f, a, "read", 1, 100, Outcome::Allow, 1'000'000'000ULL,
                      std::nullopt, Fill<16>(11));

  auto b = Image(f, "tenant-b");
  auto bh = StateHash(f.seed->binding(), b);
  StrictRequest rb{f.seed->binding(), rateguard::policy::Mode::Strict, "tenant-b", 1,
      Fill<16>(12), "read", 1, std::get<Digest>(bh)};
  auto br = f.machine->Validate(rb, b);
  auto bc = Candidate(f, b, "read", 1, 100, Outcome::Allow, 1'000'000'000ULL,
                      std::nullopt, Fill<16>(12));
  CHECK(std::holds_alternative<Reservation>(ar) && std::holds_alternative<Reservation>(br));
  if (!std::holds_alternative<Reservation>(ar) || !std::holds_alternative<Reservation>(br)) return;

  std::optional<Result<DurableAck>> aresult;
  std::optional<Result<DurableAck>> bresult;
  auto areservation = std::get<Reservation>(ar);
  auto breservation = std::get<Reservation>(br);
  std::thread ta([&] { aresult.emplace(f.machine->Commit(areservation, ac, MonoNanos{5'000'000})); });
  std::thread tb([&] { bresult.emplace(f.machine->Commit(breservation, bc, MonoNanos{5'000'000})); });
  ta.join();
  tb.join();
  CHECK(aresult && std::holds_alternative<DurableAck>(*aresult));
  CHECK(bresult && std::holds_alternative<DurableAck>(*bresult));
  CHECK(Image(f, "tenant-a").version == 1 && Image(f, "tenant-b").version == 1);
  CHECK(!f.machine->draining());
}

void TestGlobalPendingReservationCap() {
  constexpr std::size_t count = kMaxPendingRecords + 1;
  Fixture f(false, "strict", nullptr, count);
  CHECK(f.machine != nullptr);
  if (!f.machine) return;
  std::vector<Reservation> reservations;
  reservations.reserve(kMaxPendingRecords);
  for (std::size_t i = 0; i < kMaxPendingRecords; ++i) {
    const std::string tenant_id = i == 0 ? "tenant-a" :
        (i == 1 ? "tenant-b" : "tenant-" + std::to_string(i));
    auto before = Image(f, tenant_id);
    auto hash = StateHash(f.seed->binding(), before);
    Id16 attempt = Fill<16>(static_cast<std::uint8_t>(i % 255U + 1U));
    StrictRequest request{f.seed->binding(), rateguard::policy::Mode::Strict,
        tenant_id, 1, attempt, "read", 1, std::get<Digest>(hash)};
    auto result = f.machine->Validate(request, before);
    CHECK(std::holds_alternative<Reservation>(result));
    if (!std::holds_alternative<Reservation>(result)) return;
    reservations.push_back(std::get<Reservation>(result));
  }
  const std::string last_id = "tenant-" + std::to_string(count - 1);
  auto before = Image(f, last_id);
  auto hash = StateHash(f.seed->binding(), before);
  StrictRequest overflow{f.seed->binding(), rateguard::policy::Mode::Strict,
      last_id, 1, Fill<16>(99), "read", 1, std::get<Digest>(hash)};
  auto result = f.machine->Validate(overflow, before);
  CHECK(std::holds_alternative<Error>(result));
  CHECK(std::get<Error>(result) == Error::ResourceLimit);
  CHECK(!f.machine->draining());
  for (const auto& reservation : reservations)
    CHECK(std::holds_alternative<std::monostate>(f.machine->AbortBeforeCommit(reservation)));
}

}  // namespace

int main() {
  TestGenesisAndStrictAllowReplay();
  TestLimitedRetryAndIndependentRefill();
  TestRejectForgedTransitionAndLatch();
  TestWrongOperationCostTenantAndMode();
  TestSameTenantReservationAndDifferentTenantProgress();
  TestChangedRetryConflictsWithoutSecondAppend();
  TestJournalFailureKeepsUnknownAndDrains();
  TestDifferentTenantCommitsCanProgressConcurrently();
  TestGlobalPendingReservationCap();
  if (failures != 0) std::cerr << failures << " witness state checks failed\n";
  return failures == 0 ? 0 : 1;
}
