#include "authority/authority_engine.h"
#include "policy/canonical_codec.h"
#include "policy/policy_loader.h"
#include "supervisor/bootstrap_store.h"
#include "supervisor/runtime_owner.h"
#include "supervisor/witness_state.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <barrier>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace {
using namespace rateguard;
using namespace rateguard::authority;
using namespace rateguard::supervisor;
namespace w = rateguard::supervisor::witness_v1;
namespace contract = rateguard::v1::contract;
int failures = 0;
#define CHECK(e) do { if (!(e)) { std::cerr << __FILE__ << ':' << __LINE__ << " CHECK failed: " #e "\n"; ++failures; } } while (false)

template<std::size_t N>
std::array<std::uint8_t, N> Fill(std::uint8_t value) {
  std::array<std::uint8_t, N> result{};
  result.fill(value);
  return result;
}

class FixedClock final : public platform::IClock {
 public:
  platform::ClockResult<platform::MonoNanos> Now() override {
    const int countdown = advance_countdown.load(std::memory_order_relaxed);
    if (countdown > 0 && advance_countdown.fetch_sub(1, std::memory_order_relaxed) == 1)
      now.store(advance_target.load(std::memory_order_relaxed), std::memory_order_relaxed);
    return platform::MonoNanos{now.load(std::memory_order_relaxed)};
  }
  platform::ClockResult<platform::ClockIdentity> Provenance() override { return identity; }
  bool Healthy() const override { return healthy.load(std::memory_order_acquire); }
  std::atomic<std::uint64_t> now{100};
  std::atomic<int> advance_countdown{0};
  std::atomic<std::uint64_t> advance_target{0};
  std::atomic_bool healthy{true};
  platform::ClockIdentity identity{Fill<16>(1), 1, 2, 0, 0, 0, 0, 1};
  void AdvanceOnNthNow(int n, std::uint64_t target) noexcept {
    advance_target.store(target, std::memory_order_relaxed);
    advance_countdown.store(n, std::memory_order_relaxed);
  }
};

class RunningController final : public IProcessController {
 public:
  std::variant<StopAck, ControllerError> RequestStop(
      const Participant&, const OperationId& id) override { return StopAck{id}; }
  std::variant<ProcessObservation, ControllerError> Inspect(
      const Participant& p) override { return ProcessObservation{p, ProcessState::Running}; }
};

class DirectWitness final : public IStateWitness {
 public:
  explicit DirectWitness(w::WitnessStateMachine& machine) : machine_(machine) {}

  WitnessResult<WitnessPermit> Validate(const w::StrictRequest& request,
      const w::BucketImage& image, platform::MonoNanos deadline,
      const std::atomic_bool& cancelled) noexcept override {
    {
      std::lock_guard lock(mutex_);
      ++validate_calls_;
      last_validate_deadline_=deadline.value;
      last_validate_cancelled_=cancelled.load();
      if (fail_next_validate_draining_) {
        fail_next_validate_draining_ = false;
        return WitnessFailure{w::Error::Draining, contract::Commitment::NotCommitted,
                              WitnessFailureStage::RemoteRejected};
      }
    }
    auto result = machine_.Validate(request, image);
    if (const auto* error = std::get_if<w::Error>(&result))
      return WitnessFailure{*error, contract::Commitment::NotCommitted};
    std::shared_ptr<std::barrier<>> sync;
    {
      std::lock_guard lock(mutex_);
      sync = validate_barrier_;
    }
    if (sync) sync->arrive_and_wait();
    auto fp = w::RequestFingerprint(request);
    if (const auto* error = std::get_if<w::Error>(&fp))
      return WitnessFailure{*error, contract::Commitment::NotCommitted};
    try {
      std::uint64_t token{};
      std::function<void()> after_validate;
      bool lose=false;
      {
        std::lock_guard lock(mutex_);
        token = next_token_++;
        permits_.emplace(token, std::get<w::Reservation>(std::move(result)));
        after_validate=std::move(after_next_validate_);
        lose=std::exchange(lose_next_validate_,false);
      }
      if(after_validate)after_validate();
      if(lose)return WitnessFailure{w::Error::TimedOut,contract::Commitment::Possible};
      return WitnessPermit{token, request, std::get<w::Digest>(fp)};
    } catch (...) {
      return WitnessFailure{w::Error::AllocationFailure, contract::Commitment::NotCommitted};
    }
  }

  WitnessResult<WitnessReceipt> Commit(const WitnessPermit& permit,
      const w::StrictCommit& commit, platform::MonoNanos deadline,
      const std::atomic_bool& cancelled) noexcept override {
    std::optional<w::Reservation> reservation;
    std::function<void()> before_commit;
    {
      std::lock_guard lock(mutex_);
      ++commit_calls_;
      auto it = permits_.find(permit.token);
      if (it == permits_.end())
        return WitnessFailure{w::Error::InvalidRequest, contract::Commitment::NotCommitted};
      reservation = it->second;
      last_commit_deadline_=deadline.value;
      before_commit=std::move(before_next_commit_);
    }
    if(before_commit)before_commit();
    {
      std::lock_guard lock(mutex_);
      last_commit_cancelled_=cancelled.load();
    }
    auto result = machine_.Commit(*reservation, commit, deadline);
    if (const auto* error = std::get_if<w::Error>(&result))
      return WitnessFailure{*error, contract::Commitment::Possible};
    const auto& ack = std::get<w::DurableAck>(result);
    const auto& id = ack.identity();
    WitnessReceipt receipt{id.binding, id.tenant_id, id.version, id.request_fingerprint,
                           id.payload_hash, ack.journal_index(), ack.record_hash()};
    std::function<void()> after_ack;
    std::optional<platform::LinuxProcessReason> typed_timeout;
    {
      std::lock_guard lock(mutex_);
      permits_.erase(permit.token);
      after_ack = std::move(after_next_ack_);
      typed_timeout=std::exchange(timeout_next_ack_,std::nullopt);
      if (lose_next_ack_) {
        lose_next_ack_ = false;
        return WitnessFailure{w::Error::IoFailure, contract::Commitment::Possible,
                              WitnessFailureStage::WaitResponse,3,79,127};
      }
    }
    if (after_ack) after_ack();
    if(typed_timeout){
      WitnessFailure failure{w::Error::TimedOut,contract::Commitment::Possible,
          WitnessFailureStage::AfterResponseIdentity};
      failure.process_failure_reason=typed_timeout;
      return failure;
    }
    return receipt;
  }

  WitnessResult<WitnessReceipt> ResolveTimedOutCommit(const WitnessPermit& permit,
      const w::StrictCommit& commit,platform::MonoNanos deadline,
      const std::atomic_bool& cancelled) noexcept override{
    std::function<void()> before;
    {
      std::lock_guard lock(mutex_);
      ++resolve_calls_;last_resolve_deadline_=deadline.value;
      last_resolve_cancelled_=cancelled.load();
      before=std::move(before_next_resolve_);
    }
    if(before)before();
    const auto fingerprint=w::RequestFingerprint(commit.request);
    const auto* expected=std::get_if<w::Digest>(&fingerprint);
    if(permit.token==0||!expected||permit.fingerprint!=*expected)
      return WitnessFailure{w::Error::FingerprintConflict,contract::Commitment::Possible};
    const auto proof=machine_.ResolveTimedOutCommit(commit);
    const auto* ack=std::get_if<w::DurableAck>(&proof);
    if(!ack)return WitnessFailure{std::get<w::Error>(proof),contract::Commitment::Possible};
    const auto& id=ack->identity();
    return WitnessReceipt{id.binding,id.tenant_id,id.version,id.request_fingerprint,
        id.payload_hash,ack->journal_index(),ack->record_hash()};
  }

  WitnessResult<WitnessQuery> QueryAck(const w::StrictCommit& commit,
      platform::MonoNanos, const std::atomic_bool&) noexcept override {
    auto result = machine_.QueryAck(commit);
    WitnessQuery query;
    switch (result.state) {
      case w::AckQueryState::Durable: query.state = WitnessQueryState::Durable; break;
      case w::AckQueryState::NotFound: query.state = WitnessQueryState::NotFound; break;
      case w::AckQueryState::Unknown: query.state = WitnessQueryState::Unknown; break;
    }
    if (result.ack) {
      const auto& ack = *result.ack;
      const auto& id = ack.identity();
      query.receipt.emplace(WitnessReceipt{id.binding, id.tenant_id, id.version,
          id.request_fingerprint, id.payload_hash, ack.journal_index(), ack.record_hash()});
    }
    {
      std::lock_guard lock(mutex_);
      if (omit_next_query_receipt_) {
        omit_next_query_receipt_ = false;
        query.receipt.reset();
      }
    }
    return query;
  }

  WitnessResult<std::monostate> Abort(const WitnessPermit& permit,
      platform::MonoNanos deadline, const std::atomic_bool& cancelled) noexcept override {
    std::optional<w::Reservation> reservation;
    {
      std::lock_guard lock(mutex_);
      ++abort_calls_;
      last_abort_deadline_=deadline.value;
      last_abort_cancelled_=cancelled.load();
      if(std::exchange(fail_next_abort_,false))
        return WitnessFailure{w::Error::IoFailure,contract::Commitment::Possible};
      const auto it = permits_.find(permit.token);
      if (it == permits_.end()) return std::monostate{};
      reservation = it->second;
    }
    auto result = machine_.AbortBeforeCommit(*reservation);
    if (std::holds_alternative<std::monostate>(result)) {
      std::lock_guard lock(mutex_);
      permits_.erase(permit.token);
      return std::monostate{};
    }
    return WitnessFailure{w::Error::DurabilityUncertain, contract::Commitment::Possible};
  }

  void AfterNextAck(std::function<void()> hook) {
    std::lock_guard lock(mutex_);
    after_next_ack_ = std::move(hook);
  }
  void BeforeNextCommit(std::function<void()> hook) {
    std::lock_guard lock(mutex_);before_next_commit_=std::move(hook);
  }
  void AfterNextValidate(std::function<void()> hook) {
    std::lock_guard lock(mutex_);after_next_validate_=std::move(hook);
  }
  void LoseNextValidate() noexcept {
    std::lock_guard lock(mutex_);lose_next_validate_=true;
  }
  void FailNextAbort() noexcept {
    std::lock_guard lock(mutex_);fail_next_abort_=true;
  }
  std::uint64_t commit_deadline() const noexcept {
    std::lock_guard lock(mutex_);return last_commit_deadline_;
  }
  std::uint64_t abort_deadline() const noexcept {
    std::lock_guard lock(mutex_);return last_abort_deadline_;
  }
  std::uint64_t validate_deadline() const noexcept {
    std::lock_guard lock(mutex_);return last_validate_deadline_;
  }
  bool internal_call_cancelled() const noexcept {
    std::lock_guard lock(mutex_);return last_commit_cancelled_||last_abort_cancelled_;
  }
  bool last_validate_cancelled() const noexcept {
    std::lock_guard lock(mutex_);return last_validate_cancelled_;
  }
  void OmitNextQueryReceipt() noexcept {
    std::lock_guard lock(mutex_);
    omit_next_query_receipt_ = true;
  }
  void LoseNextAck() noexcept {
    std::lock_guard lock(mutex_);
    lose_next_ack_ = true;
  }
  void TimeoutNextAck(platform::LinuxProcessReason reason) noexcept{
    std::lock_guard lock(mutex_);timeout_next_ack_=reason;
  }
  void BeforeNextResolve(std::function<void()> hook){
    std::lock_guard lock(mutex_);before_next_resolve_=std::move(hook);
  }
  int resolve_calls() const noexcept{
    std::lock_guard lock(mutex_);return resolve_calls_;
  }
  std::uint64_t resolve_deadline() const noexcept{
    std::lock_guard lock(mutex_);return last_resolve_deadline_;
  }
  bool resolve_cancelled() const noexcept{
    std::lock_guard lock(mutex_);return last_resolve_cancelled_;
  }
  void FailNextValidateWithDraining() noexcept {
    std::lock_guard lock(mutex_);
    fail_next_validate_draining_ = true;
  }
  [[nodiscard]] int validate_calls() const noexcept {
    std::lock_guard lock(mutex_);
    return validate_calls_;
  }
  [[nodiscard]] int abort_calls() const noexcept {
    std::lock_guard lock(mutex_);
    return abort_calls_;
  }
  [[nodiscard]] int commit_calls() const noexcept {
    std::lock_guard lock(mutex_);
    return commit_calls_;
  }
  void SynchronizeNextTwoValidates() {
    std::lock_guard lock(mutex_);
    validate_barrier_ = std::make_shared<std::barrier<>>(2);
  }

 private:
  w::WitnessStateMachine& machine_;
  mutable std::mutex mutex_;
  std::map<std::uint64_t, w::Reservation> permits_;
  std::uint64_t next_token_{1};
  std::function<void()> after_next_ack_;
  std::function<void()> before_next_commit_,after_next_validate_;
  std::function<void()> before_next_resolve_;
  std::optional<platform::LinuxProcessReason> timeout_next_ack_;
  std::uint64_t last_resolve_deadline_{};
  bool last_resolve_cancelled_{};
  int resolve_calls_{};
  std::uint64_t last_commit_deadline_{},last_abort_deadline_{},last_validate_deadline_{};
  bool last_commit_cancelled_{},last_abort_cancelled_{},last_validate_cancelled_{};
  bool lose_next_validate_{false},fail_next_abort_{false};
  bool lose_next_ack_{false};
  bool omit_next_query_receipt_{false};
  bool fail_next_validate_draining_{false};
  int validate_calls_{0};
  int abort_calls_{0};
  int commit_calls_{0};
  std::shared_ptr<std::barrier<>> validate_barrier_;
};

std::string PolicyJson() {
  const auto epoch = std::string(32, '2');
  const auto authority = std::string(32, '3');
  const auto trust = std::string(64, '4');
  return "{\"schema_version\":1,\"mode\":\"strict\",\"epoch_id\":\"" + epoch +
      "\",\"authority_incarnation\":\"" + authority + "\",\"trust_root_sha256\":\"" +
      trust + "\",\"replica_slots\":[{\"slot_id\":0,\"incarnation_id\":\"" +
      std::string(32, '5') + "\"}],\"tenants\":[{\"tenant_id\":\"tenant-a\",\"capacity_units\":\"2\",\"rate_units_per_second\":\"3\",\"operations\":[{\"operation_id\":\"read\",\"cost_units\":\"1\"},{\"operation_id\":\"write\",\"cost_units\":\"2\"}]},{\"tenant_id\":\"tenant-b\",\"capacity_units\":\"2\",\"rate_units_per_second\":\"3\",\"operations\":[{\"operation_id\":\"read\",\"cost_units\":\"1\"}]}],\"principals\":[{\"uri\":\"spiffe://rateguard.local/authority/" + authority +
      "\",\"role\":\"authority\",\"permissions\":[]},{\"uri\":\"spiffe://rateguard.local/adapter/a\",\"role\":\"adapter\",\"permissions\":[{\"tenant_id\":\"tenant-a\",\"operation_id\":\"read\"},{\"tenant_id\":\"tenant-a\",\"operation_id\":\"write\"},{\"tenant_id\":\"tenant-b\",\"operation_id\":\"read\"}]},{\"uri\":\"spiffe://rateguard.local/replica/0/" +
      std::string(32, '5') + "\",\"role\":\"replica\",\"slot_id\":0,\"permissions\":[]}]}";
}

Participant ParticipantFor(ParticipantRole role, std::uint32_t slot,
                           std::string name, const IncarnationId& incarnation,
                           std::uint64_t pid, const platform::ClockIdentity& clock) {
  return Participant{role, slot, std::move(name), incarnation,
      ProcessIdentity{std::string(64, static_cast<char>('a' + (pid % 6))), pid,
                      pid + 1000}, clock};
}

struct Fixture final {
  std::string parent;
  std::string root;
  std::shared_ptr<const policy::PolicySnapshot> policy;
  std::unique_ptr<RuntimeOwner> owner;
  std::unique_ptr<BootstrapStore> bootstrap;
  std::optional<w::GenesisSeed> seed;
  std::unique_ptr<w::WitnessStateMachine> witness_state;
  std::unique_ptr<DirectWitness> witness_port;
  std::unique_ptr<events::EventRecorder> recorder;
  std::shared_ptr<EpochGate> gate;
  std::unique_ptr<AuthorityEngine> engine;
  OperationId drain_id{Fill<16>(0x55)};
  FixedClock clock;
  RunningController controller;

  explicit Fixture(std::size_t event_capacity = 16) {
    std::array<char, 64> path{};
    constexpr std::string_view prefix = "/tmp/rg008-authority-XXXXXX";
    std::copy(prefix.begin(), prefix.end(), path.begin());
    auto* created = ::mkdtemp(path.data());
    CHECK(created != nullptr);
    if (!created) return;
    parent = created;
    root = parent + "/runtime";
    auto loaded = policy::PolicyLoader::Load(PolicyJson());
    if (auto* value = std::get_if<std::shared_ptr<const policy::PolicySnapshot>>(&loaded))
      policy = *value;
    else { CHECK(false); return; }

    const auto digest_result = policy::CanonicalPolicyCodec::Digest(*policy);
    CHECK(std::holds_alternative<policy::Digest32>(digest_result));
    if (!std::holds_alternative<policy::Digest32>(digest_result)) return;
    const auto digest = std::get<policy::Digest32>(digest_result);
    EpochCandidate candidate;
    candidate.epoch_id = policy->epoch_id();
    candidate.authority_incarnation = policy->authority_incarnation();
    candidate.policy_digest = digest;
    candidate.clock_identity = clock.identity;
    const auto authority = ParticipantFor(ParticipantRole::Authority, 0, "authority",
        policy->authority_incarnation(), 101, clock.identity);
    const auto replica = ParticipantFor(ParticipantRole::Replica, 0, "replica0",
        policy->replica_slots()[0].incarnation_id, 102, clock.identity);
    const auto adapter = ParticipantFor(ParticipantRole::Adapter, 0, "adapter0",
        Fill<16>(6), 103, clock.identity);
    const auto witness = ParticipantFor(ParticipantRole::Witness, 0, "witness",
        Fill<16>(7), 104, clock.identity);
    candidate.participants = {authority, replica, adapter, witness};
    auto gate_result = EpochGate::Create(candidate, controller);
    CHECK(std::holds_alternative<std::shared_ptr<EpochGate>>(gate_result));
    if (!std::holds_alternative<std::shared_ptr<EpochGate>>(gate_result)) return;
    gate = std::get<std::shared_ptr<EpochGate>>(std::move(gate_result));
    CHECK(std::holds_alternative<std::monostate>(gate->Activate()));

    auto owner_result = RuntimeOwner::CreateNew(root, Fill<16>(1));
    CHECK(std::holds_alternative<std::unique_ptr<RuntimeOwner>>(owner_result));
    if (!std::holds_alternative<std::unique_ptr<RuntimeOwner>>(owner_result)) return;
    owner = std::move(std::get<std::unique_ptr<RuntimeOwner>>(owner_result));
    auto seed_result = w::GenesisSeed::Create(policy, Fill<16>(1), clock);
    CHECK(std::holds_alternative<w::GenesisSeed>(seed_result));
    if (!std::holds_alternative<w::GenesisSeed>(seed_result)) return;
    seed.emplace(std::move(std::get<w::GenesisSeed>(seed_result)));

    auto claim_result = owner->ClaimInitialEpoch(seed->binding().epoch_id);
    CHECK(std::holds_alternative<InitialEpochClaim>(claim_result));
    if (!std::holds_alternative<InitialEpochClaim>(claim_result)) return;
    BootstrapPlan plan;
    plan.domain_id = seed->binding().domain_id;
    plan.epoch_id = seed->binding().epoch_id;
    plan.authority_incarnation = seed->binding().authority_incarnation;
    plan.policy_digest = seed->binding().policy_digest;
    plan.expected_clock_identity = clock.identity;
    plan.participants = {
      {ParticipantRole::Authority, 0, "authority", policy->authority_incarnation(), std::string(64, 'a')},
      {ParticipantRole::Replica, 0, "replica0", policy->replica_slots()[0].incarnation_id, std::string(64, 'b')},
      {ParticipantRole::Adapter, 0, "adapter0", Fill<16>(6), std::string(64, 'c')},
      {ParticipantRole::Witness, 0, "witness", Fill<16>(7), std::string(64, 'd')},
    };
    auto bootstrap_result = BootstrapStore::CreateNew(
        std::move(std::get<InitialEpochClaim>(claim_result)), plan);
    if (!bootstrap_result.ok()) std::cerr << "bootstrap error=" << static_cast<int>(bootstrap_result.error) << "\n";
    CHECK(bootstrap_result.ok());
    if (!bootstrap_result.ok()) return;
    bootstrap = std::move(bootstrap_result.store);

    auto writer_result = w::JournalWriter::CreateNew(*owner, *seed, clock);
    CHECK(std::holds_alternative<std::unique_ptr<w::JournalWriter>>(writer_result));
    if (!std::holds_alternative<std::unique_ptr<w::JournalWriter>>(writer_result)) return;
    auto state_result = w::WitnessStateMachine::Create(
        *seed, std::move(std::get<std::unique_ptr<w::JournalWriter>>(writer_result)));
    CHECK(std::holds_alternative<std::unique_ptr<w::WitnessStateMachine>>(state_result));
    if (!std::holds_alternative<std::unique_ptr<w::WitnessStateMachine>>(state_result)) return;
    witness_state = std::move(std::get<std::unique_ptr<w::WitnessStateMachine>>(state_result));
    witness_port = std::make_unique<DirectWitness>(*witness_state);

    events::RunPlan wrong_run;
    wrong_run.epoch_id = Fill<16>(0x44);
    wrong_run.policy_digest = digest;
    wrong_run.producers = {{events::ProducerOwner::Authority, 0, 1}};
    auto wrong_run_result = events::EventRecorder::Create(std::move(wrong_run));
    CHECK(std::holds_alternative<events::EventRecorder>(wrong_run_result));
    if (!std::holds_alternative<events::EventRecorder>(wrong_run_result)) return;
    auto wrong_recorder = std::move(std::get<events::EventRecorder>(wrong_run_result));
    auto wrong_producer_result = wrong_recorder.AttachProducer(events::ProducerOwner::Authority, 0);
    CHECK(std::holds_alternative<events::EventRecorder::ProducerHandle>(wrong_producer_result));
    if (!std::holds_alternative<events::EventRecorder::ProducerHandle>(wrong_producer_result)) return;
    auto wrong_producer = std::get<events::EventRecorder::ProducerHandle>(
        std::move(wrong_producer_result));
    auto wrong_engine = AuthorityEngine::Create(policy, seed->header(), clock.identity,
        clock, *witness_port, *gate, Fill<16>(0x55), std::move(wrong_producer));
    CHECK(std::holds_alternative<ServiceError>(wrong_engine));

    events::RunPlan event_plan;
    event_plan.epoch_id = policy->epoch_id();
    event_plan.policy_digest = digest;
    event_plan.producers = {{events::ProducerOwner::Authority, 0, event_capacity}};
    auto event_result = events::EventRecorder::Create(std::move(event_plan));
    CHECK(std::holds_alternative<events::EventRecorder>(event_result));
    if (!std::holds_alternative<events::EventRecorder>(event_result)) return;
    recorder = std::make_unique<events::EventRecorder>(
        std::move(std::get<events::EventRecorder>(event_result)));
    auto producer_result = recorder->AttachProducer(events::ProducerOwner::Authority, 0);
    CHECK(std::holds_alternative<events::EventRecorder::ProducerHandle>(producer_result));
    if (!std::holds_alternative<events::EventRecorder::ProducerHandle>(producer_result)) return;
    auto producer = std::get<events::EventRecorder::ProducerHandle>(std::move(producer_result));
    auto engine_result = AuthorityEngine::Create(policy, seed->header(), clock.identity,
        clock, *witness_port, *gate, drain_id, std::move(producer));
    CHECK(std::holds_alternative<std::unique_ptr<AuthorityEngine>>(engine_result));
    if (!std::holds_alternative<std::unique_ptr<AuthorityEngine>>(engine_result)) return;
    engine = std::move(std::get<std::unique_ptr<AuthorityEngine>>(engine_result));
  }

  ~Fixture() {
    engine.reset();
    witness_port.reset();
    witness_state.reset();
    bootstrap.reset();
    owner.reset();
    recorder.reset();
    if (!parent.empty()) std::filesystem::remove_all(parent);
  }
};

TrustedRequest Request(std::string tenant, std::string op, std::uint8_t attempt) {
  return {std::move(tenant), std::move(op), Fill<16>(attempt)};
}

void TestStrictAllowLimitedRefillAndEvents() {
  Fixture fixture;
  CHECK(fixture.engine != nullptr);
  if (!fixture.engine) return;
  std::atomic_bool cancelled{false};
  auto first = fixture.engine->CheckTrusted(Request("tenant-a", "read", 1),
                                             platform::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<StrictDecision>(first));
  if (auto* decision = std::get_if<StrictDecision>(&first)) {
    CHECK(decision->outcome == contract::DecisionOutcome::Allow);
    CHECK(decision->cost_units == 1 && decision->version == 1 && decision->commit_ns == 100);
  }
  auto second = fixture.engine->CheckTrusted(Request("tenant-a", "read", 2),
                                              platform::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<StrictDecision>(second));
  auto third = fixture.engine->CheckTrusted(Request("tenant-a", "read", 3),
                                             platform::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<StrictDecision>(third));
  if (auto* decision = std::get_if<StrictDecision>(&third)) {
    CHECK(decision->outcome == contract::DecisionOutcome::Limited);
    CHECK(decision->retry_delay_ns == 333'333'334ULL);
    CHECK(decision->version == 3);
  }
  fixture.clock.now.store(1'000'000'100ULL, std::memory_order_relaxed);
  auto refilled = fixture.engine->CheckTrusted(Request("tenant-a", "read", 4),
                                                platform::MonoNanos{2'000'000'000ULL}, cancelled);
  CHECK(std::holds_alternative<StrictDecision>(refilled));
  if (auto* decision = std::get_if<StrictDecision>(&refilled)) {
    CHECK(decision->outcome == contract::DecisionOutcome::Allow);
    CHECK(decision->version == 4 && decision->commit_ns == 1'000'000'100ULL);
  }
  auto snapshot = fixture.recorder->ExportSnapshotV1();
  CHECK(std::holds_alternative<events::EventSnapshotV1>(snapshot));
  if (auto* value = std::get_if<events::EventSnapshotV1>(&snapshot)) {
    CHECK(value->producers.size() == 1);
    CHECK(value->producers[0].published_count == 4);
    CHECK(value->producers[0].slots[0].event.stage == events::Stage::StrictDecision);
    CHECK(value->producers[0].slots[2].event.outcome == events::Outcome::Limited);
  }
  CHECK(fixture.engine->drain_status().reason == AuthorityDrainReason::None);
  CHECK(!fixture.engine->drain_status().witness_failure);
  CHECK(fixture.engine->SealEvents() == EventSealResult::ActiveEpoch);
  CHECK(std::holds_alternative<std::monostate>(fixture.gate->BeginDrain(
      fixture.drain_id, DrainCause::Requested)));
  CHECK(fixture.engine->SealEvents() == EventSealResult::Complete);
  snapshot = fixture.recorder->ExportSnapshotV1();
  if (auto* value = std::get_if<events::EventSnapshotV1>(&snapshot)) CHECK(value->complete);
  CHECK(!fixture.engine->draining());
}

void TestInvalidSelectorIsNotCommitted() {
  Fixture fixture;
  if (!fixture.engine) return;
  std::atomic_bool cancelled{false};
  auto unknown = fixture.engine->CheckTrusted(Request("tenant-unknown", "read", 5),
                                               platform::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<ServiceError>(unknown));
  if (auto* error = std::get_if<ServiceError>(&unknown))
    CHECK(error->code == contract::ErrorCode::InvalidArgument &&
          error->commitment == contract::Commitment::NotCommitted);
  auto unknown_op = fixture.engine->CheckTrusted(Request("tenant-a", "remove", 6),
                                                  platform::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<ServiceError>(unknown_op));
  if (auto* error = std::get_if<ServiceError>(&unknown_op))
    CHECK(error->code == contract::ErrorCode::InvalidArgument &&
          error->commitment == contract::Commitment::NotCommitted);
  CHECK(!fixture.engine->draining());
}

class RevokeAfterValidation final : public ICommitEligibility {
 public:
  explicit RevokeAfterValidation(DirectWitness& witness) : witness_(witness) {}
  std::optional<ServiceError> Check() noexcept override {
    ++calls;
    if (witness_.validate_calls() != 0)
      return ServiceError{contract::ErrorCategory::Authentication,
                          contract::ErrorCode::Unauthenticated,
                          contract::RetryDisposition::Never,
                          contract::Commitment::NotCommitted};
    return std::nullopt;
  }
  int calls{};
 private:
  DirectWitness& witness_;
};

void TestEligibilityRevokedAfterWitnessValidationNeverDebits() {
  Fixture fixture;
  if (!fixture.engine) return;
  RevokeAfterValidation eligibility(*fixture.witness_port);
  std::atomic_bool cancelled{false};
  auto result = fixture.engine->CheckTrusted(Request("tenant-a", "read", 15),
      platform::MonoNanos{10'000'000}, cancelled, &eligibility);
  CHECK(std::holds_alternative<ServiceError>(result));
  if (const auto* error = std::get_if<ServiceError>(&result)) {
    CHECK(error->code == contract::ErrorCode::Unauthenticated);
    CHECK(error->commitment == contract::Commitment::NotCommitted);
  }
  CHECK(eligibility.calls >= 1);
  CHECK(fixture.witness_port->validate_calls() == 1);
  CHECK(fixture.witness_port->abort_calls() == 1);
  CHECK(fixture.witness_port->commit_calls() == 0);
  const auto image = fixture.witness_state->ExpectedImage("tenant-a");
  CHECK(std::holds_alternative<w::BucketImage>(image));
  if (const auto* value = std::get_if<w::BucketImage>(&image)) {
    CHECK(value->version == 0);
    CHECK(value->balance_subunits == 2'000'000'000ULL);
  }
}

void TestWitnessDrainingRejectionDoesNotRetryOrCommit() {
  Fixture fixture;
  if (!fixture.engine) return;
  fixture.witness_port->FailNextValidateWithDraining();
  std::atomic_bool cancelled{false};
  auto result = fixture.engine->CheckTrusted(Request("tenant-a", "read", 13),
                                              platform::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<ServiceError>(result));
  if (auto* error = std::get_if<ServiceError>(&result))
    CHECK(error->commitment == contract::Commitment::NotCommitted);
  CHECK(fixture.witness_port->validate_calls() == 1);
  CHECK(fixture.witness_port->abort_calls() == 0);
  CHECK(fixture.witness_port->commit_calls() == 0);
  const auto status = fixture.engine->drain_status();
  CHECK(status.reason == AuthorityDrainReason::ValidateRejected);
  CHECK(status.witness_failure.has_value());
  if (status.witness_failure) {
    CHECK(status.witness_failure->code == w::Error::Draining);
    CHECK(status.witness_failure->commitment == contract::Commitment::NotCommitted);
    CHECK(status.witness_failure->stage == WitnessFailureStage::RemoteRejected);
  }
  CHECK(fixture.engine->draining());
  CHECK(fixture.gate->phase() == EpochPhase::Draining);
}

void TestLostDurableAckReconcilesWithoutResuming() {
  Fixture fixture;
  if (!fixture.engine) return;
  fixture.witness_port->LoseNextAck();
  std::atomic_bool cancelled{false};
  auto attempt = fixture.engine->CheckTrusted(Request("tenant-a", "read", 7),
                                               platform::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<ServiceError>(attempt));
  if (auto* error = std::get_if<ServiceError>(&attempt))
    CHECK(error->commitment == contract::Commitment::Possible);
  CHECK(fixture.engine->draining());
  CHECK(fixture.gate->phase() == EpochPhase::Draining);
  fixture.witness_port->OmitNextQueryReceipt();
  auto malformed = fixture.engine->Reconcile("tenant-a", platform::MonoNanos{20'000'000}, cancelled);
  CHECK(std::holds_alternative<ServiceError>(malformed));
  if (const auto* error = std::get_if<ServiceError>(&malformed)) {
    CHECK(error->category == contract::ErrorCategory::Internal);
    CHECK(error->commitment == contract::Commitment::Possible);
  }
  CHECK(fixture.engine->drain_status().reason == AuthorityDrainReason::WitnessCommitFailure);
  auto reconciled = fixture.engine->Reconcile("tenant-a", platform::MonoNanos{20'000'000}, cancelled);
  CHECK(std::holds_alternative<WitnessQuery>(reconciled));
  if (auto* query = std::get_if<WitnessQuery>(&reconciled))
    CHECK(query->state == WitnessQueryState::Durable && query->receipt.has_value());
  CHECK(fixture.engine->draining());
  const auto status = fixture.engine->drain_status();
  CHECK(status.reason == AuthorityDrainReason::WitnessCommitFailure);
  CHECK(status.witness_failure.has_value());
  if (status.witness_failure) {
    CHECK(status.witness_failure->code == w::Error::IoFailure);
    CHECK(status.witness_failure->commitment == contract::Commitment::Possible);
    CHECK(status.witness_failure->stage == WitnessFailureStage::WaitResponse);
    CHECK(status.witness_failure->before_send_250us == 3);
    CHECK(status.witness_failure->response_250us == 79);
    CHECK(status.witness_failure->after_response_250us == 127);
  }
  auto next = fixture.engine->CheckTrusted(Request("tenant-a", "read", 8),
                                            platform::MonoNanos{30'000'000}, cancelled);
  CHECK(std::holds_alternative<ServiceError>(next));
  if (auto* error = std::get_if<ServiceError>(&next))
    CHECK(error->commitment == contract::Commitment::NotCommitted);
}

void TestUnresolvedCommitSealsHistoryIncomplete() {
  Fixture fixture;
  if (!fixture.engine) return;
  fixture.witness_port->LoseNextAck();
  std::atomic_bool cancelled{false};
  auto result = fixture.engine->CheckTrusted(Request("tenant-a", "read", 31),
                                              platform::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<ServiceError>(result));
  CHECK(fixture.engine->draining());
  CHECK(fixture.engine->SealEvents() == EventSealResult::UnresolvedCommit);
  auto snapshot = fixture.recorder->ExportSnapshotV1();
  CHECK(std::holds_alternative<events::EventSnapshotV1>(snapshot));
  if (auto* value = std::get_if<events::EventSnapshotV1>(&snapshot))
    CHECK(!value->complete && value->producers[0].incomplete);
}

void TestEventCapacityFailsClosedBeforeDebit() {
  Fixture fixture(1);
  if (!fixture.engine) return;
  std::atomic_bool cancelled{false};
  auto first = fixture.engine->CheckTrusted(Request("tenant-a", "read", 9),
                                             platform::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<StrictDecision>(first));
  auto second = fixture.engine->CheckTrusted(Request("tenant-a", "read", 10),
                                              platform::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<ServiceError>(second));
  if (auto* error = std::get_if<ServiceError>(&second))
    CHECK(error->commitment == contract::Commitment::NotCommitted);
  CHECK(fixture.engine->draining());
  CHECK(fixture.engine->drain_status().reason == AuthorityDrainReason::EventReservationFailure);
  CHECK(!fixture.engine->drain_status().witness_failure);
  CHECK(fixture.gate->phase() == EpochPhase::Draining);
}

void TestDifferentTenantsProgressConcurrently() {
  Fixture fixture;
  if (!fixture.engine) return;
  fixture.witness_port->SynchronizeNextTwoValidates();
  std::atomic_bool cancelled{false};
  std::optional<AuthorityResult> a;
  std::optional<AuthorityResult> b;
  std::thread first([&] {
    a.emplace(fixture.engine->CheckTrusted(Request("tenant-a", "read", 21),
                                            platform::MonoNanos{10'000'000}, cancelled));
  });
  std::thread second([&] {
    b.emplace(fixture.engine->CheckTrusted(Request("tenant-b", "read", 22),
                                            platform::MonoNanos{10'000'000}, cancelled));
  });
  first.join();
  second.join();
  CHECK(a && std::holds_alternative<StrictDecision>(*a));
  CHECK(b && std::holds_alternative<StrictDecision>(*b));
  CHECK(!fixture.engine->draining());
}

void TestCommitDeadlineAfterPreparationAbortsBeforeDebit() {
  Fixture fixture;
  if (!fixture.engine) return;
  std::atomic_bool cancelled{false};
  fixture.clock.now.store(100, std::memory_order_relaxed);
  fixture.clock.AdvanceOnNthNow(3, 150);
  auto result = fixture.engine->CheckTrusted(Request("tenant-a", "read", 11),
                                              platform::MonoNanos{150}, cancelled);
  CHECK(std::holds_alternative<ServiceError>(result));
  if (auto* error = std::get_if<ServiceError>(&result))
    CHECK(error->code == contract::ErrorCode::DeadlineExceeded &&
          error->commitment == contract::Commitment::NotCommitted);
  CHECK(!fixture.engine->draining());
  fixture.clock.now.store(100, std::memory_order_relaxed);
  auto next = fixture.engine->CheckTrusted(Request("tenant-a", "read", 12),
                                            platform::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<StrictDecision>(next));
  if (auto* decision = std::get_if<StrictDecision>(&next))
    CHECK(decision->version == 1 && decision->outcome == contract::DecisionOutcome::Allow);
}

void TestPostAckDeadlineKeepsKnownDebitWithoutDraining() {
  Fixture fixture;
  if (!fixture.engine) return;
  std::atomic_bool cancelled{false};
  fixture.witness_port->AfterNextAck([&] { fixture.clock.now.store(150); });
  auto result = fixture.engine->CheckTrusted(Request("tenant-a", "read", 41),
                                              platform::MonoNanos{150}, cancelled);
  CHECK(std::holds_alternative<ServiceError>(result));
  if (const auto* error = std::get_if<ServiceError>(&result)) {
    CHECK(error->code == contract::ErrorCode::DeadlineExceeded);
    CHECK(error->commitment == contract::Commitment::Committed);
  }
  CHECK(!fixture.engine->draining());
  CHECK(fixture.gate->phase() == EpochPhase::Active);
  const auto status = fixture.engine->drain_status();
  CHECK(status.reason == AuthorityDrainReason::None);
  CHECK(!status.witness_failure);
  const auto image = fixture.witness_state->ExpectedImage("tenant-a");
  CHECK(std::holds_alternative<w::BucketImage>(image));
  if (const auto* value = std::get_if<w::BucketImage>(&image)) {
    CHECK(value->version == 1);
    CHECK(value->balance_subunits == 1'000'000'000ULL);
  }
  // A fresh request uses the next independently witnessed version, not a retry
  // or a refund of the expired request's known committed debit.
  auto next = fixture.engine->CheckTrusted(Request("tenant-a", "read", 42),
                                            platform::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<StrictDecision>(next));
  if(const auto* decision=std::get_if<StrictDecision>(&next))CHECK(decision->version==2);
  CHECK(fixture.witness_port->commit_calls() == 2);
  CHECK(std::holds_alternative<std::monostate>(fixture.gate->BeginDrain(
      fixture.drain_id,DrainCause::Requested)));
  CHECK(fixture.engine->SealEvents()==EventSealResult::Complete);
  const auto sealed=fixture.recorder->ExportSnapshotV1();
  CHECK(std::holds_alternative<events::EventSnapshotV1>(sealed));
  if(const auto* history=std::get_if<events::EventSnapshotV1>(&sealed)){
    CHECK(history->complete);
    CHECK(history->producers.size()==1);
    CHECK(history->producers[0].reserved_count==history->producers[0].published_count);
  }
}

void TestOwnedCompletionSurvivesCallerExpiryBeforeWitnessDispatch() {
  for(const bool cancel:{false,true}){
    Fixture fixture;
    if(!fixture.engine)continue;
    std::atomic_bool cancelled{false};
    fixture.witness_port->BeforeNextCommit([&]{
      fixture.clock.now.store(150);
      if(cancel)cancelled.store(true);
    });
    const auto result=fixture.engine->CheckTrusted(Request("tenant-a","read",51),
        platform::MonoNanos{150},cancelled);
    CHECK(std::holds_alternative<ServiceError>(result));
    if(const auto* error=std::get_if<ServiceError>(&result)){
      CHECK(error->code==(cancel?contract::ErrorCode::Cancelled:contract::ErrorCode::DeadlineExceeded));
      CHECK(error->commitment==contract::Commitment::Committed);
    }
    CHECK(fixture.witness_port->commit_deadline()==20'000'100ULL);
    CHECK(!fixture.witness_port->internal_call_cancelled());
    CHECK(fixture.witness_port->commit_calls()==1);
    CHECK(!fixture.engine->draining());
    const auto image=fixture.witness_state->ExpectedImage("tenant-a");
    CHECK(std::holds_alternative<w::BucketImage>(image));
    if(const auto* value=std::get_if<w::BucketImage>(&image))CHECK(value->version==1);
  }
}

class PostCommitEligibility final : public ICommitEligibility {
 public:
  explicit PostCommitEligibility(contract::ErrorCode code):code_(code){}
  std::optional<ServiceError> Check() noexcept override{
    if(++calls<3)return std::nullopt;
    return ServiceError{code_==contract::ErrorCode::PermissionDenied?
        contract::ErrorCategory::Authorization:contract::ErrorCategory::Deadline,
        code_,contract::RetryDisposition::Never,contract::Commitment::NotCommitted};
  }
  unsigned calls{};
 private:
  contract::ErrorCode code_;
};

class PostAckObserver final : public ICommitEligibility {
 public:
  explicit PostAckObserver(std::function<std::optional<ServiceError>()> observe)
      :observe_(std::move(observe)){}
  std::optional<ServiceError> Check() noexcept override{
    return ++calls==3?observe_():std::nullopt;
  }
  unsigned calls{};
 private:
  std::function<std::optional<ServiceError>()> observe_;
};

void TestPersistenceBudgetEndsBeforeCallerResponseChecks() {
  for(unsigned variant=0;variant<3;++variant){
    Fixture fixture;
    if(!fixture.engine)continue;
    std::atomic_bool cancelled{false};
    PostAckObserver eligibility([&]() -> std::optional<ServiceError>{
      fixture.clock.now.store(25'000'100ULL);
      if(variant==2)cancelled.store(true);
      return std::nullopt;
    });
    // The matching receipt and completion clock precede the response hook.
    // Its later work crosses the fixed20ms persistence budget, not a renewed
    // budget. The original caller alone determines response timeliness now.
    const auto result=fixture.engine->CheckTrusted(Request("tenant-a","read",61),
        platform::MonoNanos{variant==1?15'000'100ULL:50'000'100ULL},cancelled,&eligibility);
    CHECK(eligibility.calls==3);
    CHECK(fixture.witness_port->commit_deadline()==20'000'100ULL);
    CHECK(fixture.witness_port->commit_calls()==1);
    CHECK(!fixture.engine->draining());
    CHECK(fixture.gate->phase()==EpochPhase::Active);
    const auto image=fixture.witness_state->ExpectedImage("tenant-a");
    CHECK(std::holds_alternative<w::BucketImage>(image));
    if(const auto* value=std::get_if<w::BucketImage>(&image)){
      CHECK(value->version==1&&value->balance_subunits==1'000'000'000ULL);
    }
    if(variant==0){
      CHECK(std::holds_alternative<StrictDecision>(result));
      if(const auto* decision=std::get_if<StrictDecision>(&result))
        CHECK(decision->outcome==contract::DecisionOutcome::Allow);
    }else{
      CHECK(std::holds_alternative<ServiceError>(result));
      if(const auto* error=std::get_if<ServiceError>(&result)){
        CHECK(error->commitment==contract::Commitment::Committed);
        CHECK(error->code==(variant==1?contract::ErrorCode::DeadlineExceeded:contract::ErrorCode::Cancelled));
      }
    }
  }
}

void TestExpiredPersistenceCompletionCannotReachResponseHook() {
  Fixture fixture;
  if(!fixture.engine)return;
  std::atomic_bool cancelled{false};
  PostAckObserver eligibility([]() -> std::optional<ServiceError>{return std::nullopt;});
  fixture.witness_port->AfterNextAck([&]{fixture.clock.now.store(20'000'100ULL);});
  const auto result=fixture.engine->CheckTrusted(Request("tenant-a","read",62),
      platform::MonoNanos{50'000'100ULL},cancelled,&eligibility);
  CHECK(std::holds_alternative<ServiceError>(result));
  CHECK(eligibility.calls==2); // A late completion fails before caller-response work.
  CHECK(fixture.engine->draining());
  CHECK(fixture.engine->drain_status().reason==AuthorityDrainReason::AfterAckDeadline);
  CHECK(fixture.witness_port->commit_deadline()==20'000'100ULL);
  CHECK(fixture.witness_port->commit_calls()==1);
}

void TestResponsePhaseStillFencesClockAndAuthorizationFailures() {
  for(unsigned variant=0;variant<4;++variant){
    Fixture fixture;
    if(!fixture.engine)continue;
    std::atomic_bool cancelled{false};
    PostAckObserver eligibility([&]() -> std::optional<ServiceError>{
      if(variant==0){
        fixture.clock.now.store(25'000'100ULL);
        return ServiceError{contract::ErrorCategory::Authorization,
            contract::ErrorCode::PermissionDenied,contract::RetryDisposition::Never,
            contract::Commitment::NotCommitted};
      }
      if(variant==1)fixture.clock.now.store(99); // Backward from verified completion.
      else if(variant==2)++fixture.clock.identity.namespace_inode;
      else CHECK(std::holds_alternative<std::monostate>(fixture.gate->BeginDrain(
          fixture.drain_id,DrainCause::Requested)));
      return std::nullopt;
    });
    const auto result=fixture.engine->CheckTrusted(Request("tenant-a","read",63),
        platform::MonoNanos{50'000'100ULL},cancelled,&eligibility);
    CHECK(std::holds_alternative<ServiceError>(result));
    if(const auto* error=std::get_if<ServiceError>(&result)){
      CHECK(error->commitment==contract::Commitment::Committed);
      if(variant==0)CHECK(error->code==contract::ErrorCode::PermissionDenied);
    }
    CHECK(eligibility.calls==3);
    CHECK(fixture.engine->draining());
    CHECK(fixture.engine->drain_status().reason==(variant==0?
        AuthorityDrainReason::AfterAckEligibilityFailure:variant==3?
        AuthorityDrainReason::AfterAckGateClosed:AuthorityDrainReason::AfterAckClockFailure));
    CHECK(fixture.witness_port->commit_calls()==1);
  }
}

void TestPostAckCallerHookExpiryDiffersFromAuthorizationFailure() {
  for(const auto code:{contract::ErrorCode::DeadlineExceeded,contract::ErrorCode::Cancelled,
                      contract::ErrorCode::PermissionDenied}){
    Fixture fixture;
    if(!fixture.engine)continue;
    std::atomic_bool cancelled{false};
    PostCommitEligibility eligibility(code);
    const auto result=fixture.engine->CheckTrusted(Request("tenant-a","read",52),
        platform::MonoNanos{10'000'000},cancelled,&eligibility);
    CHECK(std::holds_alternative<ServiceError>(result));
    if(const auto* error=std::get_if<ServiceError>(&result)){
      CHECK(error->commitment==contract::Commitment::Committed);
      CHECK(error->code==code);
    }
    CHECK(eligibility.calls==3);
    CHECK(fixture.witness_port->commit_calls()==1);
    if(code==contract::ErrorCode::PermissionDenied){
      CHECK(fixture.engine->draining());
      CHECK(fixture.engine->drain_status().reason==AuthorityDrainReason::AfterAckEligibilityFailure);
    }else{
      CHECK(!fixture.engine->draining());
      const auto next=fixture.engine->CheckTrusted(Request("tenant-a","read",53),
          platform::MonoNanos{10'000'000},cancelled);
      CHECK(std::holds_alternative<StrictDecision>(next));
      if(const auto* decision=std::get_if<StrictDecision>(&next))CHECK(decision->version==2);
    }
  }
}

void TestPrecommitCleanupIsIndependentAndUsesOneSharedBudget() {
  for(const bool lose_validate:{false,true}){
    Fixture fixture;
    if(!fixture.engine)continue;
    std::atomic_bool cancelled{false};
    fixture.witness_port->AfterNextValidate([&]{fixture.clock.now.store(150);cancelled.store(true);});
    if(lose_validate)fixture.witness_port->LoseNextValidate();
    const auto result=fixture.engine->CheckTrusted(Request("tenant-a","read",54),
        platform::MonoNanos{150},cancelled);
    CHECK(std::holds_alternative<ServiceError>(result));
    CHECK(fixture.witness_port->commit_calls()==0);
    CHECK(fixture.witness_port->abort_calls()==1);
    CHECK(fixture.witness_port->abort_deadline()==20'000'150ULL);
    CHECK(!fixture.witness_port->internal_call_cancelled());
    CHECK(fixture.witness_port->validate_calls()==(lose_validate?2:1));
    if(lose_validate){
      CHECK(fixture.witness_port->validate_deadline()==fixture.witness_port->abort_deadline());
      CHECK(!fixture.witness_port->last_validate_cancelled());
    }
    CHECK(!fixture.engine->draining());
    const auto image=fixture.witness_state->ExpectedImage("tenant-a");
    CHECK(std::holds_alternative<w::BucketImage>(image));
    if(const auto* value=std::get_if<w::BucketImage>(&image))CHECK(value->version==0);
  }
}

void TestCompletionOverflowAndCleanupFailureRemainFailClosed() {
  {
    Fixture fixture;
    if(!fixture.engine)return;
    std::atomic_bool cancelled{false};
    fixture.clock.now.store(std::numeric_limits<std::uint64_t>::max()-10);
    const auto result=fixture.engine->CheckTrusted(Request("tenant-a","read",55),
        platform::MonoNanos{std::numeric_limits<std::uint64_t>::max()},cancelled);
    CHECK(std::holds_alternative<ServiceError>(result));
    CHECK(fixture.witness_port->commit_calls()==0);
    CHECK(fixture.engine->draining()); // Cleanup bound also cannot be represented.
    const auto image=fixture.witness_state->ExpectedImage("tenant-a");
    if(const auto* value=std::get_if<w::BucketImage>(&image))CHECK(value->version==0);
    else CHECK(false);
  }
  {
    Fixture fixture;
    if(!fixture.engine)return;
    std::atomic_bool cancelled{false};
    fixture.witness_port->AfterNextValidate([&]{cancelled.store(true);});
    fixture.witness_port->FailNextAbort();
    const auto result=fixture.engine->CheckTrusted(Request("tenant-a","read",56),
        platform::MonoNanos{150},cancelled);
    CHECK(std::holds_alternative<ServiceError>(result));
    CHECK(fixture.witness_port->commit_calls()==0&&fixture.witness_port->abort_calls()==1);
    CHECK(fixture.engine->draining());
  }
}

void TestInternalCompletionDeadlineIsNotRenewed() {
  Fixture fixture;
  if(!fixture.engine)return;
  std::atomic_bool cancelled{false};
  fixture.witness_port->BeforeNextCommit([&]{fixture.clock.now.store(20'000'100ULL);});
  const auto result=fixture.engine->CheckTrusted(Request("tenant-a","read",57),
      platform::MonoNanos{150},cancelled);
  CHECK(std::holds_alternative<ServiceError>(result));
  CHECK(fixture.witness_port->commit_deadline()==20'000'100ULL);
  CHECK(fixture.witness_port->commit_calls()==1);
  CHECK(fixture.engine->draining());
}

void TestSameTenantRemainsReservedDuringOwnedCompletion() {
  Fixture fixture;
  if(!fixture.engine)return;
  std::atomic_bool cancelled{false};
  std::optional<AuthorityResult> overlapping;
  fixture.witness_port->BeforeNextCommit([&]{
    overlapping.emplace(fixture.engine->CheckTrusted(Request("tenant-a","read",59),
        platform::MonoNanos{10'000'000},cancelled));
  });
  const auto result=fixture.engine->CheckTrusted(Request("tenant-a","read",58),
      platform::MonoNanos{150},cancelled);
  CHECK(std::holds_alternative<StrictDecision>(result));
  CHECK(overlapping&&std::holds_alternative<ServiceError>(*overlapping));
  if(overlapping){
    if(const auto* error=std::get_if<ServiceError>(&*overlapping)){
      CHECK(error->category==contract::ErrorCategory::Capacity);
      CHECK(error->commitment==contract::Commitment::NotCommitted);
    }
  }
  CHECK(fixture.witness_port->commit_calls()==1);
  CHECK(!fixture.engine->draining());
}

void TestTimeoutAccountingResolutionNeverReturnsAdmission() {
  Fixture fixture;
  if(!fixture.engine)return;
  std::atomic_bool cancelled{false};
  fixture.witness_port->TimeoutNextAck(platform::LinuxProcessReason::DeadlineExpired);
  fixture.witness_port->AfterNextAck([&]{fixture.clock.now.store(25'000'100ULL);});
  bool same_tenant_blocked=false;
  fixture.witness_port->BeforeNextResolve([&]{
    const auto nested=fixture.engine->CheckTrusted(Request("tenant-a","read",72),
        platform::MonoNanos{50'000'100ULL},cancelled);
    const auto* error=std::get_if<ServiceError>(&nested);
    same_tenant_blocked=error&&error->category==contract::ErrorCategory::Capacity&&
        error->commitment==contract::Commitment::NotCommitted;
    fixture.clock.now.store(25'000'101ULL);
  });
  const auto result=fixture.engine->CheckTrusted(Request("tenant-a","read",71),
      platform::MonoNanos{50'000'100ULL},cancelled);
  CHECK(std::holds_alternative<ServiceError>(result));
  if(const auto* error=std::get_if<ServiceError>(&result)){
    CHECK(error->code==contract::ErrorCode::DeadlineExceeded);
    CHECK(error->commitment==contract::Commitment::Committed);
  }
  CHECK(same_tenant_blocked);
  CHECK(!fixture.engine->draining());
  CHECK(fixture.witness_port->commit_calls()==1&&fixture.witness_port->resolve_calls()==1);
  CHECK(fixture.witness_port->commit_deadline()==20'000'100ULL);
  CHECK(fixture.witness_port->resolve_deadline()==45'000'100ULL);
  CHECK(!fixture.witness_port->resolve_cancelled());
  const auto image=fixture.witness_state->ExpectedImage("tenant-a");
  if(const auto* value=std::get_if<w::BucketImage>(&image))
    CHECK(value->version==1&&value->balance_subunits==1'000'000'000ULL);
  else CHECK(false);
  const auto next=fixture.engine->CheckTrusted(Request("tenant-a","read",73),
      platform::MonoNanos{50'000'100ULL},cancelled);
  CHECK(std::holds_alternative<StrictDecision>(next));
  if(const auto* decision=std::get_if<StrictDecision>(&next))CHECK(decision->version==2);
  CHECK(fixture.witness_port->commit_calls()==2&&fixture.witness_port->resolve_calls()==1);
}

void TestTimeoutResolutionCannotRelabelIdentityOrRenewItsBudget() {
  for(const bool identity_failure:{false,true}){
    Fixture fixture;
    if(!fixture.engine)continue;
    std::atomic_bool cancelled{false};
    fixture.witness_port->TimeoutNextAck(identity_failure?
        platform::LinuxProcessReason::PidReused:platform::LinuxProcessReason::DeadlineExpired);
    fixture.witness_port->AfterNextAck([&]{fixture.clock.now.store(20'000'100ULL);});
    fixture.witness_port->BeforeNextResolve([&]{fixture.clock.now.store(40'000'100ULL);});
    const auto result=fixture.engine->CheckTrusted(Request("tenant-a","read",74),
        platform::MonoNanos{50'000'100ULL},cancelled);
    CHECK(std::holds_alternative<ServiceError>(result));
    CHECK(fixture.engine->draining());
    CHECK(fixture.witness_port->commit_calls()==1);
    CHECK(fixture.witness_port->resolve_calls()==(identity_failure?0:1));
    CHECK(fixture.engine->drain_status().reason==(identity_failure?
        AuthorityDrainReason::WitnessCommitFailure:AuthorityDrainReason::TimeoutResolutionFailure));
    if(identity_failure){
      const auto diagnostic=fixture.engine->drain_status();
      CHECK(diagnostic.witness_failure&&diagnostic.witness_failure->process_failure_reason==
          platform::LinuxProcessReason::PidReused);
    }
  }
}

void TestDrainDiagnosticPublicationIsCoherent() {
  Fixture fixture;
  if (!fixture.engine) return;
  fixture.witness_port->LoseNextAck();
  std::atomic_bool cancelled{false}, observing{false}, done{false}, invalid{false};
  std::thread observer([&] {
    observing.store(true, std::memory_order_release);
    do {
      const bool draining = fixture.engine->draining();
      const auto status = fixture.engine->drain_status();
      if (status.reason == AuthorityDrainReason::None) {
        if (draining || status.witness_failure) invalid.store(true);
      } else if (status.reason != AuthorityDrainReason::WitnessCommitFailure ||
                 !status.witness_failure ||
                 status.witness_failure->code != w::Error::IoFailure ||
                 status.witness_failure->commitment != contract::Commitment::Possible ||
                 status.witness_failure->stage != WitnessFailureStage::WaitResponse ||
                 status.witness_failure->before_send_250us != 3 ||
                 status.witness_failure->response_250us != 79 ||
                 status.witness_failure->after_response_250us != 127) {
        invalid.store(true);
      }
    } while (!done.load(std::memory_order_acquire));
  });
  while (!observing.load(std::memory_order_acquire)) std::this_thread::yield();
  auto result = fixture.engine->CheckTrusted(Request("tenant-a", "read", 43),
                                              platform::MonoNanos{10'000'000}, cancelled);
  done.store(true, std::memory_order_release);
  observer.join();
  CHECK(std::holds_alternative<ServiceError>(result));
  CHECK(!invalid.load());
  CHECK(fixture.engine->drain_status().reason == AuthorityDrainReason::WitnessCommitFailure);
}

}  // namespace

int main() {
  TestStrictAllowLimitedRefillAndEvents();
  TestInvalidSelectorIsNotCommitted();
  TestWitnessDrainingRejectionDoesNotRetryOrCommit();
  TestEligibilityRevokedAfterWitnessValidationNeverDebits();
  TestLostDurableAckReconcilesWithoutResuming();
  TestUnresolvedCommitSealsHistoryIncomplete();
  TestEventCapacityFailsClosedBeforeDebit();
  TestDifferentTenantsProgressConcurrently();
  TestCommitDeadlineAfterPreparationAbortsBeforeDebit();
  TestPostAckDeadlineKeepsKnownDebitWithoutDraining();
  TestOwnedCompletionSurvivesCallerExpiryBeforeWitnessDispatch();
  TestPostAckCallerHookExpiryDiffersFromAuthorizationFailure();
  TestPersistenceBudgetEndsBeforeCallerResponseChecks();
  TestExpiredPersistenceCompletionCannotReachResponseHook();
  TestResponsePhaseStillFencesClockAndAuthorizationFailures();
  TestPrecommitCleanupIsIndependentAndUsesOneSharedBudget();
  TestCompletionOverflowAndCleanupFailureRemainFailClosed();
  TestInternalCompletionDeadlineIsNotRenewed();
  TestSameTenantRemainsReservedDuringOwnedCompletion();
  TestTimeoutAccountingResolutionNeverReturnsAdmission();
  TestTimeoutResolutionCannotRelabelIdentityOrRenewItsBudget();
  TestDrainDiagnosticPublicationIsCoherent();
  if (failures != 0) std::cerr << failures << " authority engine checks failed\n";
  return failures == 0 ? 0 : 1;
}

