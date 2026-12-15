#include "authority/authority_engine.h"
#include "policy/canonical_codec.h"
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
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <variant>

namespace {
namespace auth = rateguard::authority;
namespace pol = rateguard::policy;
namespace plat = rateguard::platform;
namespace sup = rateguard::supervisor;
namespace w = rateguard::supervisor::witness_v1;
namespace ev = rateguard::events;
namespace contract = rateguard::v1::contract;

int failures = 0;
#define CHECK(x) do { if (!(x)) { std::cerr << __FILE__ << ':' << __LINE__ << " CHECK failed: " #x "\n"; ++failures; } } while (false)

template <std::size_t N>
std::array<std::uint8_t, N> Fill(std::uint8_t v) {
  std::array<std::uint8_t, N> out{};
  out.fill(v);
  return out;
}

std::string PolicyJson() {
  const std::string epoch(32, '2'), authority_id(32, '3'), trust(64, '4'), replica(32, '5');
  return "{\"schema_version\":1,\"mode\":\"strict\",\"epoch_id\":\"" + epoch +
      "\",\"authority_incarnation\":\"" + authority_id + "\",\"trust_root_sha256\":\"" + trust +
      "\",\"replica_slots\":[{\"slot_id\":7,\"incarnation_id\":\"" + replica +
      "\"}],\"tenants\":[{\"tenant_id\":\"tenant-a\",\"capacity_units\":\"2\","
      "\"rate_units_per_second\":\"2\",\"operations\":[{\"operation_id\":\"read\","
      "\"cost_units\":\"1\"},{\"operation_id\":\"write\",\"cost_units\":\"2\"}]}],"
      "\"principals\":[{\"uri\":\"spiffe://rateguard.local/authority/" + authority_id +
      "\",\"role\":\"authority\",\"permissions\":[]},{\"uri\":\"spiffe://rateguard.local/replica/7/" +
      replica + "\",\"role\":\"replica\",\"slot_id\":7,\"permissions\":[]},{"
      "\"uri\":\"spiffe://rateguard.local/adapter/test\",\"role\":\"adapter\","
      "\"permissions\":[{\"tenant_id\":\"tenant-a\",\"operation_id\":\"read\"},"
      "{\"tenant_id\":\"tenant-a\",\"operation_id\":\"write\"}]}]}";
}

class StableClock final : public plat::IClock {
 public:
  plat::ClockResult<plat::MonoNanos> Now() override {
    return plat::MonoNanos{now.load(std::memory_order_relaxed)};
  }
  plat::ClockResult<plat::ClockIdentity> Provenance() override { return identity; }
  bool Healthy() const override { return healthy.load(std::memory_order_relaxed); }
  void Set(std::uint64_t value) { now.store(value, std::memory_order_relaxed); }
  plat::ClockIdentity identity{Fill<16>(0x11), 1, 2, 0, 0, 0, 0, 1};
  std::atomic<std::uint64_t> now{100};
  std::atomic<bool> healthy{true};
};

class TempDir final {
 public:
  TempDir() {
    std::array<char, 64> path{};
    constexpr std::string_view pattern = "/tmp/rg008-authority-independent-XXXXXX";
    std::copy(pattern.begin(), pattern.end(), path.begin());
    if (char* made = ::mkdtemp(path.data())) path_ = made;
  }
  ~TempDir() { if (!path_.empty()) std::filesystem::remove_all(path_); }
  const std::string& path() const { return path_; }
 private:
  std::string path_;
};

class RunningController final : public sup::IProcessController {
 public:
  std::variant<sup::StopAck, sup::ControllerError> RequestStop(
      const sup::Participant& expected, const sup::OperationId& op) override {
    (void)expected; (void)op; return sup::ControllerError::Unavailable;
  }
  std::variant<sup::ProcessObservation, sup::ControllerError> Inspect(
      const sup::Participant& expected) override {
    ++inspections;
    return sup::ProcessObservation{expected, sup::ProcessState::Running};
  }
  std::size_t inspections{};
};

bool SameRequest(const w::StrictRequest& a, const w::StrictRequest& b) {
  return a.binding == b.binding && a.mode == b.mode && a.tenant_id == b.tenant_id &&
      a.version == b.version && a.attempt_id == b.attempt_id &&
      a.operation_id == b.operation_id && a.cost_units == b.cost_units &&
      a.previous_state_hash == b.previous_state_hash;
}

class JournalWitnessAdapter final : public auth::IStateWitness {
 public:
  explicit JournalWitnessAdapter(w::WitnessStateMachine& machine) : machine_(machine) {}

  auth::WitnessResult<auth::WitnessPermit> Validate(
      const w::StrictRequest& request, const w::BucketImage& before,
      plat::MonoNanos deadline, const std::atomic_bool& cancelled) noexcept override {
    ++validate_calls;
    if(validate_calls<=validate_deadlines.size()) {
      validate_deadlines[validate_calls-1]=deadline.value;
      validate_cancelled[validate_calls-1]=cancelled.load();
      if(clock_hook&&validate_times[validate_calls-1])clock_hook->Set(validate_times[validate_calls-1]);
    }
    if(cancel_after_validate&&caller_cancel)caller_cancel->store(true);
    if (pending_permit_ && pending_before_ && SameRequest(pending_permit_->request, request) &&
        *pending_before_ == before) {
      if (lose_next_validate_response.exchange(false))
        return auth::WitnessFailure{w::Error::TimedOut, contract::Commitment::Possible};
      return *pending_permit_;
    }
    auto result = machine_.Validate(request, before);
    if (auto* error = std::get_if<w::Error>(&result))
      return auth::WitnessFailure{*error, contract::Commitment::NotCommitted};
    const std::uint64_t token = next_token_++;
    reservations_.emplace(token, std::get<w::Reservation>(std::move(result)));
    const auto fingerprint = w::RequestFingerprint(request);
    if (const auto* digest = std::get_if<w::Digest>(&fingerprint)) {
      pending_permit_ = auth::WitnessPermit{token, request, *digest};
      pending_before_ = before;
      if (lose_next_validate_response.exchange(false))
        return auth::WitnessFailure{w::Error::TimedOut, contract::Commitment::Possible};
      return *pending_permit_;
    }
    return auth::WitnessFailure{w::Error::CryptoFailure, contract::Commitment::NotCommitted};
  }

  auth::WitnessResult<auth::WitnessReceipt> Commit(
      const auth::WitnessPermit& permit, const w::StrictCommit& commit,
      plat::MonoNanos deadline, const std::atomic_bool& cancelled) noexcept override {
    ++commit_calls;
    commit_deadline=deadline.value;
    commit_cancelled=cancelled.load();
    observed_commit_ns=commit.commit_ns;
    attempted_commit=commit;
    if(reentrant_engine) {
      const std::atomic_bool nested_cancelled{false};
      const auto nested=reentrant_engine->CheckTrusted({"tenant-a","read",Fill<16>(0xef)},deadline,nested_cancelled);
      const auto* error=std::get_if<contract::ServiceError>(&nested);
      same_tenant_blocked=error&&error->category==contract::ErrorCategory::Capacity&&
          error->commitment==contract::Commitment::NotCommitted;
    }
    auto found = reservations_.find(permit.token);
    if (found == reservations_.end())
      return auth::WitnessFailure{w::Error::StateMismatch, contract::Commitment::NotCommitted};
    auto result = machine_.Commit(found->second, commit, deadline);
    if (auto* error = std::get_if<w::Error>(&result)) {
      if(timeout_masks_remote_error&&timed_out_probe_reason) {
        if(clock_hook&&after_ack_time)clock_hook->Set(after_ack_time);
        auth::WitnessFailure failure{w::Error::TimedOut,contract::Commitment::Possible,
            auth::WitnessFailureStage::AfterResponseIdentity};
        failure.process_failure_reason=timed_out_probe_reason;
        return failure;
      }
      return auth::WitnessFailure{*error, contract::Commitment::Possible};
    }
    const auto& ack = std::get<w::DurableAck>(result);
    auth::WitnessReceipt receipt{commit.request.binding, commit.request.tenant_id,
        commit.request.version, ack.identity().request_fingerprint, ack.payload_hash(),
        ack.journal_index(), ack.record_hash()};
    reservations_.erase(found);
    pending_permit_.reset();
    pending_before_.reset();
    if(clock_hook&&after_ack_time)clock_hook->Set(after_ack_time);
    if(cancel_after_ack&&caller_cancel)caller_cancel->store(true);
    if(unhealthy_after_ack&&clock_hook)clock_hook->healthy.store(false);
    if(timed_out_probe_reason) {
      auth::WitnessFailure failure{w::Error::TimedOut,contract::Commitment::Possible,
          auth::WitnessFailureStage::AfterResponseIdentity};
      failure.process_failure_reason=timed_out_probe_reason;
      return failure;
    }
    if(fail_after_ack)return auth::WitnessFailure{*fail_after_ack,contract::Commitment::Possible};
    if (lose_next_commit_ack.exchange(false))
      return auth::WitnessFailure{w::Error::TimedOut, contract::Commitment::Possible};
    if(mismatched_receipt)++receipt.version;
    exact_ack_offered=true;
    return receipt;
  }

  auth::WitnessResult<auth::WitnessQuery> QueryAck(
      const w::StrictCommit& commit, plat::MonoNanos deadline,
      const std::atomic_bool& cancelled) noexcept override {
    (void)deadline; (void)cancelled;
    ++query_calls;
    auto result = machine_.QueryAck(commit);
    if (result.state == w::AckQueryState::Unknown)
      return auth::WitnessFailure{w::Error::IoFailure, contract::Commitment::Possible};
    if (result.state == w::AckQueryState::NotFound)
      return auth::WitnessQuery{auth::WitnessQueryState::NotFound, std::nullopt};
    if (!result.ack)
      return auth::WitnessFailure{w::Error::InvalidRecord, contract::Commitment::Possible};
    const auto& ack = *result.ack;
    auth::WitnessReceipt receipt{ack.identity().binding, ack.identity().tenant_id,
        ack.identity().version, ack.identity().request_fingerprint, ack.payload_hash(),
        ack.journal_index(), ack.record_hash()};
    return auth::WitnessQuery{auth::WitnessQueryState::Durable, receipt};
  }

  auth::WitnessResult<auth::WitnessReceipt> ResolveTimedOutCommit(
      const auth::WitnessPermit& permit,const w::StrictCommit& commit,
      plat::MonoNanos deadline,const std::atomic_bool& cancelled) noexcept override {
    ++resolve_calls;
    resolve_deadline=deadline.value;
    resolve_cancelled=cancelled.load();
    if(!SameRequest(permit.request,commit.request))
      return auth::WitnessFailure{w::Error::FingerprintConflict,contract::Commitment::Possible};
    if(reentrant_engine) {
      const std::atomic_bool nested_cancelled{false};
      const auto nested=reentrant_engine->CheckTrusted({"tenant-a","read",Fill<16>(0xee)},deadline,nested_cancelled);
      const auto* error=std::get_if<contract::ServiceError>(&nested);
      resolve_same_tenant_blocked=error&&error->category==contract::ErrorCategory::Capacity&&
          error->commitment==contract::Commitment::NotCommitted;
    }
    if(clock_hook&&resolve_time)clock_hook->Set(resolve_time);
    if(cancel_during_resolve&&caller_cancel)caller_cancel->store(true);
    if(drain_during_resolve)(void)drain_during_resolve->BeginDrain(Fill<16>(0xad),sup::DrainCause::Requested);
    if(fail_resolve)return auth::WitnessFailure{w::Error::IoFailure,contract::Commitment::Possible};
    // This is deliberately NOT QueryAck. The production state machine must
    // establish its exact live post-image; a bare durable storage ACK is weaker.
    auto result=machine_.ResolveTimedOutCommit(commit);
    if(const auto* error=std::get_if<w::Error>(&result))
      return auth::WitnessFailure{*error,contract::Commitment::Possible};
    const auto& ack=std::get<w::DurableAck>(result);
    auth::WitnessReceipt receipt{commit.request.binding,commit.request.tenant_id,
        commit.request.version,ack.identity().request_fingerprint,ack.payload_hash(),
        ack.journal_index(),ack.record_hash()};
    if(corrupt_resolution_receipt)++receipt.version;
    if(unhealthy_after_resolve&&clock_hook)clock_hook->healthy.store(false);
    return receipt;
  }

  auth::WitnessResult<std::monostate> Abort(
      const auth::WitnessPermit& permit, plat::MonoNanos deadline,
      const std::atomic_bool& cancelled) noexcept override {
    ++abort_calls;
    abort_deadline=deadline.value;
    abort_cancelled=cancelled.load();
    if(fail_abort)return auth::WitnessFailure{w::Error::OwnershipFailure,contract::Commitment::NotCommitted};
    auto found = reservations_.find(permit.token);
    if (found == reservations_.end()) return std::monostate{};
    auto result = machine_.AbortBeforeCommit(found->second);
    if (std::holds_alternative<w::Error>(result))
      return auth::WitnessFailure{std::get<w::Error>(result), contract::Commitment::NotCommitted};
    reservations_.erase(found);
    pending_permit_.reset();
    pending_before_.reset();
    return std::monostate{};
  }

  // Independent test controls wrap a real WitnessStateMachine and durable
  // JournalWriter. They do not replace production bucket arithmetic or ACKs.
  StableClock* clock_hook{};
  std::atomic_bool* caller_cancel{};
  std::array<std::uint64_t,4> validate_deadlines{},validate_times{};
  std::array<bool,4> validate_cancelled{};
  std::uint64_t commit_deadline{},abort_deadline{},observed_commit_ns{},after_ack_time{};
  bool commit_cancelled{},abort_cancelled{},cancel_after_validate{},cancel_after_ack{};
  bool unhealthy_after_ack{},fail_abort{},same_tenant_blocked{},mismatched_receipt{},exact_ack_offered{};
  auth::AuthorityEngine* reentrant_engine{};
  std::optional<w::Error> fail_after_ack;
  sup::EpochGate* drain_during_resolve{};
  std::optional<plat::LinuxProcessReason> timed_out_probe_reason;
  std::optional<w::StrictCommit> attempted_commit;
  std::uint64_t resolve_deadline{},resolve_time{};
  bool resolve_cancelled{},resolve_same_tenant_blocked{},cancel_during_resolve{};
  bool fail_resolve{},corrupt_resolution_receipt{},unhealthy_after_resolve{},timeout_masks_remote_error{};
  std::atomic_bool lose_next_commit_ack{false};
  std::atomic_bool lose_next_validate_response{false};
  std::size_t validate_calls{}, commit_calls{}, query_calls{}, abort_calls{},resolve_calls{};
 private:
  w::WitnessStateMachine& machine_;
  std::uint64_t next_token_{1};
  std::unordered_map<std::uint64_t, w::Reservation> reservations_;
  std::optional<auth::WitnessPermit> pending_permit_;
  std::optional<w::BucketImage> pending_before_;
};

class EngineFixture final {
 public:
  TempDir temp;
  StableClock clock;
  std::shared_ptr<const pol::PolicySnapshot> policy;
  std::unique_ptr<sup::RuntimeOwner> owner;
  std::optional<sup::InitialEpochClaim> claim;
  std::optional<w::GenesisSeed> seed;
  std::unique_ptr<w::WitnessStateMachine> machine;
  std::unique_ptr<JournalWitnessAdapter> witness;
  RunningController controller;
  std::shared_ptr<sup::EpochGate> gate;
  std::unique_ptr<auth::AuthorityEngine> engine;
  std::optional<ev::EventRecorder> recorder;
  bool ready{};

  explicit EngineFixture(w::IJournalIo* journal_io=nullptr) {
    if (temp.path().empty()) { CHECK(false); return; }
    auto loaded = pol::PolicyLoader::Load(PolicyJson());
    auto* policy_value = std::get_if<std::shared_ptr<const pol::PolicySnapshot>>(&loaded);
    if (!policy_value) { CHECK(false); return; }
    policy = *policy_value;

    auto owner_result = sup::RuntimeOwner::CreateNew(temp.path() + "/runtime", Fill<16>(0x11));
    auto* owner_value = std::get_if<std::unique_ptr<sup::RuntimeOwner>>(&owner_result);
    if (!owner_value) { CHECK(false); return; }
    owner = std::move(*owner_value);
    auto claim_result = owner->ClaimInitialEpoch(Fill<16>(0x22));
    auto* claim_value = std::get_if<sup::InitialEpochClaim>(&claim_result);
    if (!claim_value) { CHECK(false); return; }
    claim.emplace(std::move(*claim_value));

    auto seed_result = w::GenesisSeed::Create(policy, Fill<16>(0x11), clock);
    auto* seed_value = std::get_if<w::GenesisSeed>(&seed_result);
    if (!seed_value) { CHECK(false); return; }
    seed.emplace(std::move(*seed_value));
    const auto epoch_name = sup::epoch_layout_v1::FormatEpochDirectoryName(seed->binding().epoch_id);
    auto* name = std::get_if<std::string>(&epoch_name);
    if (!name) { CHECK(false); return; }
    auto root_fd = claim->DuplicateRootFd();
    auto* fd = std::get_if<int>(&root_fd);
    if (!fd || *fd < 0) { CHECK(false); return; }
    const bool made = ::mkdirat(*fd, name->c_str(), 0700) == 0;
    (void)::close(*fd);
    if (!made) { CHECK(false); return; }
    auto writer_result = w::JournalWriter::CreateNew(*owner, *seed, clock,journal_io);
    auto* writer = std::get_if<std::unique_ptr<w::JournalWriter>>(&writer_result);
    if (!writer) { CHECK(false); return; }
    auto machine_result = w::WitnessStateMachine::Create(*seed, std::move(*writer));
    auto* machine_value = std::get_if<std::unique_ptr<w::WitnessStateMachine>>(&machine_result);
    if (!machine_value) { CHECK(false); return; }
    machine = std::move(*machine_value);
    witness = std::make_unique<JournalWitnessAdapter>(*machine);

    auto digest_result = pol::CanonicalPolicyCodec::Digest(*policy);
    auto* digest = std::get_if<pol::Digest32>(&digest_result);
    if (!digest) { CHECK(false); return; }
    sup::EpochCandidate candidate;
    candidate.epoch_id = seed->binding().epoch_id;
    candidate.authority_incarnation = seed->binding().authority_incarnation;
    candidate.policy_digest = *digest;
    candidate.clock_identity = clock.identity;
    auto add = [&](sup::ParticipantRole role, std::string id, std::uint32_t slot,
                   std::uint8_t incarnation, std::uint8_t container, std::uint64_t pid) {
      candidate.participants.push_back({role, slot, std::move(id), Fill<16>(incarnation),
          {std::string(64, static_cast<char>(container)), pid, pid + 100}, clock.identity});
    };
    add(sup::ParticipantRole::Authority, "authority", 0, 0x33, 'a', 1001);
    add(sup::ParticipantRole::Replica, "replica-7", 7, 0x55, 'b', 1002);
    add(sup::ParticipantRole::Adapter, "adapter-1", 0, 0x66, 'c', 1003);
    add(sup::ParticipantRole::Witness, "witness", 0, 0x77, 'd', 1004);
    auto gate_result = sup::EpochGate::Create(candidate, controller);
    auto* gate_value = std::get_if<std::shared_ptr<sup::EpochGate>>(&gate_result);
    if (!gate_value) { CHECK(false); return; }
    gate = *gate_value;
    if (!std::holds_alternative<std::monostate>(gate->Activate())) { CHECK(false); return; }

    ev::RunPlan run_plan{seed->binding().epoch_id, *digest,
        {{ev::ProducerOwner::Authority, 0, 8}}, 1U << 20};
    auto recorder_result = ev::EventRecorder::Create(std::move(run_plan));
    auto* recorder_value = std::get_if<ev::EventRecorder>(&recorder_result);
    if (!recorder_value) { CHECK(false); return; }
    recorder.emplace(std::move(*recorder_value));
    auto producer_result = recorder->AttachProducer(ev::ProducerOwner::Authority, 0);
    auto* producer = std::get_if<ev::EventRecorder::ProducerHandle>(&producer_result);
    if (!producer) { CHECK(false); return; }
    const auto drain_id = Fill<16>(0x99);
    auto engine_result = auth::AuthorityEngine::Create(policy, seed->header(), clock.identity,
        clock, *witness, *gate, drain_id, std::move(*producer));
    auto* engine_value = std::get_if<std::unique_ptr<auth::AuthorityEngine>>(&engine_result);
    if (!engine_value) { CHECK(false); return; }
    engine = std::move(*engine_value);
    ready = true;
  }
};

auth::TrustedRequest Request(std::uint8_t attempt, std::string op) {
  return {"tenant-a", std::move(op), Fill<16>(attempt)};
}

void TestRealJournalBackedAllowAndLimitedSequence() {
  EngineFixture f;
  CHECK(f.ready);
  if (!f.ready) return;
  const std::atomic_bool cancelled{false};
  auto first = f.engine->CheckTrusted(Request(1, "write"), plat::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<auth::StrictDecision>(first));
  if (const auto* decision = std::get_if<auth::StrictDecision>(&first)) {
    CHECK(decision->outcome == contract::DecisionOutcome::Allow);
    CHECK(decision->version == 1 && decision->commit_ns == 100 && decision->cost_units == 2);
    CHECK(!decision->retry_delay_ns);
  }
  CHECK(f.witness->validate_calls == 1 && f.witness->commit_calls == 1);
  CHECK(!f.engine->draining() && f.gate->phase() == sup::EpochPhase::Active);

  // The durable prior ALLOW consumed the whole bucket. A different attempt at
  // the same monotonic instant must produce a known LIMITED with a 500ms retry.
  auto second = f.engine->CheckTrusted(Request(2, "read"), plat::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<auth::StrictDecision>(second));
  if (const auto* decision = std::get_if<auth::StrictDecision>(&second)) {
    CHECK(decision->outcome == contract::DecisionOutcome::Limited);
    CHECK(decision->version == 2 && decision->commit_ns == 100 && decision->cost_units == 1);
    CHECK(decision->retry_delay_ns && *decision->retry_delay_ns == 500'000'000);
  }
  CHECK(f.witness->validate_calls == 2 && f.witness->commit_calls == 2);
  CHECK(!f.engine->draining());
}

void TestInvalidSelectorAndBeforeDispatchDeadlineDoNotReachWitness() {
  EngineFixture f;
  CHECK(f.ready);
  if (!f.ready) return;
  // The event producer belongs to the run manifest and must be bound to the
  // same epoch and policy digest as the witness journal before an engine can
  // be constructed.
  auto wrong_digest = Fill<32>(0xe1);
  ev::RunPlan wrong_plan{f.seed->binding().epoch_id, wrong_digest,
      {{ev::ProducerOwner::Authority, 1, 1}}, 1U << 20};
  auto wrong_recorder = ev::EventRecorder::Create(std::move(wrong_plan));
  CHECK(std::holds_alternative<ev::EventRecorder>(wrong_recorder));
  if (auto* run = std::get_if<ev::EventRecorder>(&wrong_recorder)) {
    auto attached = run->AttachProducer(ev::ProducerOwner::Authority, 1);
    CHECK(std::holds_alternative<ev::EventRecorder::ProducerHandle>(attached));
    if (auto* producer = std::get_if<ev::EventRecorder::ProducerHandle>(&attached)) {
      auto rejected = auth::AuthorityEngine::Create(f.policy, f.seed->header(), f.clock.identity,
          f.clock, *f.witness, *f.gate, Fill<16>(0x98), std::move(*producer));
      CHECK(std::holds_alternative<contract::ServiceError>(rejected));
    }
  }
  const std::atomic_bool cancelled{false};
  auto unknown = f.engine->CheckTrusted(Request(1, "not-configured"), plat::MonoNanos{1000}, cancelled);
  CHECK(std::holds_alternative<contract::ServiceError>(unknown));
  CHECK(f.witness->validate_calls == 0 && f.witness->commit_calls == 0);
  auto expired = f.engine->CheckTrusted(Request(2, "read"), plat::MonoNanos{100}, cancelled);
  CHECK(std::holds_alternative<contract::ServiceError>(expired));
  if (const auto* error = std::get_if<contract::ServiceError>(&expired)) {
    CHECK(error->category == contract::ErrorCategory::Deadline);
    CHECK(error->commitment == contract::Commitment::NotCommitted);
  }
  CHECK(f.witness->validate_calls == 0 && f.witness->commit_calls == 0);
  CHECK(!f.engine->draining() && f.gate->phase() == sup::EpochPhase::Active);
}

void TestLostDurableAckReconcilesWithoutAllowOrReopening() {
  EngineFixture f;
  CHECK(f.ready);
  if (!f.ready) return;
  f.witness->lose_next_commit_ack.store(true);
  const std::atomic_bool cancelled{false};
  auto first = f.engine->CheckTrusted(Request(3, "write"), plat::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<contract::ServiceError>(first));
  CHECK(f.engine->draining());
  CHECK(f.gate->phase() == sup::EpochPhase::Draining);
  if (const auto* error = std::get_if<contract::ServiceError>(&first)) {
    CHECK(error->category == contract::ErrorCategory::Deadline);
    CHECK(error->commitment == contract::Commitment::Possible);
  }
  CHECK(f.witness->commit_calls == 1);

  auto reconciled = f.engine->Reconcile("tenant-a", plat::MonoNanos{20'000'000}, cancelled);
  CHECK(std::holds_alternative<auth::WitnessQuery>(reconciled));
  if (const auto* query = std::get_if<auth::WitnessQuery>(&reconciled)) {
    CHECK(query->state == auth::WitnessQueryState::Durable);
    CHECK(query->receipt.has_value());
    if (query->receipt) CHECK(query->receipt->version == 1 && query->receipt->journal_index == 1);
  }
  CHECK(f.witness->query_calls == 1);
  // Reconciliation supplies durable evidence, never an ALLOW response and
  // never restores the local epoch gate to Active.
  auto retry = f.engine->CheckTrusted(Request(4, "read"), plat::MonoNanos{30'000'000}, cancelled);
  CHECK(std::holds_alternative<contract::ServiceError>(retry));
  CHECK(f.gate->phase() == sup::EpochPhase::Draining && f.engine->draining());
  CHECK(f.witness->validate_calls == 1 && f.witness->commit_calls == 1);
}

void TestLostValidateResponseRetriesSameReservationThenAbortsNoCharge() {
  EngineFixture f;
  CHECK(f.ready);
  if (!f.ready) return;
  f.witness->lose_next_validate_response.store(true);
  const std::atomic_bool cancelled{false};
  auto result = f.engine->CheckTrusted(Request(5, "write"), plat::MonoNanos{10'000'000}, cancelled);
  CHECK(std::holds_alternative<contract::ServiceError>(result));
  if (const auto* error = std::get_if<contract::ServiceError>(&result))
    CHECK(error->commitment == contract::Commitment::NotCommitted);
  CHECK(f.witness->validate_calls == 2);
  CHECK(f.witness->abort_calls == 1 && f.witness->commit_calls == 0);
  CHECK(!f.engine->draining() && f.gate->phase() == sup::EpochPhase::Active);
  auto before = f.machine->ExpectedImage("tenant-a");
  CHECK(std::holds_alternative<w::BucketImage>(before));
  if (const auto* image = std::get_if<w::BucketImage>(&before))
    CHECK(image->version == 0 && image->balance_subunits == 2'000'000'000ULL);
  // The durable journal still has only its file header: retry/abort did not
  // commit a new sequence or debit.
  const auto journal = f.temp.path() + "/runtime/" +
      std::get<std::string>(sup::epoch_layout_v1::FormatEpochDirectoryName(f.seed->binding().epoch_id)) +
      "/" + w::kJournalFileName;
  struct stat st{};
  CHECK(::stat(journal.c_str(), &st) == 0);
  if (::stat(journal.c_str(), &st) == 0)
    CHECK(static_cast<std::uint64_t>(st.st_size) == w::kFileHeaderBytes);
}

void CheckUnspent(const EngineFixture& f) {
  const auto before=f.machine->ExpectedImage("tenant-a");
  CHECK(std::holds_alternative<w::BucketImage>(before));
  if(const auto* image=std::get_if<w::BucketImage>(&before))
    CHECK(image->version==0&&image->balance_subunits==2'000'000'000ULL);
}

void TestOwnedFinalizationSeparatesLateCallerFromKnownLedger() {
  for(const bool cancel_after_ack:{false,true}) {
    EngineFixture f;
    CHECK(f.ready);
    if(!f.ready)continue;
    std::atomic_bool cancelled{false};
    f.witness->clock_hook=&f.clock;
    f.witness->caller_cancel=&cancelled;
    f.witness->cancel_after_ack=cancel_after_ack;
    f.witness->after_ack_time=cancel_after_ack?900:1000;
    f.witness->reentrant_engine=f.engine.get();
    const auto result=f.engine->CheckTrusted(Request(6,"write"),plat::MonoNanos{1000},cancelled);
    CHECK(std::holds_alternative<contract::ServiceError>(result));
    if(const auto* error=std::get_if<contract::ServiceError>(&result)) {
      CHECK(error->category==contract::ErrorCategory::Deadline);
      CHECK(error->code==(cancel_after_ack?contract::ErrorCode::Cancelled:contract::ErrorCode::DeadlineExceeded));
      CHECK(error->commitment==contract::Commitment::Committed);
    }
    // Supersedes old post-ACK caller-expiry=>drain behavior: a verified ledger
    // is not corrupt solely because the caller stopped waiting. No late ALLOW.
    CHECK(!f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Active);
    CHECK(f.witness->validate_deadlines[0]==1000);
    CHECK(f.witness->commit_deadline==20'000'100);
    CHECK(!f.witness->commit_cancelled&&f.witness->observed_commit_ns==100);
    CHECK(f.witness->same_tenant_blocked);
    CHECK(f.witness->validate_calls==1&&f.witness->commit_calls==1);
    const auto state=f.machine->ExpectedImage("tenant-a");
    CHECK(std::holds_alternative<w::BucketImage>(state));
    if(const auto* image=std::get_if<w::BucketImage>(&state))
      CHECK(image->version==1&&image->balance_subunits==0&&image->last_refill_ns==100);
    f.witness->after_ack_time=0;f.witness->cancel_after_ack=false;
    f.witness->reentrant_engine=nullptr;cancelled.store(false);
    const auto next=f.engine->CheckTrusted(Request(7,"read"),plat::MonoNanos{2000},cancelled);
    CHECK(std::holds_alternative<auth::StrictDecision>(next));
    if(const auto* decision=std::get_if<auth::StrictDecision>(&next))
      CHECK(decision->outcome==contract::DecisionOutcome::Limited&&decision->version==2);
    CHECK(!f.engine->draining()&&f.witness->commit_calls==2);
  }
}

void TestPrecommitCallerEndAbortsWithOwnedBudgetAndNoCharge() {
  for(const bool cancel_before_commit:{false,true}) {
    EngineFixture f;
    CHECK(f.ready);
    if(!f.ready)continue;
    std::atomic_bool cancelled{false};
    f.witness->clock_hook=&f.clock;f.witness->caller_cancel=&cancelled;
    f.witness->cancel_after_validate=cancel_before_commit;
    f.witness->validate_times[0]=cancel_before_commit?100:1000;
    const auto result=f.engine->CheckTrusted(Request(8,"write"),plat::MonoNanos{1000},cancelled);
    CHECK(std::holds_alternative<contract::ServiceError>(result));
    if(const auto* error=std::get_if<contract::ServiceError>(&result))
      CHECK(error->commitment==contract::Commitment::NotCommitted);
    CHECK(f.witness->commit_calls==0&&f.witness->abort_calls==1);
    CHECK(!f.witness->abort_cancelled);
    CHECK(f.witness->abort_deadline==(cancel_before_commit?20'000'100ULL:20'001'000ULL));
    CHECK(!f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Active);
    CheckUnspent(f);
  }
}

void TestLostValidateRecoveryAndAbortShareOneOwnedCleanupDeadline() {
  EngineFixture f;
  CHECK(f.ready);
  if(!f.ready)return;
  std::atomic_bool cancelled{false};
  f.witness->clock_hook=&f.clock;
  f.witness->validate_times[0]=1000;
  f.witness->validate_times[1]=5000;
  f.witness->lose_next_validate_response.store(true);
  const auto result=f.engine->CheckTrusted(Request(9,"write"),plat::MonoNanos{1000},cancelled);
  CHECK(std::holds_alternative<contract::ServiceError>(result));
  if(const auto* error=std::get_if<contract::ServiceError>(&result))
    CHECK(error->commitment==contract::Commitment::NotCommitted);
  CHECK(f.witness->validate_calls==2&&f.witness->abort_calls==1&&f.witness->commit_calls==0);
  CHECK(f.witness->validate_deadlines[0]==1000);
  CHECK(f.witness->validate_deadlines[1]==20'001'000);
  CHECK(f.witness->abort_deadline==f.witness->validate_deadlines[1]);
  CHECK(!f.witness->validate_cancelled[1]&&!f.witness->abort_cancelled);
  CHECK(!f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Active);
  CheckUnspent(f);
}

void TestFinalizationBudgetEqualityAndTrueFaultsStillDrain() {
  for(const std::optional<w::Error> failure:{std::optional<w::Error>{},
      std::optional<w::Error>{w::Error::OwnershipFailure},
      std::optional<w::Error>{w::Error::ClockUnavailable},
      std::optional<w::Error>{w::Error::IoFailure}}) {
    EngineFixture f;
    CHECK(f.ready);
    if(!f.ready)continue;
    const std::atomic_bool cancelled{false};
    f.witness->clock_hook=&f.clock;
    f.witness->fail_after_ack=failure;
    if(!failure)f.witness->after_ack_time=20'000'100; // Equality is expired.
    const auto result=f.engine->CheckTrusted(Request(10,"write"),plat::MonoNanos{1000},cancelled);
    CHECK(std::holds_alternative<contract::ServiceError>(result));
    if(failure) {
      if(const auto* error=std::get_if<contract::ServiceError>(&result))
        CHECK(error->commitment==contract::Commitment::Possible);
    }
    CHECK(f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Draining);
    CHECK(f.witness->commit_calls==1&&f.witness->commit_deadline==20'000'100);
    const auto no_successor=f.engine->CheckTrusted(Request(11,"read"),plat::MonoNanos{30'000'000},cancelled);
    CHECK(std::holds_alternative<contract::ServiceError>(no_successor));
    CHECK(f.witness->commit_calls==1&&f.witness->validate_calls==1);
  }
}

void TestExactDurableAckCannotOverrideBadClockOrMismatchedReceipt() {
  for(const bool bad_clock:{false,true}) {
    EngineFixture f;
    CHECK(f.ready);
    if(!f.ready)continue;
    const std::atomic_bool cancelled{false};
    f.witness->clock_hook=&f.clock;
    f.witness->unhealthy_after_ack=bad_clock;
    f.witness->mismatched_receipt=!bad_clock;
    const auto result=f.engine->CheckTrusted(Request(13,"write"),plat::MonoNanos{1000},cancelled);
    CHECK(std::holds_alternative<contract::ServiceError>(result));
    CHECK(f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Draining);
    CHECK(f.witness->commit_calls==1&&f.witness->commit_deadline==20'000'100);
  }
}

// Independent contract seam: do not infer a post-ACK phase from the number
// of eligibility calls. The real durable writer must offer an ACK first.
class ResponsePhaseEligibility final : public auth::ICommitEligibility {
 public:
  enum class Action { Expire, Cancel, Rollback, ProvenanceMismatch, RejectAuthorization };
  ResponsePhaseEligibility(EngineFixture& fixture,std::atomic_bool& caller_cancel,Action action)
      : fixture_(fixture),caller_cancel_(caller_cancel),action_(action) {}
  std::optional<contract::ServiceError> Check() noexcept override {
    if(!fixture_.witness->exact_ack_offered)return std::nullopt;
    ++post_ack_calls;
    // The authority's same-tenant reservation must survive response eligibility,
    // even though durable completion is already known. This call cannot debit.
    const std::atomic_bool nested_cancelled{false};
    const auto nested=fixture_.engine->CheckTrusted(Request(0xed,"read"),
        plat::MonoNanos{40'000'000},nested_cancelled);
    const auto* blocked=std::get_if<contract::ServiceError>(&nested);
    same_tenant_blocked=blocked&&blocked->category==contract::ErrorCategory::Capacity&&
        blocked->commitment==contract::Commitment::NotCommitted;
    if(action_==Action::Rollback)fixture_.clock.Set(99);
    else if(action_==Action::ProvenanceMismatch)++fixture_.clock.identity.namespace_inode;
    else if(action_==Action::RejectAuthorization) {
      contract::ServiceError rejected{};
      rejected.category=contract::ErrorCategory::Authorization;
      rejected.code=contract::ErrorCode::PermissionDenied;
      rejected.retry=contract::RetryDisposition::Never;
      rejected.commitment=contract::Commitment::NotCommitted;
      return rejected;
    } else {
      fixture_.clock.Set(20'000'101); // Past already-verified persistence budget.
      if(action_==Action::Cancel)caller_cancel_.store(true);
    }
    return std::nullopt;
  }
  std::size_t post_ack_calls{};
  bool same_tenant_blocked{};
 private:
  EngineFixture& fixture_;
  std::atomic_bool& caller_cancel_;
  Action action_;
};

void TestResponseWorkCannotRetroactivelyExpireVerifiedPersistence() {
  for(const auto action:{ResponsePhaseEligibility::Action::Expire,ResponsePhaseEligibility::Action::Cancel}) {
    EngineFixture f;
    CHECK(f.ready);
    if(!f.ready)continue;
    std::atomic_bool cancelled{false};
    ResponsePhaseEligibility eligibility(f,cancelled,action);
    const auto result=f.engine->CheckTrusted(Request(14,"write"),plat::MonoNanos{1000},cancelled,&eligibility);
    CHECK(std::holds_alternative<contract::ServiceError>(result));
    if(const auto* error=std::get_if<contract::ServiceError>(&result)) {
      CHECK(error->commitment==contract::Commitment::Committed);
      CHECK(error->category==contract::ErrorCategory::Deadline);
      CHECK(error->code==(action==ResponsePhaseEligibility::Action::Cancel?
          contract::ErrorCode::Cancelled:contract::ErrorCode::DeadlineExceeded));
    }
    CHECK(eligibility.post_ack_calls==1&&eligibility.same_tenant_blocked);
    CHECK(f.witness->commit_calls==1&&f.witness->commit_deadline==20'000'100);
    CHECK(f.witness->observed_commit_ns==100);
    CHECK(!f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Active);
    CHECK(f.engine->drain_status().reason==auth::AuthorityDrainReason::None);
    const auto image=f.machine->ExpectedImage("tenant-a");
    CHECK(std::holds_alternative<w::BucketImage>(image));
    if(const auto* state=std::get_if<w::BucketImage>(&image))
      CHECK(state->version==1&&state->balance_subunits==0&&state->last_refill_ns==100);
    cancelled.store(false);
    // No refund or same-epoch reset: only ~20ms refilled, so cost1 still limits.
    const auto next=f.engine->CheckTrusted(Request(15,"read"),plat::MonoNanos{30'000'000},cancelled);
    CHECK(std::holds_alternative<auth::StrictDecision>(next));
    if(const auto* decision=std::get_if<auth::StrictDecision>(&next))
      CHECK(decision->outcome==contract::DecisionOutcome::Limited&&decision->version==2);
    CHECK(!f.engine->draining()&&f.witness->commit_calls==2);
  }
}

void TestCompletionExpiryPrecedesResponseHookAndStillDrains() {
  EngineFixture f;
  CHECK(f.ready);
  if(!f.ready)return;
  std::atomic_bool cancelled{false};
  f.witness->clock_hook=&f.clock;
  f.witness->after_ack_time=20'000'100; // Actual completion evidence expired.
  ResponsePhaseEligibility eligibility(f,cancelled,ResponsePhaseEligibility::Action::Expire);
  const auto result=f.engine->CheckTrusted(Request(16,"write"),plat::MonoNanos{1000},cancelled,&eligibility);
  CHECK(std::holds_alternative<contract::ServiceError>(result));
  CHECK(f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Draining);
  CHECK(f.engine->drain_status().reason==auth::AuthorityDrainReason::AfterAckDeadline);
  CHECK(eligibility.post_ack_calls==0); // Cannot run hook, then excuse expiry.
  CHECK(f.witness->commit_calls==1&&f.witness->commit_deadline==20'000'100);
}

void TestResponseClockAndAuthorizationStillFenceKnownDurableState() {
  for(const auto action:{ResponsePhaseEligibility::Action::Rollback,
      ResponsePhaseEligibility::Action::ProvenanceMismatch,ResponsePhaseEligibility::Action::RejectAuthorization}) {
    EngineFixture f;
    CHECK(f.ready);
    if(!f.ready)continue;
    std::atomic_bool cancelled{false};
    ResponsePhaseEligibility eligibility(f,cancelled,action);
    const auto result=f.engine->CheckTrusted(Request(17,"write"),plat::MonoNanos{1000},cancelled,&eligibility);
    CHECK(std::holds_alternative<contract::ServiceError>(result));
    if(const auto* error=std::get_if<contract::ServiceError>(&result))
      CHECK(error->commitment==contract::Commitment::Committed);
    CHECK(eligibility.post_ack_calls==1&&eligibility.same_tenant_blocked);
    CHECK(f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Draining);
    CHECK(f.engine->drain_status().reason==(action==ResponsePhaseEligibility::Action::RejectAuthorization?
        auth::AuthorityDrainReason::AfterAckEligibilityFailure:auth::AuthorityDrainReason::AfterAckClockFailure));
    CHECK(f.witness->commit_calls==1&&f.witness->commit_deadline==20'000'100);
  }
}

void TestClassifiedTimeoutResolvesRealAppliedStateButNeverOriginalAllow() {
  for(const bool cancel_during_cleanup:{false,true}) {
    EngineFixture f;
    CHECK(f.ready);
    if(!f.ready)continue;
    std::atomic_bool cancelled{false};
    f.witness->clock_hook=&f.clock;f.witness->caller_cancel=&cancelled;
    f.witness->timed_out_probe_reason=plat::LinuxProcessReason::DeadlineExpired;
    f.witness->after_ack_time=20'000'100;
    f.witness->resolve_time=20'000'101;
    f.witness->cancel_during_resolve=cancel_during_cleanup;
    f.witness->reentrant_engine=f.engine.get();
    const auto result=f.engine->CheckTrusted(Request(18,"write"),plat::MonoNanos{50'000'100},cancelled);
    CHECK(std::holds_alternative<contract::ServiceError>(result));
    if(const auto* error=std::get_if<contract::ServiceError>(&result))
      CHECK(error->commitment==contract::Commitment::Committed);
    CHECK(f.clock.now.load()<50'000'100); // Even a still-timely caller cannot receive ALLOW.
    CHECK(f.witness->commit_calls==1&&f.witness->resolve_calls==1&&f.witness->query_calls==0);
    CHECK(f.witness->commit_deadline==20'000'100&&f.witness->resolve_deadline==40'000'100);
    CHECK(!f.witness->resolve_cancelled&&f.witness->resolve_same_tenant_blocked);
    CHECK(!f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Active);
    CHECK(f.witness->attempted_commit.has_value());
    if(!f.witness->attempted_commit)continue;
    const auto original=*f.witness->attempted_commit;
    const auto durable=f.machine->QueryAck(original);
    CHECK(durable.state==w::AckQueryState::Durable&&durable.ack&&durable.ack->journal_index()==1);
    const auto image=f.machine->ExpectedImage("tenant-a");
    CHECK(std::holds_alternative<w::BucketImage>(image));
    if(const auto* state=std::get_if<w::BucketImage>(&image))
      CHECK(state->version==1&&state->balance_subunits==0&&state->last_refill_ns==100);
    // A later NEW attempt sees the retained debit. There was no Commit retry,
    // refill reset, original ALLOW or transport QueryAck fallback.
    f.witness->timed_out_probe_reason.reset();f.witness->after_ack_time=0;
    f.witness->reentrant_engine=nullptr;cancelled.store(false);
    const auto next=f.engine->CheckTrusted(Request(19,"read"),plat::MonoNanos{50'000'100},cancelled);
    CHECK(std::holds_alternative<auth::StrictDecision>(next));
    if(const auto* decision=std::get_if<auth::StrictDecision>(&next))
      CHECK(decision->outcome==contract::DecisionOutcome::Limited&&decision->version==2);
    CHECK(f.witness->commit_calls==2&&f.witness->resolve_calls==1&&f.witness->query_calls==0);
    const auto latest=f.machine->QueryAck(*f.witness->attempted_commit);
    CHECK(latest.state==w::AckQueryState::Durable&&latest.ack&&latest.ack->journal_index()==2);
    // Old durable evidence is not live continuity after a different version.
    CHECK(std::holds_alternative<w::Error>(f.machine->ResolveTimedOutCommit(original)));
  }
}

void TestOnlyActualDeadlineExpiredMayEnterResolution() {
  for(const auto reason:{plat::LinuxProcessReason::None,plat::LinuxProcessReason::PidReused,
      plat::LinuxProcessReason::ProcUnavailable,plat::LinuxProcessReason::PermissionDenied,
      plat::LinuxProcessReason::BootMismatch,plat::LinuxProcessReason::TimeNamespaceMismatch,
      plat::LinuxProcessReason::ClockIdentityMismatch,plat::LinuxProcessReason::Cancelled}) {
    EngineFixture f;
    CHECK(f.ready);
    if(!f.ready)continue;
    const std::atomic_bool cancelled{false};
    f.witness->clock_hook=&f.clock;f.witness->after_ack_time=20'000'100;
    // Deliberately keep the coarse TimedOut code/stage identical. The exact
    // typed process reason, not elapsed time or stage10, decides eligibility.
    f.witness->timed_out_probe_reason=reason;
    const auto result=f.engine->CheckTrusted(Request(20,"write"),plat::MonoNanos{50'000'100},cancelled);
    CHECK(std::holds_alternative<contract::ServiceError>(result));
    CHECK(f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Draining);
    CHECK(f.witness->resolve_calls==0&&f.witness->query_calls==0&&f.witness->commit_calls==1);
  }
}

class FailAfterDurableWrite final : public w::IJournalIo {
 public:
  bool FailAt(w::JournalIoPoint point) noexcept override {
    return point==w::JournalIoPoint::AfterRecordSyncBeforeAck;
  }
};

void TestDurableAccountingWithoutAppliedHealthyImageCannotResolve() {
  FailAfterDurableWrite fault;
  EngineFixture f(&fault);
  CHECK(f.ready);
  if(!f.ready)return;
  const std::atomic_bool cancelled{false};
  f.witness->clock_hook=&f.clock;f.witness->after_ack_time=20'000'100;
  f.witness->timed_out_probe_reason=plat::LinuxProcessReason::DeadlineExpired;
  // A caller's post-response proof can time out before it reads the remote
  // storage error. The independent live-state proof must reject that case.
  f.witness->timeout_masks_remote_error=true;
  const auto result=f.engine->CheckTrusted(Request(21,"write"),plat::MonoNanos{50'000'100},cancelled);
  CHECK(std::holds_alternative<contract::ServiceError>(result));
  CHECK(f.witness->commit_calls==1&&f.witness->resolve_calls==1&&f.witness->query_calls==0);
  CHECK(f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Draining);
  CHECK(f.machine->draining()&&f.witness->attempted_commit);
  if(!f.witness->attempted_commit)return;
  const auto accounting=f.machine->QueryAck(*f.witness->attempted_commit);
  CHECK(accounting.state==w::AckQueryState::Durable&&accounting.ack&&accounting.ack->journal_index()==1);
  const auto image=f.machine->ExpectedImage("tenant-a");
  CHECK(std::holds_alternative<w::BucketImage>(image));
  if(const auto* state=std::get_if<w::BucketImage>(&image))CHECK(state->version==0);
  CHECK(std::holds_alternative<w::Error>(f.machine->ResolveTimedOutCommit(*f.witness->attempted_commit)));
  const auto next=f.engine->CheckTrusted(Request(22,"read"),plat::MonoNanos{50'000'100},cancelled);
  CHECK(std::holds_alternative<contract::ServiceError>(next));
  CHECK(f.witness->commit_calls==1&&f.witness->resolve_calls==1);
}

void TestResolutionHasOneFixedBudgetAndNeverHealsFaults() {
  for(unsigned fault=0;fault<6;++fault) {
    EngineFixture f;
    CHECK(f.ready);
    if(!f.ready)continue;
    const std::atomic_bool cancelled{false};
    f.witness->clock_hook=&f.clock;f.witness->after_ack_time=20'000'100;
    f.witness->timed_out_probe_reason=plat::LinuxProcessReason::DeadlineExpired;
    if(fault==0)f.witness->fail_resolve=true;
    if(fault==1)f.witness->corrupt_resolution_receipt=true;
    if(fault==2)f.witness->unhealthy_after_resolve=true;
    if(fault==3)f.witness->resolve_time=40'000'100; // Equality is expired, no renewal.
    if(fault==4)f.witness->after_ack_time=std::numeric_limits<std::uint64_t>::max()-10'000'000;
    if(fault==5)f.witness->drain_during_resolve=f.gate.get();
    const auto result=f.engine->CheckTrusted(Request(23,"write"),plat::MonoNanos{50'000'100},cancelled);
    CHECK(std::holds_alternative<contract::ServiceError>(result));
    CHECK(f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Draining);
    CHECK(f.witness->commit_calls==1&&f.witness->query_calls==0);
    CHECK(f.witness->resolve_calls==(fault==4?0U:1U));
    if(fault!=4)CHECK(f.witness->resolve_deadline==40'000'100);
    CHECK(f.engine->drain_status().reason!=auth::AuthorityDrainReason::None);
  }
}

void TestCleanupFailureAndDeadlineOverflowCannotChargeOrResume() {
  for(const bool overflow:{false,true}) {
    EngineFixture f;
    CHECK(f.ready);
    if(!f.ready)continue;
    const std::atomic_bool cancelled{false};
    f.witness->clock_hook=&f.clock;
    f.witness->validate_times[0]=overflow?
        std::numeric_limits<std::uint64_t>::max()-10'000'000:1000;
    f.witness->fail_abort=!overflow;
    const auto deadline=overflow?std::numeric_limits<std::uint64_t>::max()-1:1000;
    const auto result=f.engine->CheckTrusted(Request(12,"write"),plat::MonoNanos{deadline},cancelled);
    CHECK(std::holds_alternative<contract::ServiceError>(result));
    CHECK(f.witness->commit_calls==0);
    CHECK(f.engine->draining()&&f.gate->phase()==sup::EpochPhase::Draining);
    CheckUnspent(f);
  }
}
}

int main() {
  TestRealJournalBackedAllowAndLimitedSequence();
  TestInvalidSelectorAndBeforeDispatchDeadlineDoNotReachWitness();
  TestLostDurableAckReconcilesWithoutAllowOrReopening();
  TestLostValidateResponseRetriesSameReservationThenAbortsNoCharge();
  TestOwnedFinalizationSeparatesLateCallerFromKnownLedger();
  TestPrecommitCallerEndAbortsWithOwnedBudgetAndNoCharge();
  TestLostValidateRecoveryAndAbortShareOneOwnedCleanupDeadline();
  TestFinalizationBudgetEqualityAndTrueFaultsStillDrain();
  TestCleanupFailureAndDeadlineOverflowCannotChargeOrResume();
  TestExactDurableAckCannotOverrideBadClockOrMismatchedReceipt();
  TestResponseWorkCannotRetroactivelyExpireVerifiedPersistence();
  TestCompletionExpiryPrecedesResponseHookAndStillDrains();
  TestResponseClockAndAuthorizationStillFenceKnownDurableState();
  TestClassifiedTimeoutResolvesRealAppliedStateButNeverOriginalAllow();
  TestOnlyActualDeadlineExpiredMayEnterResolution();
  TestDurableAccountingWithoutAppliedHealthyImageCannotResolve();
  TestResolutionHasOneFixedBudgetAndNeverHealsFaults();
  if (failures) std::cerr << failures << " independent strict authority checks failed\n";
  return failures ? 1 : 0;
}

