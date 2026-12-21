#include "supervisor/witness_state.h"
#include "policy/policy_loader.h"

#include <algorithm>
#include <limits>
#include <mutex>
#include <new>
#include <string>
#include <utility>

namespace rateguard::supervisor::witness_v1 {
namespace detail {
struct ReservationProof;

struct TenantState final {
  const policy::TenantPolicy* policy{};
  BucketImage image;
  Digest state_hash{};
  std::shared_ptr<const StrictCommit> last_commit;
  std::shared_ptr<const StrictCommit> pending_commit;
  Digest pending_fingerprint{};
  Digest pending_payload_hash{};
  std::optional<std::uint64_t> pending_nonce;
  std::shared_ptr<const ReservationProof> pending_proof;
  std::size_t reserved_bytes{};
  bool append_in_flight{};
};

struct WitnessState final {
  mutable std::mutex mutex;
  std::shared_ptr<const policy::PolicySnapshot> policy;
  std::unique_ptr<JournalWriter> writer;
  JournalHeader header;
  std::vector<TenantState> tenants;
  std::size_t pending_count{};
  std::size_t pending_limit{kMaxPendingRecords};
  std::uint64_t byte_limit{};
  std::uint64_t committed_bytes{kFileHeaderBytes};
  std::uint64_t reserved_bytes{};
  std::uint64_t next_nonce{1};
  bool nonce_exhausted{};
  bool draining{};
};

struct ReservationProof final {
  std::weak_ptr<WitnessState> owner;
  std::size_t tenant_index{};
  std::uint64_t nonce{};
  StrictRequest request;
  Digest fingerprint{};
  bool replay{};
};

}  // namespace detail
namespace {

bool AllZero(const auto& value) noexcept {
  return std::all_of(value.begin(), value.end(), [](std::uint8_t b) { return b == 0; });
}

std::size_t FindTenant(const detail::WitnessState& state, std::string_view id) noexcept {
  const auto& tenants = state.tenants;
  const auto it = std::lower_bound(tenants.begin(), tenants.end(), id,
      [](const detail::TenantState& item, std::string_view key) {
        return item.policy->tenant_id < key;
      });
  if (it == tenants.end() || it->policy->tenant_id != id) return tenants.size();
  return static_cast<std::size_t>(it - tenants.begin());
}

bool SameCommit(const StrictCommit& a, const StrictCommit& b) noexcept {
  return a.request.binding == b.request.binding && a.request.mode == b.request.mode &&
      a.request.tenant_id == b.request.tenant_id && a.request.version == b.request.version &&
      a.request.attempt_id == b.request.attempt_id && a.request.operation_id == b.request.operation_id &&
      a.request.cost_units == b.request.cost_units &&
      a.request.previous_state_hash == b.request.previous_state_hash &&
      a.commit_ns == b.commit_ns && a.before == b.before && a.after == b.after &&
      a.outcome == b.outcome && a.retry_ns == b.retry_ns && a.new_state_hash == b.new_state_hash;
}

bool SameRequestForValidation(const StrictRequest& a, const StrictRequest& b) noexcept {
  return a.binding == b.binding && a.mode == b.mode && a.tenant_id == b.tenant_id &&
      a.version == b.version && a.attempt_id == b.attempt_id &&
      a.operation_id == b.operation_id && a.cost_units == b.cost_units &&
      a.previous_state_hash == b.previous_state_hash;
}

bool SameTransaction(const StrictRequest& a, const StrictRequest& b) noexcept {
  return a.binding == b.binding && a.tenant_id == b.tenant_id && a.version == b.version;
}

Result<StrictCommit> Recompute(const policy::TenantPolicy& policy, const EpochBinding& binding,
                               const BucketImage& expected, const Digest& expected_hash,
                               const StrictCommit& proposed) noexcept {
  const auto& request = proposed.request;
  if (request.binding != binding || request.mode != policy::Mode::Strict ||
      request.tenant_id != policy.tenant_id || request.operation_id.empty() ||
      !ValidIdentifier(request.operation_id) || AllZero(request.attempt_id) ||
      request.version == 0 || expected.version == std::numeric_limits<std::uint64_t>::max() ||
      request.version != expected.version + 1 ||
      request.previous_state_hash != expected_hash || proposed.before != expected)
    return Error::StateMismatch;

  const auto* operation = policy.FindOperation(request.operation_id);
  if (operation == nullptr || operation->cost_units != request.cost_units || request.cost_units == 0)
    return Error::InvalidRequest;
  if (expected.version == std::numeric_limits<std::uint64_t>::max()) return Error::VersionExhausted;
  if (proposed.commit_ns < expected.last_refill_ns) return Error::StateMismatch;

  const __uint128_t scale = static_cast<__uint128_t>(kScale);
  const __uint128_t capacity = static_cast<__uint128_t>(policy.capacity_units) * scale;
  const __uint128_t cost = static_cast<__uint128_t>(request.cost_units) * scale;
  if (capacity > std::numeric_limits<std::uint64_t>::max() ||
      cost > std::numeric_limits<std::uint64_t>::max() ||
      expected.balance_subunits > capacity) return Error::ArithmeticMismatch;

  const std::uint64_t elapsed = proposed.commit_ns - expected.last_refill_ns;
  if (policy.rate_units_per_second == 0) return Error::ArithmeticMismatch;
  const __uint128_t max_wide = ~static_cast<__uint128_t>(0);
  const __uint128_t rate = static_cast<__uint128_t>(policy.rate_units_per_second);
  if (elapsed != 0 && rate > max_wide / elapsed) return Error::ArithmeticMismatch;
  const __uint128_t refill = rate * elapsed;
  if (refill > max_wide - static_cast<__uint128_t>(expected.balance_subunits))
    return Error::ArithmeticMismatch;
  __uint128_t available = static_cast<__uint128_t>(expected.balance_subunits) + refill;
  if (available > capacity) available = capacity;

  StrictCommit wanted;
  try {
    wanted.request = request;
    wanted.commit_ns = proposed.commit_ns;
    wanted.before = expected;
    wanted.after.tenant_id = expected.tenant_id;
    wanted.after.version = request.version;
    wanted.after.last_refill_ns = proposed.commit_ns;
    if (available >= cost) {
      wanted.outcome = Outcome::Allow;
      wanted.after.balance_subunits = static_cast<std::uint64_t>(available - cost);
      wanted.retry_ns.reset();
    } else {
      wanted.outcome = Outcome::Limited;
      wanted.after.balance_subunits = static_cast<std::uint64_t>(available);
      const __uint128_t deficit = cost - available;
      if (deficit > max_wide - (rate - 1U)) return Error::ArithmeticMismatch;
      const __uint128_t delay = (deficit + rate - 1U) / rate;
      if (delay > std::numeric_limits<std::uint64_t>::max())
        return Error::ArithmeticMismatch;
      wanted.retry_ns = static_cast<std::uint64_t>(delay);
    }
  } catch (const std::bad_alloc&) {
    return Error::AllocationFailure;
  } catch (...) {
    return Error::InvalidRequest;
  }

  auto hash = StateHash(binding, wanted.after);
  if (const auto* error = std::get_if<Error>(&hash)) return *error;
  wanted.new_state_hash = std::get<Digest>(hash);
  if (!SameCommit(wanted, proposed)) return Error::ArithmeticMismatch;
  auto fingerprint = RequestFingerprint(wanted.request);
  if (std::holds_alternative<Error>(fingerprint)) return std::get<Error>(fingerprint);
  return wanted;
}

bool AckMatches(const DurableAck& ack, const StrictCommit& commit,
                const Digest& request_fingerprint, const Digest& payload_hash) noexcept {
  const auto& id = ack.identity();
  return id.binding == commit.request.binding && id.tenant_id == commit.request.tenant_id &&
      id.version == commit.request.version &&
      id.request_fingerprint == request_fingerprint &&
      id.payload_hash == payload_hash && ack.journal_index() != 0;
}

}  // namespace

WitnessStateMachine::~WitnessStateMachine() = default;

Result<std::unique_ptr<WitnessStateMachine>> WitnessStateMachine::Create(
    const GenesisSeed& seed, std::unique_ptr<JournalWriter> writer) noexcept {
  if (!writer || !seed.policy() || seed.policy()->mode() != policy::Mode::Strict)
    return Error::UnsupportedMode;
  if (!writer->pristine()) return Error::StateMismatch;
  if (!ValidBinding(seed.binding()) || writer->header().binding != seed.header().binding ||
      writer->header().genesis_ns != seed.header().genesis_ns ||
      writer->header().genesis_root != seed.header().genesis_root ||
      seed.header().binding != seed.binding()) return Error::WrongEpochOrPolicy;
  try {
    auto state = std::make_shared<detail::WitnessState>();
    state->policy = seed.policy();
    state->header = seed.header();
    state->writer = std::move(writer);
    state->pending_limit=std::min(kMaxPendingRecords,state->writer->limits().max_pending_records);
    state->byte_limit=state->writer->limits().max_journal_bytes;
    const auto& policies = state->policy->tenants();
    if (policies.empty() || policies.size() > policy::PolicyLoader::kMaxTenants)
      return Error::ResourceLimit;
    state->tenants.reserve(policies.size());
    for (const auto& tenant_policy : policies) {
      if (tenant_policy.capacity_units == 0 || tenant_policy.capacity_units > 1'000'000'000ULL ||
          tenant_policy.rate_units_per_second == 0 || tenant_policy.rate_units_per_second > 1'000'000'000ULL)
        return Error::InvalidRequest;
      detail::TenantState tenant;
      tenant.policy = &tenant_policy;
      tenant.image.tenant_id = tenant_policy.tenant_id;
      tenant.image.version = 0;
      const __uint128_t balance = static_cast<__uint128_t>(tenant_policy.capacity_units) * kScale;
      if (balance > std::numeric_limits<std::uint64_t>::max()) return Error::ArithmeticMismatch;
      tenant.image.balance_subunits = static_cast<std::uint64_t>(balance);
      tenant.image.last_refill_ns = seed.header().genesis_ns;
      auto hash = StateHash(seed.binding(), tenant.image);
      if (const auto* error = std::get_if<Error>(&hash)) return *error;
      tenant.state_hash = std::get<Digest>(hash);
      state->tenants.push_back(std::move(tenant));
    }
    std::sort(state->tenants.begin(), state->tenants.end(), [](const auto& a, const auto& b) {
      return a.policy->tenant_id < b.policy->tenant_id;
    });
    return std::unique_ptr<WitnessStateMachine>(new WitnessStateMachine(std::move(state)));
  } catch (const std::bad_alloc&) {
    return Error::AllocationFailure;
  } catch (...) {
    return Error::InvalidRequest;
  }
}

Result<Reservation> WitnessStateMachine::Validate(
    const StrictRequest& request, const BucketImage& supplied_image) noexcept {
  auto state = state_;
  if (!state) return Error::Draining;
  try {
    std::lock_guard lock(state->mutex);
    if (request.mode != policy::Mode::Strict) return Error::UnsupportedMode;
    if (request.binding != state->header.binding) return Error::WrongEpochOrPolicy;
    const std::size_t i = FindTenant(*state, request.tenant_id);
    if (i == state->tenants.size()) return Error::InvalidRequest;
    auto& tenant = state->tenants[i];
    if (supplied_image.tenant_id != request.tenant_id) return Error::StateMismatch;
    const auto* operation = tenant.policy->FindOperation(request.operation_id);
    if (!operation || operation->cost_units != request.cost_units || request.cost_units == 0 ||
        !ValidIdentifier(request.operation_id) || AllZero(request.attempt_id)) return Error::InvalidRequest;

    if (tenant.last_commit && request.version == tenant.last_commit->request.version &&
        request.binding == tenant.last_commit->request.binding &&
        request.mode == tenant.last_commit->request.mode && request.tenant_id == tenant.last_commit->request.tenant_id &&
        request.attempt_id == tenant.last_commit->request.attempt_id &&
        request.operation_id == tenant.last_commit->request.operation_id &&
        request.cost_units == tenant.last_commit->request.cost_units &&
        request.previous_state_hash == tenant.last_commit->request.previous_state_hash &&
        supplied_image == tenant.last_commit->before) {
      auto fp = RequestFingerprint(request);
      if (const auto* error = std::get_if<Error>(&fp)) return *error;
      auto proof = std::make_shared<detail::ReservationProof>();
      proof->owner = state;
      proof->tenant_index = i;
      proof->request = request;
      proof->fingerprint = std::get<Digest>(fp);
      proof->replay = true;
      return Reservation(std::move(proof));
    }

    if (tenant.pending_commit && request.version == tenant.pending_commit->request.version &&
        SameRequestForValidation(request, tenant.pending_commit->request) &&
        supplied_image == tenant.pending_commit->before) {
      auto fp = RequestFingerprint(request);
      if (const auto* error = std::get_if<Error>(&fp)) return *error;
      if (std::get<Digest>(fp) != tenant.pending_fingerprint) return Error::FingerprintConflict;
      auto proof = std::make_shared<detail::ReservationProof>();
      proof->owner = state;
      proof->tenant_index = i;
      proof->nonce = *tenant.pending_nonce;
      proof->request = request;
      proof->fingerprint = std::get<Digest>(fp);
      proof->replay = true;
      return Reservation(std::move(proof));
    }

    if (tenant.last_commit && SameTransaction(tenant.last_commit->request, request))
      return Error::FingerprintConflict;
    if (tenant.pending_commit && SameTransaction(tenant.pending_commit->request, request))
      return Error::FingerprintConflict;

    if (state->draining || state->writer->draining()) return Error::Draining;
    if (tenant.pending_nonce) {
      if(tenant.pending_proof&&SameRequestForValidation(tenant.pending_proof->request,request)&&
         supplied_image==tenant.image)return Reservation(tenant.pending_proof);
      return tenant.pending_proof&&SameTransaction(tenant.pending_proof->request,request)
          ?Error::FingerprintConflict:Error::Busy;
    }
    if (tenant.image.version == std::numeric_limits<std::uint64_t>::max()) return Error::VersionExhausted;

    if (request.version <= tenant.image.version) return Error::StaleVersion;
    if (tenant.image.version == std::numeric_limits<std::uint64_t>::max()) return Error::VersionExhausted;
    if (request.version != tenant.image.version + 1) return Error::SkippedVersion;
    if (supplied_image != tenant.image) {
      state->draining = true;
      return Error::StateMismatch;
    }
    auto hash = StateHash(state->header.binding, tenant.image);
    if (const auto* error = std::get_if<Error>(&hash)) {
      state->draining = true;
      return *error;
    }
    if (request.previous_state_hash != tenant.state_hash || std::get<Digest>(hash) != tenant.state_hash) {
      state->draining = true;
      return Error::StateMismatch;
    }
    if (state->pending_count >= state->pending_limit) return Error::ResourceLimit;
    if (state->nonce_exhausted) return Error::ResourceLimit;
    const auto maximum=MaxEncodedRecordBytes(request);
    const auto* bytes=std::get_if<std::size_t>(&maximum);
    if(!bytes)return std::get<Error>(maximum);
    if(state->committed_bytes>state->byte_limit||
       state->reserved_bytes>state->byte_limit-state->committed_bytes) {
      state->draining=true;return Error::StateMismatch;
    }
    if(*bytes>state->byte_limit-state->committed_bytes-state->reserved_bytes) {
      if(state->reserved_bytes==0)state->draining=true;
      return Error::ResourceLimit;
    }
    auto fp = RequestFingerprint(request);
    if (const auto* error = std::get_if<Error>(&fp)) return *error;
    auto proof = std::make_shared<detail::ReservationProof>();
    proof->owner = state;
    proof->tenant_index = i;
    proof->nonce = state->next_nonce;
    proof->request = request;
    proof->fingerprint = std::get<Digest>(fp);
    if (state->next_nonce == std::numeric_limits<std::uint64_t>::max()) state->nonce_exhausted = true;
    else ++state->next_nonce;
    tenant.pending_nonce = proof->nonce;
    tenant.pending_proof=proof;
    tenant.reserved_bytes=*bytes;
    state->reserved_bytes+=*bytes;
    tenant.append_in_flight = false;
    ++state->pending_count;
    return Reservation(std::move(proof));
  } catch (const std::bad_alloc&) {
    return Error::AllocationFailure;
  } catch (...) {
    return Error::InvalidRequest;
  }
}

Result<DurableAck> WitnessStateMachine::Commit(
    const Reservation& reservation, const StrictCommit& commit,
    platform::MonoNanos internal_deadline) noexcept {
  const auto proof = reservation.proof_;
  if (!proof) return Error::InvalidRequest;
  auto owner = proof->owner.lock();
  auto state = state_;
  if (!owner || owner != state) return Error::InvalidRequest;

  std::shared_ptr<const StrictCommit> retained;
  BucketImage next_image;
  Digest next_hash{};
  Digest pending_payload_hash{};
  std::size_t index = proof->tenant_index;
  {
    std::lock_guard lock(state->mutex);
    if (index >= state->tenants.size()) return Error::InvalidRequest;
    auto& tenant = state->tenants[index];
    if (proof->replay || !tenant.pending_nonce || *tenant.pending_nonce != proof->nonce) {
      if (tenant.last_commit && SameTransaction(tenant.last_commit->request, commit.request)) {
        if (!SameCommit(*tenant.last_commit, commit)) return Error::FingerprintConflict;
        auto fp = RequestFingerprint(commit.request);
        if (const auto* error = std::get_if<Error>(&fp)) return *error;
        if (std::get<Digest>(fp) != proof->fingerprint) return Error::FingerprintConflict;
        auto query = state->writer->QueryAck(commit);
        if (query.state == AckQueryState::Durable && query.ack)
          return std::move(*query.ack);
        return Error::NotFound;
      }
      if (tenant.pending_commit && SameTransaction(tenant.pending_commit->request, commit.request)) {
        if (!SameCommit(*tenant.pending_commit, commit)) return Error::FingerprintConflict;
        auto query = state->writer->QueryAck(commit);
        if (query.state == AckQueryState::Durable && query.ack)
          return std::move(*query.ack);
        return Error::DurabilityUncertain;
      }
      return Error::InvalidRequest;
    }
    auto current_fingerprint = RequestFingerprint(commit.request);
    if (std::holds_alternative<Error>(current_fingerprint)) {
      state->draining = true;
      return std::get<Error>(current_fingerprint);
    }
    if (!SameRequestForValidation(proof->request, commit.request) ||
        std::get<Digest>(current_fingerprint) != proof->fingerprint) {
      state->draining = true;
      return Error::FingerprintConflict;
    }
    if (state->draining || state->writer->draining()) {
      state->draining = true;
      return Error::Draining;
    }
    if (tenant.append_in_flight) return Error::Busy;
    if (!tenant.pending_nonce || *tenant.pending_nonce != proof->nonce) return Error::InvalidRequest;
    if (!tenant.last_commit && tenant.image.version != 0) {
      state->draining = true;
      return Error::StateMismatch;
    }
    tenant.append_in_flight = true;
    if (commit.before != tenant.image || commit.request.previous_state_hash != tenant.state_hash) {
      state->draining = true;
      return Error::StateMismatch;
    }
    auto recomputed = Recompute(*tenant.policy, state->header.binding, tenant.image, tenant.state_hash, commit);
    if (const auto* error = std::get_if<Error>(&recomputed)) {
      state->draining = true;
      return *error;
    }
    auto payload_hash = PayloadHash(commit);
    if (const auto* error = std::get_if<Error>(&payload_hash)) {
      state->draining = true;
      return *error;
    }
    auto fingerprint = RequestFingerprint(commit.request);
    if (const auto* error = std::get_if<Error>(&fingerprint)) {
      state->draining = true;
      return *error;
    }
    try {
      retained = std::make_shared<const StrictCommit>(commit);
      next_image = std::get<StrictCommit>(recomputed).after;
      next_hash = std::get<StrictCommit>(recomputed).new_state_hash;
    } catch (const std::bad_alloc&) {
      state->draining = true;
      return Error::AllocationFailure;
    } catch (...) {
      state->draining = true;
      return Error::InvalidRequest;
    }
    tenant.pending_commit = retained;
    tenant.pending_fingerprint = std::get<Digest>(fingerprint);
    tenant.pending_payload_hash = std::get<Digest>(payload_hash);
    pending_payload_hash = tenant.pending_payload_hash;
  }

  auto appended = state->writer->AppendAndFlush(*retained, internal_deadline);
  if (const auto* error = std::get_if<Error>(&appended)) {
    std::lock_guard lock(state->mutex);
    state->draining = true;
    return *error;
  }
  const DurableAck& ack = std::get<DurableAck>(appended);
  if (!AckMatches(ack, *retained, proof->fingerprint,
                  pending_payload_hash)) {
    std::lock_guard lock(state->mutex);
    state->draining = true;
    return Error::DurabilityUncertain;
  }

  {
    std::lock_guard lock(state->mutex);
    auto& tenant = state->tenants[index];
    if (!tenant.pending_nonce || *tenant.pending_nonce != proof->nonce || !tenant.append_in_flight) {
      state->draining = true;
      return Error::DurabilityUncertain;
    }
    using std::swap;
    swap(tenant.image, next_image);
    tenant.state_hash = next_hash;
    tenant.last_commit = retained;
    tenant.pending_commit.reset();
    tenant.pending_fingerprint = {};
    tenant.pending_payload_hash = {};
    tenant.pending_nonce.reset();
    if(tenant.reserved_bytes>state->reserved_bytes) {
      state->draining=true;return Error::DurabilityUncertain;
    }
    const auto bound=MaxEncodedRecordBytes(retained->request);
    const auto* maximum=std::get_if<std::size_t>(&bound);
    const auto actual=maximum ? *maximum-(retained->retry_ns?0U:8U) : 0U;
    if(!maximum||actual>tenant.reserved_bytes||actual>state->byte_limit||
       state->committed_bytes>state->byte_limit-actual) {
      state->draining=true;return Error::DurabilityUncertain;
    }
    state->reserved_bytes-=tenant.reserved_bytes;
    state->committed_bytes+=actual;
    tenant.reserved_bytes=0;
    tenant.pending_proof.reset();
    tenant.append_in_flight = false;
    if (state->pending_count > 0) --state->pending_count;
  }
  return std::get<DurableAck>(std::move(appended));
}

Check WitnessStateMachine::AbortBeforeCommit(const Reservation& reservation) noexcept {
  const auto proof = reservation.proof_;
  if (!proof || proof->replay) return Error::InvalidRequest;
  auto owner = proof->owner.lock();
  auto state = state_;
  if (!owner || owner != state) return Error::InvalidRequest;
  std::lock_guard lock(state->mutex);
  if (proof->tenant_index >= state->tenants.size()) return Error::InvalidRequest;
  auto& tenant = state->tenants[proof->tenant_index];
  if (!tenant.pending_nonce || *tenant.pending_nonce != proof->nonce) return Error::InvalidRequest;
  if (tenant.append_in_flight) return Error::DurabilityUncertain;
  if(tenant.reserved_bytes>state->reserved_bytes){state->draining=true;return Error::StateMismatch;}
  state->reserved_bytes-=tenant.reserved_bytes;
  tenant.reserved_bytes=0;
  tenant.pending_proof.reset();
  tenant.pending_nonce.reset();
  if (state->pending_count > 0) --state->pending_count;
  return std::monostate{};
}

AckQuery WitnessStateMachine::QueryAck(const StrictCommit& commit) const noexcept {
  auto state = state_;
  if (!state) return {AckQueryState::Unknown, std::nullopt};
  try {
    std::lock_guard lock(state->mutex);
    const auto i = FindTenant(*state, commit.request.tenant_id);
    if (i == state->tenants.size()) return {AckQueryState::NotFound, std::nullopt};
    const auto& tenant = state->tenants[i];
    if ((!tenant.last_commit || !SameCommit(*tenant.last_commit, commit)) &&
        (!tenant.pending_commit || !SameCommit(*tenant.pending_commit, commit)))
      return {AckQueryState::NotFound, std::nullopt};
    return state->writer->QueryAck(commit);
  } catch (...) {
    return {AckQueryState::Unknown, std::nullopt};
  }
}

Result<DurableAck> WitnessStateMachine::ResolveTimedOutCommit(const StrictCommit& commit) const noexcept {
  auto state=state_;
  if(!state)return Error::Draining;
  try{
    std::lock_guard lock(state->mutex);
    if(state->draining||state->writer->draining())return Error::Draining;
    if(commit.request.binding!=state->header.binding)return Error::WrongEpochOrPolicy;
    const auto index=FindTenant(*state,commit.request.tenant_id);
    if(index==state->tenants.size())return Error::NotFound;
    const auto& tenant=state->tenants[index];
    if(tenant.append_in_flight||tenant.pending_commit||tenant.pending_nonce||
       tenant.pending_proof||tenant.reserved_bytes!=0)return Error::Busy;
    if(!tenant.last_commit||!SameCommit(*tenant.last_commit,commit)||
       tenant.image!=commit.after||tenant.state_hash!=commit.new_state_hash)
      return Error::StateMismatch;
    const auto query=state->writer->QueryAck(commit);
    if(query.state!=AckQueryState::Durable||!query.ack)return Error::DurabilityUncertain;
    // Both latches are irreversible. Rechecking after the complete image and
    // ACK comparison excludes a writer failure during this proof interval.
    if(state->draining||state->writer->draining())return Error::Draining;
    return *query.ack;
  }catch(const std::bad_alloc&){return Error::AllocationFailure;}
  catch(...){return Error::DurabilityUncertain;}
}

Result<BucketImage> WitnessStateMachine::ExpectedImage(std::string_view tenant_id) const noexcept {
  auto state = state_;
  if (!state) return Error::Draining;
  try {
    std::lock_guard lock(state->mutex);
    const auto i = FindTenant(*state, tenant_id);
    if (i == state->tenants.size()) return Error::InvalidRequest;
    return state->tenants[i].image;
  } catch (const std::bad_alloc&) {
    return Error::AllocationFailure;
  } catch (...) {
    return Error::InvalidRequest;
  }
}

bool WitnessStateMachine::draining() const noexcept {
  auto state = state_;
  if (!state) return true;
  std::lock_guard lock(state->mutex);
  return state->draining || state->writer->draining();
}

std::optional<JournalDrainDiagnostic> WitnessStateMachine::journal_drain_diagnostic() const noexcept {
  return state_?state_->writer->drain_diagnostic():std::nullopt;
}

const JournalHeader& WitnessStateMachine::header() const noexcept {
  return state_->header;
}

}  // namespace rateguard::supervisor::witness_v1
