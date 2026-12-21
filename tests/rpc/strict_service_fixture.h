#pragma once

#include "admission/admission_service.h"
#include "admission/authority_client.h"
#include "admission/grpc_authority_client.h"
#include "authority/authority_service.h"
#include "events/event_recorder.h"
#include "policy/canonical_codec.h"
#include "policy/policy_loader.h"
#include "proto/rateguard/v1/admission.grpc.pb.h"
#include "proto/rateguard/v1/authority.grpc.pb.h"
#include "rpc/strict_rpc_common.h"
#include "rateguard/security/pinned_peer_rpc_client.h"
#include "rateguard/security/tls_certificate_verifier.h"
#include "supervisor/bootstrap_store.h"
#include "supervisor/epoch_gate.h"
#include "supervisor/journal_writer.h"
#include "supervisor/runtime_owner.h"
#include "supervisor/witness_state.h"
#include "ephemeral_pki.h"

#include <grpc/grpc_security.h>
#include <grpcpp/grpcpp.h>
#include <grpcpp/security/server_credentials.h>
#include <grpcpp/security/tls_certificate_provider.h>
#include <grpcpp/security/tls_credentials_options.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <limits>
#include <memory>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <span>
#include <thread>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace {
namespace sec = rateguard::security;
namespace pol = rateguard::policy;
namespace w = rateguard::supervisor::witness_v1;
namespace rg = rateguard::v1;
namespace contract = rateguard::v1::contract;
using grpc::experimental::IdentityKeyCertPair;
using grpc::experimental::StaticDataCertificateProvider;

int failures = 0;
#define CHECK(condition) do { if (!(condition)) { \
  std::cerr << __FILE__ << ':' << __LINE__ << " CHECK failed: " #condition "\n"; \
  ++failures; } } while (false)

template <std::size_t N>
inline std::array<std::uint8_t, N> Fill(std::uint8_t value) {
  std::array<std::uint8_t, N> result{};
  result.fill(value);
  return result;
}

inline std::string Hex(std::span<const std::uint8_t> bytes) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(bytes.size() * 2);
  for (const auto byte : bytes) {
    result.push_back(digits[byte >> 4]);
    result.push_back(digits[byte & 15]);
  }
  return result;
}

inline std::string ReadFile(const std::string& path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) return {};
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

inline pol::Digest32 RootDigest(std::string_view pem) {
  BIO* raw = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
  if (raw == nullptr) return {};
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(raw, BIO_free);
  X509* cert_raw = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
  if (cert_raw == nullptr) return {};
  std::unique_ptr<X509, decltype(&X509_free)> cert(cert_raw, X509_free);
  const int length = i2d_X509(cert.get(), nullptr);
  if (length <= 0 || length > 64 * 1024) return {};
  std::vector<std::uint8_t> der(static_cast<std::size_t>(length));
  auto* cursor = der.data();
  if (i2d_X509(cert.get(), &cursor) != length) return {};
  pol::Digest32 digest{};
  unsigned int written = 0;
  if (EVP_Digest(der.data(), der.size(), digest.data(), &written,
                 EVP_sha256(), nullptr) != 1 || written != digest.size()) return {};
  return digest;
}

class WallClock final : public sec::ITrustedWallClock {
 public:
  explicit WallClock(sec::WallTime value) : value_(value) {}
  sec::TrustedWallClockResult<sec::WallTime> Now() override {
    std::lock_guard lock(mutex_);
    if (!healthy_) return sec::TrustedWallClockFailure{
        sec::TrustedWallClockFailureReason::PlatformUnavailable};
    return value_;
  }
  bool Healthy() const override {
    std::lock_guard lock(mutex_);
    return healthy_;
  }
  void Set(sec::WallTime value) {
    std::lock_guard lock(mutex_);
    value_ = value;
  }
  void SetHealthy(bool value) {
    std::lock_guard lock(mutex_);
    healthy_ = value;
  }
 private:
  mutable std::mutex mutex_;
  sec::WallTime value_;
  bool healthy_{true};
};

class MonoClock final : public rateguard::platform::IClock {
 public:
  rateguard::platform::ClockResult<rateguard::platform::MonoNanos> Now() override {
    return rateguard::platform::MonoNanos{now.load(std::memory_order_acquire)};
  }
  rateguard::platform::ClockResult<rateguard::platform::ClockIdentity>
  Provenance() override { return identity; }
  bool Healthy() const override { return healthy.load(std::memory_order_acquire); }
  std::atomic<std::uint64_t> now{100};
  std::atomic_bool healthy{true};
  rateguard::platform::ClockIdentity identity{Fill<16>(1), 1, 2, 0, 0, 0, 0, 1};
};

class RunningController final : public rateguard::supervisor::IProcessController {
 public:
  std::variant<rateguard::supervisor::StopAck,
               rateguard::supervisor::ControllerError> RequestStop(
      const rateguard::supervisor::Participant&,
      const rateguard::supervisor::OperationId& operation) override {
    return rateguard::supervisor::StopAck{operation};
  }
  std::variant<rateguard::supervisor::ProcessObservation,
               rateguard::supervisor::ControllerError> Inspect(
      const rateguard::supervisor::Participant& participant) override {
    return rateguard::supervisor::ProcessObservation{
        participant, rateguard::supervisor::ProcessState::Running};
  }
};

// This test-only bridge terminates at the actual durable state machine and
// writer. It does not fabricate witness success or bypass state validation.
class DirectWitness final : public rateguard::authority::IStateWitness {
 public:
  explicit DirectWitness(w::WitnessStateMachine& state) : state_(state) {}
  rateguard::authority::WitnessResult<rateguard::authority::WitnessPermit> Validate(
      const w::StrictRequest& request, const w::BucketImage& image,
      rateguard::platform::MonoNanos deadline, const std::atomic_bool&) noexcept override {
    auto reservation = state_.Validate(request, image);
    const auto* value = std::get_if<w::Reservation>(&reservation);
    if (value == nullptr) return rateguard::authority::WitnessFailure{
        std::get<w::Error>(reservation), contract::Commitment::NotCommitted};
    auto fingerprint = w::RequestFingerprint(request);
    if (const auto* error = std::get_if<w::Error>(&fingerprint))
      return rateguard::authority::WitnessFailure{*error, contract::Commitment::NotCommitted};
    try {
      std::uint64_t token = 0;
      std::function<void()> callback;
      {
        std::lock_guard lock(mutex_);
        token = next_token_++;
        reservations_.emplace(token, *value);
        ++validate_calls_;
        last_validate_deadline_=deadline.value;
        callback = after_validate_;
      }
      if (callback) callback();
      return rateguard::authority::WitnessPermit{
          token, request, std::get<w::Digest>(fingerprint)};
    } catch (...) {
      return rateguard::authority::WitnessFailure{
          w::Error::AllocationFailure, contract::Commitment::NotCommitted};
    }
  }
  rateguard::authority::WitnessResult<rateguard::authority::WitnessReceipt> Commit(
      const rateguard::authority::WitnessPermit& permit,
      const w::StrictCommit& commit, rateguard::platform::MonoNanos deadline,
      const std::atomic_bool&) noexcept override {
    std::optional<w::Reservation> reservation;
    {
      std::lock_guard lock(mutex_);
      const auto found = reservations_.find(permit.token);
      if (found == reservations_.end()) return rateguard::authority::WitnessFailure{
          w::Error::InvalidRequest, contract::Commitment::NotCommitted};
      reservation = found->second;
    }
    auto result = state_.Commit(*reservation, commit, deadline);
    const auto* ack = std::get_if<w::DurableAck>(&result);
    if (ack == nullptr) return rateguard::authority::WitnessFailure{
        std::get<w::Error>(result), contract::Commitment::Possible};
    const auto& identity = ack->identity();
    std::function<void()> callback;
    {
      std::lock_guard lock(mutex_);
      reservations_.erase(permit.token);
      ++commit_calls_;
      callback = after_commit_;
    }
    if (callback) callback();
    return rateguard::authority::WitnessReceipt{
        identity.binding, identity.tenant_id, identity.version,
        identity.request_fingerprint, identity.payload_hash,
        ack->journal_index(), ack->record_hash()};
  }
  rateguard::authority::WitnessResult<rateguard::authority::WitnessQuery> QueryAck(
      const w::StrictCommit& commit, rateguard::platform::MonoNanos,
      const std::atomic_bool&) noexcept override {
    const auto result = state_.QueryAck(commit);
    rateguard::authority::WitnessQuery query;
    if (result.state == w::AckQueryState::Durable)
      query.state = rateguard::authority::WitnessQueryState::Durable;
    else if (result.state == w::AckQueryState::NotFound)
      query.state = rateguard::authority::WitnessQueryState::NotFound;
    else query.state = rateguard::authority::WitnessQueryState::Unknown;
    if (result.ack) {
      const auto& ack = *result.ack;
      const auto& identity = ack.identity();
      query.receipt.emplace(rateguard::authority::WitnessReceipt{
          identity.binding, identity.tenant_id, identity.version,
          identity.request_fingerprint, identity.payload_hash,
          ack.journal_index(), ack.record_hash()});
    }
    return query;
  }
  rateguard::authority::WitnessResult<std::monostate> Abort(
      const rateguard::authority::WitnessPermit& permit,
      rateguard::platform::MonoNanos, const std::atomic_bool&) noexcept override {
    std::optional<w::Reservation> reservation;
    {
      std::lock_guard lock(mutex_);
      const auto found = reservations_.find(permit.token);
      if (found == reservations_.end()) return std::monostate{};
      reservation = found->second;
    }
    const auto result = state_.AbortBeforeCommit(*reservation);
    if (std::holds_alternative<std::monostate>(result)) {
      std::lock_guard lock(mutex_);
      reservations_.erase(permit.token);
      ++abort_calls_;
      return std::monostate{};
    }
    return rateguard::authority::WitnessFailure{
        std::get<w::Error>(result), contract::Commitment::Possible};
  }
  void SetAfterValidate(std::function<void()> callback) {
    std::lock_guard lock(mutex_);
    after_validate_ = std::move(callback);
  }
  void SetAfterCommit(std::function<void()> callback) {
    std::lock_guard lock(mutex_);
    after_commit_ = std::move(callback);
  }
  [[nodiscard]] unsigned validate_calls() const {
    std::lock_guard lock(mutex_);
    return validate_calls_;
  }
  [[nodiscard]] std::uint64_t last_validate_deadline() const {
    std::lock_guard lock(mutex_);
    return last_validate_deadline_;
  }
  [[nodiscard]] unsigned commit_calls() const {
    std::lock_guard lock(mutex_);
    return commit_calls_;
  }
  [[nodiscard]] unsigned abort_calls() const {
    std::lock_guard lock(mutex_);
    return abort_calls_;
  }
 private:
  w::WitnessStateMachine& state_;
  mutable std::mutex mutex_;
  std::map<std::uint64_t, w::Reservation> reservations_;
  std::uint64_t next_token_{1};
  std::function<void()> after_validate_;
  std::function<void()> after_commit_;
  std::uint64_t last_validate_deadline_{};
  unsigned validate_calls_{0};
  unsigned commit_calls_{0};
  unsigned abort_calls_{0};
};

inline rateguard::supervisor::Participant ParticipantFor(
    rateguard::supervisor::ParticipantRole role, std::uint32_t slot,
    std::string name, const std::array<std::uint8_t, 16>& incarnation,
    std::uint64_t pid, const rateguard::platform::ClockIdentity& clock) {
  return {role, slot, std::move(name), incarnation,
      {std::string(64, static_cast<char>('a' + (pid % 6))), pid, pid + 1000}, clock};
}

inline std::shared_ptr<grpc::experimental::CertificateProviderInterface> Provider(
    const std::string& root, const sec::test::EphemeralIdentity& identity) {
  std::vector<IdentityKeyCertPair> pairs{{identity.private_key_pem,
                                           identity.certificate_pem}};
  return std::make_shared<StaticDataCertificateProvider>(root, pairs);
}

inline std::shared_ptr<grpc::ServerCredentials> ServerCredentials(
    const std::string& root,
    const sec::test::EphemeralIdentity& identity,
    std::shared_ptr<const sec::PeerRegistry> peer_registry) {
  grpc::experimental::TlsServerCredentialsOptions options(Provider(root, identity));
  options.watch_root_certs();
  options.watch_identity_key_cert_pairs();
  options.set_cert_request_type(
      GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_AND_VERIFY);
  options.set_certificate_verifier(
      grpc::experimental::ExternalCertificateVerifier::Create<sec::PinnedPeerVerifier>(
          std::move(peer_registry)));
  return grpc::experimental::TlsServerCredentials(options);
}

struct RpcFixture final {
  std::string parent;
  std::string runtime_path;
  sec::test::EphemeralPki pki;
  std::shared_ptr<const pol::PolicySnapshot> policy;
  std::shared_ptr<const sec::CertificateRegistry> registry;
  std::vector<const sec::test::EphemeralIdentity*> identities;
  const sec::test::EphemeralIdentity* adapter{};
  const sec::test::EphemeralIdentity* replica{};
  const sec::test::EphemeralIdentity* authority{};
  pol::Digest32 digest{};
  sec::WallTime wall_now{};
  WallClock wall_clock;
  MonoClock mono_clock;
  rateguard::platform::ClockIdentity clock_identity;
  RunningController process_controller;
  std::unique_ptr<rateguard::supervisor::RuntimeOwner> runtime_owner;
  std::unique_ptr<rateguard::supervisor::BootstrapStore> bootstrap_store;
  std::optional<w::GenesisSeed> seed;
  std::unique_ptr<w::WitnessStateMachine> witness_state;
  std::unique_ptr<DirectWitness> witness_port;
  std::unique_ptr<rateguard::events::EventRecorder> recorder;
  std::optional<rateguard::events::EventRecorder::ProducerHandle> authority_producer;
  std::optional<rateguard::events::EventRecorder::ProducerHandle> replica_producer;
  std::optional<rateguard::events::EventRecorder::ProducerHandle> adapter_producer;
  std::optional<rateguard::events::EventRecorder::ProducerHandle> backend_producer;
  bool adapter_backend_events{false};
  std::uint64_t adapter_capacity{64};
  std::shared_ptr<rateguard::supervisor::EpochGate> gate;
  std::unique_ptr<rateguard::authority::AuthorityEngine> engine;
  rateguard::supervisor::OperationId drain_id{Fill<16>(0x55)};

  explicit RpcFixture(const std::string& policy_path,
                      bool include_adapter_backend = false,
                      std::uint64_t adapter_event_capacity = 64)
      : wall_now(CurrentWallTime()), wall_clock(wall_now),
        clock_identity(mono_clock.identity),
        adapter_backend_events(include_adapter_backend),
        adapter_capacity(adapter_event_capacity) {
    std::array<char, 64> temp{};
    constexpr std::string_view pattern = "/tmp/rg009-rpc-XXXXXX";
    std::copy(pattern.begin(), pattern.end(), temp.begin());
    const auto* created = ::mkdtemp(temp.data());
    CHECK(created != nullptr);
    if (created == nullptr) return;
    parent = created;
    runtime_path = parent + "/runtime";

    auto document = nlohmann::json::parse(ReadFile(policy_path));
    document["trust_root_sha256"] = Hex(RootDigest(pki.root_certificate_pem()));
    document["mode"] = "strict";
    for (auto& tenant : document["tenants"]) {
      tenant.erase("credit_batch_units");
      if (tenant["tenant_id"] == "zeta") tenant["capacity_units"] = "6";
    }
    // The internal replica is permitted to process this same configured pair.
    for (auto& principal : document["principals"]) {
      if (principal["role"] == "replica" && principal["slot_id"] == 7) {
        principal["permissions"].push_back(
            {{"tenant_id", "zeta"}, {"operation_id", "list"}});
      }
    }
    auto loaded = pol::PolicyLoader::Load(document.dump());
    const auto* policy_value = std::get_if<std::shared_ptr<const pol::PolicySnapshot>>(&loaded);
    CHECK(policy_value != nullptr);
    if (policy_value == nullptr) return;
    policy = *policy_value;
    const auto digest_result = pol::CanonicalPolicyCodec::Digest(*policy);
    const auto* digest_value = std::get_if<pol::Digest32>(&digest_result);
    CHECK(digest_value != nullptr);
    if (digest_value == nullptr) return;
    digest = *digest_value;

    std::vector<std::string_view> leaf_pems;
    identities.reserve(policy->principals().size());
    leaf_pems.reserve(policy->principals().size());
    for (const auto& principal : policy->principals()) {
      sec::PeerRole role = sec::PeerRole::kAdapter;
      if (principal.role == pol::PrincipalRole::Replica) role = sec::PeerRole::kReplica;
      if (principal.role == pol::PrincipalRole::Authority) role = sec::PeerRole::kAuthority;
      const auto& identity = pki.IssueWithValidity(role, principal.uri, -60, 48 * 60 * 60);
      identities.push_back(&identity);
      leaf_pems.push_back(identity.certificate_pem);
      if (principal.role == pol::PrincipalRole::Adapter && adapter == nullptr)
        adapter = &identity;
      if (principal.role == pol::PrincipalRole::Replica && principal.slot_id == 7U)
        replica = &identity;
      if (principal.role == pol::PrincipalRole::Authority && authority == nullptr)
        authority = &identity;
    }
    CHECK(adapter != nullptr && replica != nullptr && authority != nullptr);
    if (adapter == nullptr || replica == nullptr || authority == nullptr) return;
    auto registry_result = sec::CertificateRegistryLoader::Load(
        policy, pki.root_certificate_pem(), leaf_pems, wall_clock);
    const auto* registry_value = std::get_if<std::shared_ptr<const sec::CertificateRegistry>>(
        &registry_result);
    CHECK(registry_value != nullptr);
    if (registry_value == nullptr) return;
    registry = *registry_value;

    BuildDurableEngine();
  }

  static sec::WallTime CurrentWallTime() {
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return {now, 0};
  }

  const pol::ReplicaSlot& Slot7() const {
    const auto found = std::find_if(policy->replica_slots().begin(),
        policy->replica_slots().end(), [](const pol::ReplicaSlot& slot) {
          return slot.slot_id == 7U;
        });
    if (found == policy->replica_slots().end()) std::abort();
    return *found;
  }

  void BuildDurableEngine() {
    rateguard::supervisor::EpochCandidate candidate;
    candidate.epoch_id = policy->epoch_id();
    candidate.authority_incarnation = policy->authority_incarnation();
    candidate.policy_digest = digest;
    candidate.clock_identity = clock_identity;
    const auto slot_it = std::find_if(policy->replica_slots().begin(),
        policy->replica_slots().end(), [](const pol::ReplicaSlot& slot) {
          return slot.slot_id == 7U;
        });
    CHECK(slot_it != policy->replica_slots().end());
    if (slot_it == policy->replica_slots().end()) return;
    const auto& replica_slot = *slot_it;
    auto authority_participant = ParticipantFor(
        rateguard::supervisor::ParticipantRole::Authority, 0, "authority",
        policy->authority_incarnation(), 101, clock_identity);
    auto replica_participant = ParticipantFor(
        rateguard::supervisor::ParticipantRole::Replica, 7, "replica-7",
        replica_slot.incarnation_id, 102, clock_identity);
    auto adapter_participant = ParticipantFor(
        rateguard::supervisor::ParticipantRole::Adapter, 0, "adapter-1",
        Fill<16>(0x61), 103, clock_identity);
    auto witness_participant = ParticipantFor(
        rateguard::supervisor::ParticipantRole::Witness, 0, "witness",
        Fill<16>(0x62), 104, clock_identity);
    candidate.participants = {authority_participant, replica_participant,
                              adapter_participant, witness_participant};
    auto gate_result = rateguard::supervisor::EpochGate::Create(candidate, process_controller);
    CHECK(std::holds_alternative<std::shared_ptr<rateguard::supervisor::EpochGate>>(gate_result));
    if (!std::holds_alternative<std::shared_ptr<rateguard::supervisor::EpochGate>>(gate_result)) return;
    gate = std::get<std::shared_ptr<rateguard::supervisor::EpochGate>>(std::move(gate_result));
    CHECK(std::holds_alternative<std::monostate>(gate->Activate()));

    auto owner_result = rateguard::supervisor::RuntimeOwner::CreateNew(
        runtime_path, Fill<16>(1));
    CHECK(std::holds_alternative<std::unique_ptr<rateguard::supervisor::RuntimeOwner>>(
        owner_result));
    if (!std::holds_alternative<std::unique_ptr<rateguard::supervisor::RuntimeOwner>>(
            owner_result)) return;
    runtime_owner = std::move(std::get<
        std::unique_ptr<rateguard::supervisor::RuntimeOwner>>(owner_result));
    auto genesis_result = w::GenesisSeed::Create(policy, Fill<16>(1), mono_clock);
    CHECK(std::holds_alternative<w::GenesisSeed>(genesis_result));
    if (!std::holds_alternative<w::GenesisSeed>(genesis_result)) return;
    seed.emplace(std::move(std::get<w::GenesisSeed>(genesis_result)));
    auto claim = runtime_owner->ClaimInitialEpoch(seed->binding().epoch_id);
    CHECK(std::holds_alternative<rateguard::supervisor::InitialEpochClaim>(claim));
    if (!std::holds_alternative<rateguard::supervisor::InitialEpochClaim>(claim)) return;
    rateguard::supervisor::BootstrapPlan plan;
    plan.domain_id = seed->binding().domain_id;
    plan.epoch_id = seed->binding().epoch_id;
    plan.authority_incarnation = seed->binding().authority_incarnation;
    plan.policy_digest = seed->binding().policy_digest;
    plan.expected_clock_identity = clock_identity;
    plan.participants = {
      {rateguard::supervisor::ParticipantRole::Authority, 0, "authority",
       policy->authority_incarnation(), std::string(64, 'a')},
      {rateguard::supervisor::ParticipantRole::Replica, 7, "replica-7",
       replica_slot.incarnation_id, std::string(64, 'b')},
      {rateguard::supervisor::ParticipantRole::Adapter, 0, "adapter-1",
       Fill<16>(0x61), std::string(64, 'c')},
      {rateguard::supervisor::ParticipantRole::Witness, 0, "witness",
       Fill<16>(0x62), std::string(64, 'd')},
    };
    auto bootstrap_result = rateguard::supervisor::BootstrapStore::CreateNew(
        std::move(std::get<rateguard::supervisor::InitialEpochClaim>(claim)), plan);
    CHECK(bootstrap_result.ok());
    if (!bootstrap_result.ok()) return;
    bootstrap_store = std::move(bootstrap_result.store);
    auto writer_result = w::JournalWriter::CreateNew(*runtime_owner, *seed, mono_clock);
    CHECK(std::holds_alternative<std::unique_ptr<w::JournalWriter>>(writer_result));
    if (!std::holds_alternative<std::unique_ptr<w::JournalWriter>>(writer_result)) return;
    auto state_result = w::WitnessStateMachine::Create(
        *seed, std::move(std::get<std::unique_ptr<w::JournalWriter>>(writer_result)));
    CHECK(std::holds_alternative<std::unique_ptr<w::WitnessStateMachine>>(state_result));
    if (!std::holds_alternative<std::unique_ptr<w::WitnessStateMachine>>(state_result)) return;
    witness_state = std::move(std::get<std::unique_ptr<w::WitnessStateMachine>>(state_result));
    witness_port = std::make_unique<DirectWitness>(*witness_state);

    rateguard::events::RunPlan event_plan;
    event_plan.epoch_id = policy->epoch_id();
    event_plan.policy_digest = digest;
    event_plan.producers = {
      {rateguard::events::ProducerOwner::Authority, 0, 64},
      {rateguard::events::ProducerOwner::Replica, 7, 64},
    };
    if (adapter_backend_events) {
      event_plan.producers.push_back(
          {rateguard::events::ProducerOwner::Adapter, 0, adapter_capacity});
      event_plan.producers.push_back(
          {rateguard::events::ProducerOwner::Backend, 0, 64});
    }
    auto recorder_result = rateguard::events::EventRecorder::Create(std::move(event_plan));
    CHECK(std::holds_alternative<rateguard::events::EventRecorder>(recorder_result));
    if (!std::holds_alternative<rateguard::events::EventRecorder>(recorder_result)) return;
    recorder = std::make_unique<rateguard::events::EventRecorder>(
        std::move(std::get<rateguard::events::EventRecorder>(recorder_result)));
    auto authority_producer_result = recorder->AttachProducer(
        rateguard::events::ProducerOwner::Authority, 0);
    auto replica_producer_result = recorder->AttachProducer(
        rateguard::events::ProducerOwner::Replica, 7);
    CHECK(std::holds_alternative<rateguard::events::EventRecorder::ProducerHandle>(
        authority_producer_result));
    CHECK(std::holds_alternative<rateguard::events::EventRecorder::ProducerHandle>(
        replica_producer_result));
    if (!std::holds_alternative<rateguard::events::EventRecorder::ProducerHandle>(
            authority_producer_result) ||
        !std::holds_alternative<rateguard::events::EventRecorder::ProducerHandle>(
            replica_producer_result)) return;
    authority_producer.emplace(std::get<rateguard::events::EventRecorder::ProducerHandle>(
        std::move(authority_producer_result)));
    replica_producer.emplace(std::get<rateguard::events::EventRecorder::ProducerHandle>(
        std::move(replica_producer_result)));
    if (adapter_backend_events) {
      auto adapter_result = recorder->AttachProducer(
          rateguard::events::ProducerOwner::Adapter, 0);
      auto backend_result = recorder->AttachProducer(
          rateguard::events::ProducerOwner::Backend, 0);
      CHECK(std::holds_alternative<rateguard::events::EventRecorder::ProducerHandle>(adapter_result));
      CHECK(std::holds_alternative<rateguard::events::EventRecorder::ProducerHandle>(backend_result));
      if (!std::holds_alternative<rateguard::events::EventRecorder::ProducerHandle>(adapter_result) ||
          !std::holds_alternative<rateguard::events::EventRecorder::ProducerHandle>(backend_result)) return;
      adapter_producer.emplace(std::get<rateguard::events::EventRecorder::ProducerHandle>(std::move(adapter_result)));
      backend_producer.emplace(std::get<rateguard::events::EventRecorder::ProducerHandle>(std::move(backend_result)));
    }
    auto engine_result = rateguard::authority::AuthorityEngine::Create(
        policy, seed->header(), clock_identity, mono_clock, *witness_port,
        *gate, drain_id, std::move(*authority_producer));
    CHECK(std::holds_alternative<std::unique_ptr<rateguard::authority::AuthorityEngine>>(
        engine_result));
    if (!std::holds_alternative<std::unique_ptr<rateguard::authority::AuthorityEngine>>(
            engine_result)) return;
    engine = std::move(std::get<std::unique_ptr<rateguard::authority::AuthorityEngine>>(
        engine_result));
  }

  ~RpcFixture() {
    engine.reset();
    witness_port.reset();
    witness_state.reset();
    bootstrap_store.reset();
    runtime_owner.reset();
    recorder.reset();
    if (!parent.empty()) std::filesystem::remove_all(parent);
  }
};

struct AuthorityNode final {
  std::unique_ptr<rateguard::authority::AuthorityService> service;
  std::unique_ptr<grpc::Server> server;
  int port{0};

  explicit AuthorityNode(RpcFixture& fixture) {
    auto created = rateguard::authority::AuthorityService::Create(
        fixture.registry, fixture.wall_clock, fixture.mono_clock, *fixture.engine);
    const auto* service_value = std::get_if<
        std::unique_ptr<rateguard::authority::AuthorityService>>(&created);
    CHECK(service_value != nullptr);
    if (service_value == nullptr) return;
    service = std::move(std::get<
        std::unique_ptr<rateguard::authority::AuthorityService>>(created));
    grpc::ServerBuilder builder;
    rateguard::rpc::ConfigureStrictRpcServerLimits(builder);
    builder.AddListeningPort("127.0.0.1:0",
        ServerCredentials(fixture.pki.root_certificate_pem(), *fixture.authority,
                          fixture.registry->peer_pins()), &port);
    builder.RegisterService(service.get());
    server = builder.BuildAndStart();
    CHECK(server != nullptr && port > 0);
  }

  void Stop() {
    if (server) {
      server->Shutdown();
      server->Wait();
      server.reset();
    }
  }

  ~AuthorityNode() { Stop(); }
};

struct AdmissionNode final {
  std::optional<rateguard::admission::GrpcAuthorityClient> authority_client;
  std::unique_ptr<rateguard::admission::AdmissionService> service;
  std::unique_ptr<grpc::Server> server;
  int port{0};

  AdmissionNode(RpcFixture& fixture, const AuthorityNode& authority_server)
      : AdmissionNode(fixture,authority_server.port) {}

  AdmissionNode(RpcFixture& fixture,int authority_port) {
    sec::PinnedPeerClientConfig authority_config{
        sec::ClientCallPurpose::ReplicaToAuthority,
        "127.0.0.1:" + std::to_string(authority_port),
        fixture.replica->registered.uri, fixture.authority->registered.uri,
        fixture.pki.root_certificate_pem(), fixture.replica->certificate_pem,
        fixture.replica->private_key_pem};
    auto client_result = rateguard::admission::GrpcAuthorityClient::Create(
        std::move(authority_config), fixture.registry, fixture.wall_clock,
        fixture.mono_clock, 7,
        fixture.Slot7().incarnation_id);
    const auto* client_value = std::get_if<
        rateguard::admission::GrpcAuthorityClient>(&client_result);
    CHECK(client_value != nullptr);
    if (client_value == nullptr) return;
    authority_client.emplace(std::move(std::get<
        rateguard::admission::GrpcAuthorityClient>(client_result)));
    const auto connected = authority_client->PrepareConnection(
        std::chrono::system_clock::now() + std::chrono::seconds(5));
    CHECK(std::holds_alternative<sec::ClientCallGuardPassed>(connected));
    auto service_result = rateguard::admission::AdmissionService::Create(
        fixture.registry, fixture.wall_clock, *authority_client,
        fixture.mono_clock, *fixture.gate, std::move(*fixture.replica_producer));
    const auto* service_value = std::get_if<
        std::unique_ptr<rateguard::admission::AdmissionService>>(&service_result);
    CHECK(service_value != nullptr);
    if (service_value == nullptr) return;
    service = std::move(std::get<
        std::unique_ptr<rateguard::admission::AdmissionService>>(service_result));
    grpc::ServerBuilder builder;
    rateguard::rpc::ConfigureStrictRpcServerLimits(builder);
    builder.AddListeningPort("127.0.0.1:0",
        ServerCredentials(fixture.pki.root_certificate_pem(), *fixture.replica,
                          fixture.registry->peer_pins()), &port);
    builder.RegisterService(service.get());
    server = builder.BuildAndStart();
    CHECK(server != nullptr && port > 0);
  }

  void Stop() {
    if (server) {
      server->Shutdown();
      server->Wait();
      server.reset();
    }
  }
  ~AdmissionNode() { Stop(); }
};


}  // namespace
