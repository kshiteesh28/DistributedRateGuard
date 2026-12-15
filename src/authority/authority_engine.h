#pragma once

#include "authority/witness_port.h"
#include "authority/bucket_math.h"
#include "events/event_recorder.h"
#include "policy/policy_snapshot.h"
#include "platform/clock.h"
#include "supervisor/epoch_gate.h"
#include "supervisor/witness_protocol.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

namespace rateguard::authority {

using ServiceError = rateguard::v1::contract::ServiceError;

// Trusted internal selectors supplied by the future authenticated facade; that
// facade must bind tenant/operation to identity. Cost, mode, and time are never
// accepted from an untrusted caller.
struct TrustedRequest final {
  std::string tenant_id;
  std::string operation_id;
  supervisor::witness_v1::Id16 attempt_id{};
};

struct StrictDecision final {
  DecisionOutcome outcome{DecisionOutcome::Unspecified};
  std::optional<std::uint64_t> retry_delay_ns;
  std::uint64_t version{};
  std::uint64_t commit_ns{};
  std::uint64_t cost_units{};
};

using AuthorityResult = std::variant<StrictDecision, ServiceError>;
using ReconcileResult = std::variant<WitnessQuery, ServiceError>;

// A synchronous last-moment fence for the RPC facade. Internal callers may
// omit it; an external authenticated RPC must recheck cancellation and the
// current certificate/policy authorization after witness Validate and at the
// precommit boundary and after known durable completion. It performs no quota
// mutation. A postcommit caller expiry cannot authorize a result or undo debit.
class ICommitEligibility {
 public:
  virtual ~ICommitEligibility() = default;
  [[nodiscard]] virtual std::optional<ServiceError> Check() noexcept = 0;
};

enum class EventSealResult : std::uint8_t {
  Complete,
  ActiveEpoch,
  Busy,
  UnresolvedCommit,
  RecorderFailure,
  AlreadyFinalized,
};
enum class AuthorityDrainReason : std::uint8_t {
  None, EventPublicationFailure, VersionExhausted, EventReservationFailure,
  RequestFingerprintFailure, ValidateUnresolved, ValidateRejected, PermitMismatch,
  EligibilityAbortFailure, AllocationAbortFailure, StateImageMismatch,
  BucketMathIntegrityFailure, StateHashFailure, PayloadHashFailure,
  FingerprintFailure, PermitFingerprintMismatch, PrecommitAbortFailure,
  CommitNotApplied, WitnessCommitFailure, ReceiptMismatch, AfterAckEventFailure,
  AfterAckCancelled, AfterAckClockFailure, AfterAckDeadline, AfterAckGateClosed,
  ReconcileReceiptMissing, ReconcileReceiptMismatch, ReconcileUnexpectedReceipt,
  Unclassified, StateUnavailable, AfterAckEligibilityFailure, TimeoutResolutionFailure,
};
struct AuthorityDrainStatus final {
  AuthorityDrainReason reason{AuthorityDrainReason::None};
  std::optional<WitnessFailure> witness_failure;
};
[[nodiscard]] const char* AuthorityDrainReasonName(AuthorityDrainReason) noexcept;

namespace detail { struct AuthorityEngineState; }

class AuthorityEngine final {
 public:
  AuthorityEngine(const AuthorityEngine&) = delete;
  AuthorityEngine& operator=(const AuthorityEngine&) = delete;
  ~AuthorityEngine();

  // The header and expected clock identity are supervisor-provisioned values.
  // Creation verifies the policy digest and persisted genesis root without
  // sampling a replacement genesis time or activating the gate. The clock,
  // witness port, and gate are borrowed and must outlive this engine.
  [[nodiscard]] static std::variant<std::unique_ptr<AuthorityEngine>, ServiceError> Create(
      std::shared_ptr<const policy::PolicySnapshot> policy,
      const supervisor::witness_v1::JournalHeader& journal_header,
      const platform::ClockIdentity& expected_clock,
      platform::IClock& clock,
      IStateWitness& witness,
      supervisor::EpochGate& gate,
      const supervisor::OperationId& supervisor_drain_operation_id,
      events::EventRecorder::ProducerHandle&& event_producer) noexcept;

  // Performs one strict decision. A successful ALLOW/LIMITED is returned only
  // after a matching witness receipt and a post-ack deadline/clock check.
  [[nodiscard]] AuthorityResult CheckTrusted(
      const TrustedRequest& request, platform::MonoNanos absolute_deadline,
      const std::atomic_bool& cancelled,
      ICommitEligibility* eligibility = nullptr) noexcept;

  // Reconciles only the exact retained uncertain commit for this tenant.
  // It never makes the engine serving again and never returns ALLOW.
  [[nodiscard]] ReconcileResult Reconcile(
      std::string_view tenant_id, platform::MonoNanos absolute_deadline,
      const std::atomic_bool& cancelled) noexcept;

  // Called by the supervisor only after the epoch gate has left Active.
  // A clean idle engine seals a complete producer; uncertainty seals it
  // incomplete. Once finalization starts, no new checks may enter.
  [[nodiscard]] EventSealResult SealEvents() noexcept;

  [[nodiscard]] bool draining() const noexcept;
  // Coherent finite first-cause diagnostics only: no tenant/attempt/certificate
  // data, no unlocked state traversal, and no ability to resume this engine.
  [[nodiscard]] AuthorityDrainStatus drain_status() const noexcept;

  // Read-only composition check for the RPC facade. It binds the engine's
  // already verified strict journal header to the exact immutable registry.
  [[nodiscard]] bool MatchesBinding(const policy::Id16& epoch_id,
                                    const policy::Id16& authority_incarnation,
                                    const policy::Digest32& policy_digest) const noexcept;

 private:
  explicit AuthorityEngine(std::shared_ptr<detail::AuthorityEngineState> state) noexcept
      : state_(std::move(state)) {}
  std::shared_ptr<detail::AuthorityEngineState> state_;
};

}  // namespace rateguard::authority

