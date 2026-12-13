#pragma once

#include "supervisor/witness_protocol.h"
#include "rateguard/v1/error_contract.h"
#include <atomic>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>

namespace rateguard::authority {
namespace witness = supervisor::witness_v1;
// Diagnostic-only local IPC context. It is not serialized on the witness wire
// and does not alter commitment, retry, admission or failure behavior.
enum class WitnessFailureStage : std::uint8_t {
  Unspecified, Preflight, Connect, PeerCredentials, BeforeSendIdentity,
  BeforeSendDeadline, Send, WaitResponse, Receive, DecodeResponse,
  AfterResponseIdentity, AfterResponseDeadline, RemoteRejected,
};
struct WitnessFailure final {
  witness::Error code{witness::Error::IoFailure};
  v1::contract::Commitment commitment{v1::contract::Commitment::NotCommitted};
  WitnessFailureStage stage{WitnessFailureStage::Unspecified};
  // Local elapsed-time diagnostics, rounded up in 250us buckets and saturated
  // at 127 (31.75ms). These fields are never encoded on the witness wire.
  std::uint8_t before_send_250us{};
  std::uint8_t response_250us{};
  std::uint8_t after_response_250us{};
};
template<class T> using WitnessResult = std::variant<T,WitnessFailure>;
struct WitnessPermit final {
  std::uint64_t token{};
  witness::StrictRequest request;
  witness::Digest fingerprint{};
};
struct WitnessReceipt final {
  witness::EpochBinding binding;
  std::string tenant_id;
  std::uint64_t version{};
  witness::Digest fingerprint{};
  witness::Digest payload_hash{};
  std::uint64_t journal_index{};
  witness::Digest record_hash{};
};
enum class WitnessQueryState : std::uint8_t { Durable, NotFound, Unknown };
struct WitnessQuery final {
  WitnessQueryState state{WitnessQueryState::Unknown};
  std::optional<WitnessReceipt> receipt;
};
// Internal authenticated authority -> supervisor port. No admission outcome.
// Implementations must preserve exact transaction/payload on retry; no fake
// success implementation is supplied by the product.
class IStateWitness {
 public:
  virtual ~IStateWitness()=default;
  [[nodiscard]] virtual WitnessResult<WitnessPermit> Validate(
      const witness::StrictRequest&,const witness::BucketImage&,
      platform::MonoNanos,const std::atomic_bool&) noexcept=0;
  [[nodiscard]] virtual WitnessResult<WitnessReceipt> Commit(
      const WitnessPermit&,const witness::StrictCommit&,
      platform::MonoNanos,const std::atomic_bool&) noexcept=0;
  [[nodiscard]] virtual WitnessResult<WitnessQuery> QueryAck(
      const witness::StrictCommit&,platform::MonoNanos,
      const std::atomic_bool&) noexcept=0;
  [[nodiscard]] virtual WitnessResult<std::monostate> Abort(
      const WitnessPermit&,platform::MonoNanos,const std::atomic_bool&) noexcept=0;
};
} // namespace rateguard::authority

