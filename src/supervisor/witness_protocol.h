#pragma once

#include "platform/clock.h"
#include "policy/policy_snapshot.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace rateguard::supervisor::witness_v1 {
using Id16 = policy::Id16;
using Digest = policy::Digest32;
inline constexpr std::uint64_t kScale = 1'000'000'000ULL;
inline constexpr std::size_t kMaxRecordBytes = 16U * 1024U;
inline constexpr std::uint64_t kMaxJournalBytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;
inline constexpr std::size_t kMaxPendingRecords = 1024;
inline constexpr std::size_t kFileHeaderBytes = 178;
inline constexpr std::uint64_t kCompletionNanos = 20'000'000ULL;
inline constexpr char kJournalFileName[] = "witness-journal.v1";

enum class Error : std::uint8_t {
  InvalidRequest, WrongEpochOrPolicy, UnsupportedMode, ResourceLimit,
  StateMismatch, ArithmeticMismatch, StaleVersion, SkippedVersion,
  FingerprintConflict, Busy, VersionExhausted, ClockUnavailable,
  AllocationFailure, EncodingFailure, CryptoFailure, AlreadyExists,
  InvalidDirectory, OwnershipFailure, IoFailure, DurabilityUncertain,
  TimedOut, Draining, NotFound, InvalidRecord, InvalidHeader, ChainMismatch
};
template<class T> using Result = std::variant<T, Error>;
using Check = Result<std::monostate>;

struct EpochBinding final {
  Id16 domain_id{};
  Id16 epoch_id{};
  Id16 authority_incarnation{};
  Digest policy_digest{};
  friend bool operator==(const EpochBinding&, const EpochBinding&) = default;
};
struct BucketImage final {
  std::string tenant_id;
  std::uint64_t version{};
  std::uint64_t balance_subunits{};
  std::uint64_t last_refill_ns{};
  friend bool operator==(const BucketImage&, const BucketImage&) = default;
};
struct StrictRequest final {
  EpochBinding binding;
  policy::Mode mode{policy::Mode::Strict};
  std::string tenant_id;
  std::uint64_t version{};
  Id16 attempt_id{};
  std::string operation_id;
  std::uint64_t cost_units{};
  Digest previous_state_hash{};
};
enum class Outcome : std::uint32_t { Allow=1, Limited=2 };
struct StrictCommit final {
  StrictRequest request;
  std::uint64_t commit_ns{};
  BucketImage before;
  BucketImage after;
  Outcome outcome{};
  std::optional<std::uint64_t> retry_ns;
  Digest new_state_hash{};
};
struct JournalHeader final {
  EpochBinding binding;
  std::uint64_t genesis_ns{};
  Digest genesis_root{};
};
struct EncodedRecord final {
  std::vector<std::uint8_t> bytes;
  std::uint64_t index{};
  Digest record_hash{};
  Digest payload_hash{};
};
struct DecodedRecord final {
  StrictCommit commit;
  std::uint64_t index{};
  Digest previous_hash{};
  Digest record_hash{};
  Digest payload_hash{};
};

// A validated pre-serving sample; not an activation or recovery capability.
class GenesisSeed final {
 public:
  [[nodiscard]] static Result<GenesisSeed> Create(
      std::shared_ptr<const policy::PolicySnapshot>, const Id16& domain,
      platform::IClock&) noexcept;
  [[nodiscard]] const EpochBinding& binding() const noexcept { return header_.binding; }
  [[nodiscard]] const JournalHeader& header() const noexcept { return header_; }
  [[nodiscard]] const platform::ClockIdentity& clock_identity() const noexcept { return clock_; }
  [[nodiscard]] const std::shared_ptr<const policy::PolicySnapshot>& policy() const noexcept { return policy_; }
 private:
  GenesisSeed(std::shared_ptr<const policy::PolicySnapshot> p, JournalHeader h,
              platform::ClockIdentity c) : policy_(std::move(p)), header_(h), clock_(c) {}
  std::shared_ptr<const policy::PolicySnapshot> policy_;
  JournalHeader header_;
  platform::ClockIdentity clock_{};
};

[[nodiscard]] bool ValidBinding(const EpochBinding&) noexcept;
[[nodiscard]] bool ValidIdentifier(std::string_view) noexcept;
[[nodiscard]] Result<Digest> Hash(std::span<const std::uint8_t>) noexcept;
[[nodiscard]] Result<Digest> StateHash(const EpochBinding&, const BucketImage&) noexcept;
[[nodiscard]] Result<Digest> RequestFingerprint(const StrictRequest&) noexcept;
[[nodiscard]] Result<std::vector<std::uint8_t>> EncodePayload(const StrictCommit&) noexcept;
[[nodiscard]] Result<StrictCommit> DecodePayload(std::span<const std::uint8_t>, const EpochBinding&) noexcept;
[[nodiscard]] Result<EncodedRecord> EncodeRecord(const StrictCommit&, std::uint64_t index, const Digest& previous) noexcept;
[[nodiscard]] Result<DecodedRecord> DecodeRecord(std::span<const std::uint8_t>, const EpochBinding&) noexcept;
[[nodiscard]] Result<std::vector<std::uint8_t>> EncodeHeader(const JournalHeader&) noexcept;
[[nodiscard]] Result<JournalHeader> DecodeHeader(std::span<const std::uint8_t>) noexcept;
// Payload digest is domain-separated, identical to the journal payload hash.
[[nodiscard]] Result<Digest> PayloadHash(const StrictCommit&) noexcept;
// Maximum encoded record for this immutable request, including retry field.
[[nodiscard]] Result<std::size_t> MaxEncodedRecordBytes(const StrictRequest&) noexcept;
[[nodiscard]] Result<Digest> GenesisRoot(const policy::PolicySnapshot&,
    const EpochBinding&,std::uint64_t genesis_ns) noexcept;
}  // namespace rateguard::supervisor::witness_v1
