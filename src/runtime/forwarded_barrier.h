#pragma once

#include "adapter/sample_adapter.h"
#include "supervisor/epoch_gate.h"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>

namespace rateguard::runtime {
inline constexpr std::uint64_t kMaxConfirmedForwarded = 1'000'000;

// Owned by one immutable-epoch adapter process. Request/generated counters
// cannot increment this value; only the actual terminal backend-success result
// is accepted. The bound is checked before mutation and never wraps.
class ConfirmedForwardedCounter final {
 public:
  bool Record(adapter::AdapterOutcome outcome) noexcept {
    if(outcome != adapter::AdapterOutcome::Forwarded)return true;
    auto current=value_.load(std::memory_order_acquire);
    while(current < kMaxConfirmedForwarded){
      if(value_.compare_exchange_weak(current,current+1,std::memory_order_acq_rel,
                                     std::memory_order_acquire))return true;
    }
    return false;
  }
  std::uint64_t value() const noexcept { return value_.load(std::memory_order_acquire); }
 private:
  std::atomic<std::uint64_t> value_{0};
};

enum class ForwardedBarrierFailure : std::uint8_t { InvalidStatus, ClockUnavailable };
struct ConfirmedForwardedObservation final {
  std::array<std::uint8_t,16> epoch_id;
  std::array<std::uint8_t,32> policy_digest;
  platform::ClockIdentity clock_identity;
  std::string participant_id;
  std::uint64_t count,observed_ns;
};
using ForwardedBarrierResult = std::variant<std::monostate,ConfirmedForwardedObservation,
                                          ForwardedBarrierFailure>;

template<std::size_t N>
inline std::string ForwardedEpochHex(const std::array<std::uint8_t,N>& id){
  constexpr char hex[]="0123456789abcdef";
  std::string encoded;
  encoded.reserve(N*2);
  for(const auto byte:id){encoded.push_back(hex[byte>>4]);encoded.push_back(hex[byte&15]);}
  return encoded;
}

// Call only after an authenticated READY response and its before/after native
// process-identity checks. This function validates semantics, not transport.
// The cache is owned by the single supervisor coordinator thread and remembers
// the epoch explicitly; a generated/scheduled request or old epoch is no proof.
inline ForwardedBarrierResult ObserveConfirmedForwarded(
    const supervisor::EpochCandidate& candidate,const supervisor::Participant& participant,
    const nlohmann::json& status,platform::IClock& clock,
    std::optional<std::array<std::uint8_t,16>>& emitted_epoch) noexcept {
  try{
    if(participant.role != supervisor::ParticipantRole::Adapter)return std::monostate{};
    const auto progress=status.find("trace_progress");
    if(progress==status.end() || !progress->is_object())return std::monostate{};
    const auto confirmed=progress->find("confirmed_forwarded");
    if(confirmed==progress->end())return std::monostate{};
    if(!confirmed->is_number_unsigned() || confirmed->get<std::uint64_t>()>kMaxConfirmedForwarded)
      return ForwardedBarrierFailure::InvalidStatus;
    const auto count=confirmed->get<std::uint64_t>();
    if(count==0)return std::monostate{};
    if(std::find(candidate.participants.begin(),candidate.participants.end(),participant)==candidate.participants.end() ||
       status.value("healthy",false)!=true || status.value("state",std::string{})!="ACTIVE" ||
       status.value("epoch_id",std::string{})!=ForwardedEpochHex(candidate.epoch_id) ||
       status.value("policy_digest",std::string{})!=ForwardedEpochHex(candidate.policy_digest) ||
       status.value("participant_id",std::string{})!=participant.participant_id ||
       status.value("role",std::string{})!="adapter")return ForwardedBarrierFailure::InvalidStatus;
    if(emitted_epoch && *emitted_epoch==candidate.epoch_id)return std::monostate{};
    if(!clock.Healthy() || candidate.clock_identity.clock_id!=1)
      return ForwardedBarrierFailure::ClockUnavailable;
    const auto provenance=clock.Provenance();
    const auto* identity=std::get_if<platform::ClockIdentity>(&provenance);
    if(!identity || *identity!=candidate.clock_identity)return ForwardedBarrierFailure::ClockUnavailable;
    const auto sampled=clock.Now();
    const auto* now=std::get_if<platform::MonoNanos>(&sampled);
    if(!now || now->value==0 || !clock.Healthy())return ForwardedBarrierFailure::ClockUnavailable;
    ConfirmedForwardedObservation observation{candidate.epoch_id,candidate.policy_digest,*identity,
        participant.participant_id,count,now->value};
    emitted_epoch=candidate.epoch_id;
    return observation;
  }catch(...){return ForwardedBarrierFailure::InvalidStatus;}
}

inline nlohmann::json ForwardedObservationJson(const ConfirmedForwardedObservation& observed){
  const auto& c=observed.clock_identity;
  return {{"status","forwarded_observed"},{"epoch",ForwardedEpochHex(observed.epoch_id)},
      {"policy_digest",ForwardedEpochHex(observed.policy_digest)},
      {"participant_id",observed.participant_id},{"confirmed_forwarded",observed.count},
      {"observed_ns",observed.observed_ns},
      {"clock_identity",{{"boot_uuid",ForwardedEpochHex(c.boot_uuid)},
          {"namespace_device",c.namespace_device},{"namespace_inode",c.namespace_inode},
          {"monotonic_offset_seconds",c.monotonic_offset_seconds},
          {"monotonic_offset_nanoseconds",c.monotonic_offset_nanoseconds},
          {"boottime_offset_seconds",c.boottime_offset_seconds},
          {"boottime_offset_nanoseconds",c.boottime_offset_nanoseconds},{"clock_id",c.clock_id}}}};
}
}  // namespace rateguard::runtime
