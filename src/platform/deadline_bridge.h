#pragma once

// Internal conservative conversion of deadlines, never quota/refill time.
// With a stable wall/monotonic relation, sampling in this order subtracts the
// sampling gap rather than gifting it to the caller. This does not establish a
// bound for later wall-clock changes or gRPC/network timeout propagation.
#include "platform/clock.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>
#include <type_traits>
#include <variant>

namespace rateguard::platform::deadline_bridge {
using WallClock=std::chrono::system_clock;
using WallTime=WallClock::time_point;
using WallDuration=WallClock::duration;
using WallRep=WallDuration::rep;
using Wide=__int128_t;
static_assert(std::is_integral_v<WallRep>&&std::is_signed_v<WallRep>&&sizeof(WallRep)<=8);
constexpr Wide kTickNanos=Wide{WallDuration::period::num}*1'000'000'000/
    WallDuration::period::den;
static_assert(kTickNanos>0&&
    (Wide{WallDuration::period::num}*1'000'000'000)%WallDuration::period::den==0);

enum class Failure : std::uint8_t { ClockUnavailable, Expired, Overflow };
template<class T>using Result=std::variant<T,Failure>;

inline Wide WallNanos(WallTime value) noexcept {
  return Wide{value.time_since_epoch().count()}*kTickNanos;
}

// Providers are internal seams; mono_now returns optional<MonoNanos>. Production
// providers validate the existing clock health. No provider is retained.
template<class WallNow,class MonoNow>
Result<WallTime> ToWall(MonoNanos deadline,WallTime outer_deadline,
    std::uint64_t max_budget_ns,WallNow wall_now,MonoNow mono_now) noexcept {
  try {
    const auto wall=wall_now(); // FIRST: an early wall anchor cannot add delay.
    const auto mono=mono_now();
    if(!mono)return Failure::ClockUnavailable;
    if(deadline.value<=mono->value||max_budget_ns==0)return Failure::Expired;
    const auto budget=std::min(deadline.value-mono->value,max_budget_ns);
    const auto target=std::min(WallNanos(wall)+Wide{budget},WallNanos(outer_deadline));
    auto ticks=target/kTickNanos;
    if(target<0&&target%kTickNanos!=0)--ticks; // Floor; never round a deadline up.
    if(ticks<Wide{std::numeric_limits<WallRep>::min()}||
       ticks>Wide{std::numeric_limits<WallRep>::max()})return Failure::Overflow;
    const WallTime result{WallDuration{static_cast<WallRep>(ticks)}};
    if(result<=wall)return Failure::Expired;
    return result;
  }catch(...){return Failure::ClockUnavailable;}
}

template<class MonoNow,class WallNow>
Result<MonoNanos> ToMonotonic(WallTime deadline,std::uint64_t max_budget_ns,
    MonoNow mono_now,WallNow wall_now) noexcept {
  try {
    const auto mono=mono_now(); // FIRST: an early mono anchor cannot add delay.
    if(!mono)return Failure::ClockUnavailable;
    const auto wall=wall_now();
    if(deadline==WallTime::max()||deadline<=wall||max_budget_ns==0)return Failure::Expired;
    const auto remaining=WallNanos(deadline)-WallNanos(wall);
    const auto budget=static_cast<std::uint64_t>(std::min(remaining,Wide{max_budget_ns}));
    if(budget==0)return Failure::Expired;
    if(mono->value>std::numeric_limits<std::uint64_t>::max()-budget)return Failure::Overflow;
    return MonoNanos{mono->value+budget};
  }catch(...){return Failure::ClockUnavailable;}
}
} // namespace rateguard::platform::deadline_bridge
