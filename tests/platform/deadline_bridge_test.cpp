#include "platform/deadline_bridge.h"

#include <array>
#include <cstdint>
#include <iostream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <variant>

namespace {
namespace bridge=rateguard::platform::deadline_bridge;
using rateguard::platform::MonoNanos;
int failures=0;
#define CHECK(value) do{if(!(value)){std::cerr<<__LINE__<<" check failed: " #value "\n";++failures;}}while(false)

bridge::WallTime WallAt(std::int64_t ns){
  return bridge::WallTime{std::chrono::duration_cast<bridge::WallDuration>(std::chrono::nanoseconds{ns})};
}
struct Timeline {
  std::uint64_t now{1'000'000'000},gap{};
  static constexpr std::int64_t offset=1'000'000'000'000;
  bridge::WallTime Wall(){
    const auto value=WallAt(static_cast<std::int64_t>(now)+offset);now+=gap;return value;
  }
  std::optional<MonoNanos> Mono(){const auto value=now;now+=gap;return MonoNanos{value};}
};

void TestSamplingGapsCannotExtendTheOriginalDeadline(){
  constexpr std::uint64_t original=1'050'000'000;
  for(const auto gap:std::array<std::uint64_t,5>{0,1'000,1'000'000,10'000'000,49'000'000}){
    Timeline outgoing;outgoing.gap=gap;
    const auto wall=bridge::ToWall(MonoNanos{original},bridge::WallTime::max(),
        50'000'000,[&]{return outgoing.Wall();},[&]{return outgoing.Mono();});
    CHECK(std::holds_alternative<bridge::WallTime>(wall));
    if(const auto* value=std::get_if<bridge::WallTime>(&wall))
      CHECK(bridge::WallNanos(*value)-Timeline::offset<=bridge::Wide{original});
    Timeline incoming;incoming.gap=gap;
    const auto mono=bridge::ToMonotonic(WallAt(original+Timeline::offset),50'000'000,
        [&]{return incoming.Mono();},[&]{return incoming.Wall();});
    CHECK(std::holds_alternative<MonoNanos>(mono));
    if(const auto* value=std::get_if<MonoNanos>(&mono))CHECK(value->value<=original);
    // Independent constant-offset arithmetic shows why the former pairing is
    // unsafe: adding an early remaining budget to a later anchor gifts the gap.
    if(gap){
      const auto old_wall=bridge::Wide{original}+Timeline::offset+gap;
      const auto old_mono=original+gap;
      CHECK(old_wall-Timeline::offset>bridge::Wide{original});
      CHECK(old_mono>original);
    }
  }
}

void TestComposedHopsRemainShortenOnly(){
  Timeline t;t.gap=1'000'000;
  constexpr std::uint64_t original=1'050'000'000;
  const auto runtime=bridge::ToWall(MonoNanos{original},bridge::WallTime::max(),50'000'000,
      [&]{return t.Wall();},[&]{return t.Mono();});
  CHECK(std::holds_alternative<bridge::WallTime>(runtime));
  if(!std::holds_alternative<bridge::WallTime>(runtime))return;
  const auto adapter=bridge::ToWall(MonoNanos{original},std::get<bridge::WallTime>(runtime),50'000'000,
      [&]{return t.Wall();},[&]{return t.Mono();});
  CHECK(std::holds_alternative<bridge::WallTime>(adapter));
  if(!std::holds_alternative<bridge::WallTime>(adapter))return;
  const auto replica=bridge::ToMonotonic(std::get<bridge::WallTime>(adapter),20'000'000,
      [&]{return t.Mono();},[&]{return t.Wall();});
  CHECK(std::holds_alternative<MonoNanos>(replica));
  if(!std::holds_alternative<MonoNanos>(replica))return;
  const auto dependency=bridge::ToWall(std::get<MonoNanos>(replica),std::get<bridge::WallTime>(adapter),20'000'000,
      [&]{return t.Wall();},[&]{return t.Mono();});
  CHECK(std::holds_alternative<bridge::WallTime>(dependency));
  if(!std::holds_alternative<bridge::WallTime>(dependency))return;
  const auto authority=bridge::ToMonotonic(std::get<bridge::WallTime>(dependency),20'000'000,
      [&]{return t.Mono();},[&]{return t.Wall();});
  CHECK(std::holds_alternative<MonoNanos>(authority));
  if(const auto* value=std::get_if<MonoNanos>(&authority)){
    CHECK(value->value<=std::get<MonoNanos>(replica).value);
    CHECK(value->value<=original);
  }
}

void TestBoundsExpiryAndFailures(){
  const auto mono=[]()->std::optional<MonoNanos>{return MonoNanos{100};};
  const auto wall=[]{return WallAt(1'000);};
  const auto exact=bridge::ToWall(MonoNanos{100},bridge::WallTime::max(),20,wall,mono);
  CHECK(std::get<bridge::Failure>(exact)==bridge::Failure::Expired);
  const auto no_budget=bridge::ToWall(MonoNanos{200},bridge::WallTime::max(),0,wall,mono);
  CHECK(std::get<bridge::Failure>(no_budget)==bridge::Failure::Expired);
  const auto outer=bridge::ToWall(MonoNanos{1'000},WallAt(1'010),20,wall,mono);
  CHECK(std::get<bridge::WallTime>(outer)==WallAt(1'010));
  const auto capped=bridge::ToWall(MonoNanos{1'000},bridge::WallTime::max(),20,wall,mono);
  CHECK(std::get<bridge::WallTime>(capped)==WallAt(1'020));
  const auto inbound=bridge::ToMonotonic(WallAt(2'000),20,mono,wall);
  CHECK(std::get<MonoNanos>(inbound).value==120);
  CHECK(std::get<bridge::Failure>(bridge::ToMonotonic(WallAt(1'000),20,mono,wall))==bridge::Failure::Expired);
  CHECK(std::get<bridge::Failure>(bridge::ToMonotonic(bridge::WallTime::max(),20,mono,wall))==bridge::Failure::Expired);
  const auto missing=[]()->std::optional<MonoNanos>{return std::nullopt;};
  CHECK(std::get<bridge::Failure>(bridge::ToWall(MonoNanos{200},bridge::WallTime::max(),20,wall,missing))==bridge::Failure::ClockUnavailable);
  const auto throwing=[]()->bridge::WallTime{throw std::runtime_error("synthetic");};
  CHECK(std::get<bridge::Failure>(bridge::ToWall(MonoNanos{200},bridge::WallTime::max(),20,throwing,mono))==bridge::Failure::ClockUnavailable);
  const auto near_max=[]()->std::optional<MonoNanos>{return MonoNanos{std::numeric_limits<std::uint64_t>::max()-5};};
  CHECK(std::get<bridge::Failure>(bridge::ToMonotonic(WallAt(2'000),20,near_max,wall))==bridge::Failure::Overflow);
  // Wide subtraction avoids signed duration overflow across the wall range.
  const auto smallest=[]{return bridge::WallTime{bridge::WallDuration{std::numeric_limits<bridge::WallRep>::min()+1}};};
  const auto largest=bridge::WallTime{bridge::WallDuration{std::numeric_limits<bridge::WallRep>::max()-1}};
  const auto huge=bridge::ToMonotonic(largest,20,mono,smallest);
  CHECK(std::get<MonoNanos>(huge).value==120);
}
} // namespace

int main(){
  TestSamplingGapsCannotExtendTheOriginalDeadline();
  TestComposedHopsRemainShortenOnly();
  TestBoundsExpiryAndFailures();
  return failures?1:0;
}
