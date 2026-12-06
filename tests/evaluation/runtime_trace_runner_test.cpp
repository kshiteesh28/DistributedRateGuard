#include "tools/runtime_trace_runner.h"
#include <stdexcept>
#include <sstream>
#include <atomic>
#include <algorithm>

void Check(bool value) { if (!value) throw std::runtime_error("trace runner check failed"); }

int main() {
  using namespace rateguard::evaluation;
  auto now = [] { return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count()); };
  std::vector<TraceRow> rows;
  for (std::uint64_t i = 0; i < 20; ++i)
    rows.push_back({i, i * 100'000, 1, 0, 50'000'000, "tenant", "op", true});
  std::atomic<int> calls{0};
  std::ostringstream observations;
  const auto result = RunTrace(rows, 4, [&](const TraceRow&) {
    ++calls;
    const auto receipt = now();
    return TraceResult{receipt, now(), "ALLOW", std::nullopt, "00000000000000000000000000000001"};
  }, now, observations);
  Check(result.complete && result.scheduled == 20 && result.delivered == 20 && result.missed == 0 && calls == 20);
  const auto output = observations.str();
  Check(std::count(output.begin(), output.end(), '\n') == 20);
  rows[1].ordinal = 0;
  bool invalid = false;
  try { (void)RunTrace(rows, 4, [](const TraceRow&) { return TraceResult{}; }, now, observations); }
  catch (const std::invalid_argument&) { invalid = true; }
  Check(invalid);
  rows.clear();
  for (std::uint64_t i = 0; i < 1030; ++i)
    rows.push_back({i * 2, 0, 1, 0, 50'000'000, "tenant", "op", true});
  std::ostringstream overloaded;
  std::atomic<int> offered{0};
  const auto overload = RunTrace(rows, 1, [&](const TraceRow&) {
    const auto receipt = now();
    std::this_thread::sleep_for(std::chrono::milliseconds(55));
    return TraceResult{receipt, now(), "TIMEOUT", std::nullopt, "00000000000000000000000000000001"};
  }, now, overloaded, 0, [&](const TraceRow&) { ++offered; });
  Check(overload.scheduled == 1030 && overload.delivered + overload.missed == 1030 && overload.missed > 0 && offered == 1030);
  const auto overloaded_output = overloaded.str();
  Check(std::count(overloaded_output.begin(), overloaded_output.end(), '\n') == 1030);
}
