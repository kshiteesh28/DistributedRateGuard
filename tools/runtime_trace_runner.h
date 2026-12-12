#pragma once
// Real-runtime open-loop dispatch. No model decisions or synthetic latencies.
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <limits>
#include <mutex>
#include <optional>
#include <ostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace rateguard::evaluation {
struct TraceRow {
  std::uint64_t ordinal{}, arrival_ns{}, cost_units{}, replica_index{}, deadline_duration_ns{50'000'000};
  std::string tenant_id, operation_id;
  bool measured{};
};
struct TraceResult {
  std::uint64_t adapter_receipt_ns{}, terminal_ns{};
  std::string outcome;
  std::optional<std::uint64_t> cancellation_ns;
  std::string attempt_id;
  // Explicit source-owned semantics; legacy injected fixtures stay labelled
  // post-Handle until they supply first-admission-boundary measurements.
  bool first_terminal_admission{false};
  std::string adapter_final_outcome{};
};
struct TraceSummary { std::uint64_t scheduled{}, delivered{}, missed{}; bool complete{}; };

inline TraceSummary RunTrace(const std::vector<TraceRow>& rows, std::size_t workers,
    const std::function<TraceResult(const TraceRow&)>& invoke,
    const std::function<std::uint64_t()>& mono_now, std::ostream& observations,
    std::uint64_t absolute_start_ns = 0,
    const std::function<void(const TraceRow&)>& offer = {}) {
  if (workers == 0 || workers > 256 || rows.empty() || rows.size() > 1'000'000)
    throw std::invalid_argument("trace resource bounds");
  std::uint64_t previous = 0;
  for (std::size_t i = 0; i < rows.size(); ++i) {
    const auto& row = rows[i];
    if (row.ordinal >= 1'000'000 || (i != 0 && row.ordinal <= rows[i - 1].ordinal) || row.arrival_ns < previous || row.arrival_ns >= 90'000'000'000ULL ||
        row.deadline_duration_ns != 50'000'000 || row.tenant_id.empty() || row.operation_id.empty())
      throw std::invalid_argument("trace order/deadline");
    previous = row.arrival_ns;
  }
  const auto sampled_steady = std::chrono::steady_clock::now();
  const auto sampled_ns = mono_now();
  const auto start_ns = absolute_start_ns == 0 ? sampled_ns : absolute_start_ns;
  if (start_ns > sampled_ns && start_ns - sampled_ns > 5'000'000'000ULL)
    throw std::invalid_argument("shared trace start too distant");
  if (start_ns < sampled_ns && sampled_ns - start_ns > 50'000'000)
    throw std::invalid_argument("shared trace start already expired");
  const auto start_steady = start_ns >= sampled_ns
      ? sampled_steady + std::chrono::nanoseconds(start_ns - sampled_ns)
      : sampled_steady - std::chrono::nanoseconds(sampled_ns - start_ns);
  if (start_ns > std::numeric_limits<std::uint64_t>::max() - 90'050'000'000ULL)
    throw std::invalid_argument("trace time overflow");
  std::mutex mutex, output_mutex;
  std::condition_variable available;
  std::deque<std::size_t> queue;
  bool finished = false;
  std::atomic<std::uint64_t> delivered{0}, missed{0};
  std::atomic<bool> complete{true};
  auto emit_missed = [&](std::size_t index) {
    ++missed;
    std::lock_guard lock(output_mutex);
    observations << "{\"ordinal\":" << rows[index].ordinal << ",\"delivered\":false}\n";
    if (!observations) complete = false;
  };
  auto worker = [&] {
    for (;;) {
      std::size_t index;
      {
        std::unique_lock lock(mutex);
        available.wait(lock, [&] { return finished || !queue.empty(); });
        if (queue.empty()) return;
        index = queue.front(); queue.pop_front();
      }
      const auto& row = rows[index];
      const auto now = mono_now();
      if (now < start_ns || now - start_ns >= row.arrival_ns + row.deadline_duration_ns) {
        emit_missed(index); continue;
      }
      TraceResult result;
      ++delivered;
      try {
        result = invoke(row);
      } catch (...) {
        // Exception remains a delivered failed sample, never a dropped arrival.
        result = {now, mono_now(), "ERROR", std::nullopt, {}};
        complete = false;
      }
      if (result.adapter_receipt_ns < now || result.terminal_ns < result.adapter_receipt_ns)
        complete = false;
      const bool valid_outcome = result.outcome == "ALLOW" || result.outcome == "LIMITED" ||
          result.outcome == "INVALID" || result.outcome == "UNAUTHENTICATED" ||
          result.outcome == "UNAVAILABLE" || result.outcome == "OVERLOADED" ||
          result.outcome == "ERROR" || result.outcome == "TIMEOUT" || result.outcome == "CANCELLED";
      if (!valid_outcome) { result.outcome = "ERROR"; complete = false; }
      const bool valid_final = result.adapter_final_outcome.empty() ||
          result.adapter_final_outcome == "FORWARDED" || result.adapter_final_outcome == "LIMITED" ||
          result.adapter_final_outcome == "UNAVAILABLE" || result.adapter_final_outcome == "OVERLOADED" ||
          result.adapter_final_outcome == "INVALID" || result.adapter_final_outcome == "UNAUTHENTICATED" ||
          result.adapter_final_outcome == "FORBIDDEN" || result.adapter_final_outcome == "DEADLINE_EXCEEDED" ||
          result.adapter_final_outcome == "CANCELLED" || result.adapter_final_outcome == "BACKEND_FAILURE" ||
          result.adapter_final_outcome == "INCOMPLETE_HISTORY";
      if (!valid_final) { result.adapter_final_outcome = "UNAVAILABLE"; complete = false; }
      bool valid_id = result.attempt_id.size() == 32;
      bool nonzero = false;
      for (const char ch : result.attempt_id) {
        valid_id = valid_id && ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'));
        nonzero = nonzero || ch != '0';
      }
      if (!valid_id || !nonzero) { result.attempt_id.clear(); complete = false; }
      std::lock_guard lock(output_mutex);
      observations << "{\"ordinal\":" << row.ordinal << ",\"delivered\":true,\"adapter_receipt_ns\":"
          << result.adapter_receipt_ns << ",\"terminal_ns\":" << result.terminal_ns
          << ",\"delivery_delay_ns\":" << (now - start_ns > row.arrival_ns ? now - start_ns - row.arrival_ns : 0)
          << ",\"outcome\":\"" << result.outcome << "\",\"attempt_id\":\"" << result.attempt_id << "\"";
      observations << ",\"measurement\":\"" << (result.first_terminal_admission
          ? "first_terminal_admission_v1" : "post_handle_v1") << "\"";
      if (!result.adapter_final_outcome.empty())
        observations << ",\"adapter_final_outcome\":\"" << result.adapter_final_outcome << "\"";
      if (result.cancellation_ns) observations << ",\"cancellation_ns\":" << *result.cancellation_ns;
      observations << "}\n";
      if (!observations) complete = false;
    }
  };
  std::vector<std::thread> threads;
  threads.reserve(workers);
  try {
    for (std::size_t i = 0; i < workers; ++i) threads.emplace_back(worker);
  } catch (...) {
    { std::lock_guard lock(mutex); finished = true; }
    available.notify_all();
    for (auto& thread : threads) thread.join();
    throw;
  }
  for (std::size_t i = 0; i < rows.size(); ++i) {
    std::this_thread::sleep_until(start_steady + std::chrono::nanoseconds(rows[i].arrival_ns));
    if (offer) {
      try { offer(rows[i]); }
      catch (...) { complete = false; emit_missed(i); continue; }
    }
    bool dropped = false;
    {
      std::lock_guard lock(mutex);
      if (queue.size() >= 1024) dropped = true;
      else queue.push_back(i);
    }
    if (dropped) emit_missed(i);
    else available.notify_one();
  }
  { std::lock_guard lock(mutex); finished = true; }
  available.notify_all();
  for (auto& thread : threads) thread.join();
  observations.flush();
  return {static_cast<std::uint64_t>(rows.size()), delivered.load(), missed.load(), complete.load() && bool(observations)};
}
}  // namespace rateguard::evaluation

