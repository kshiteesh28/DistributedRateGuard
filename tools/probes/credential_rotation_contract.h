#pragma once
// Owned-VM probe input and evidence contract. Network errors never prove rejection.
#include <cstddef>
#include <string_view>
namespace rateguard::probe {
inline bool LowerHex(std::string_view value, std::size_t bytes) noexcept {
  if (value.empty() || value.size() % 2 != 0 || value.size() / 2 != bytes) return false;
  for (const char c : value)
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  return true;
}
inline bool Selector(std::string_view value) noexcept {
  if (value.empty() || value.size() > 128) return false;
  for (const char c : value)
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-')) return false;
  return true;
}
inline int LoopbackPort(std::string_view target) noexcept {
  constexpr std::string_view prefix = "127.0.0.1:";
  if (target.size() < prefix.size() + 4 || target.size() > prefix.size() + 5 ||
      target.substr(0, prefix.size()) != prefix) return 0;
  const auto digits = target.substr(prefix.size());
  if (digits.front() < '1' || digits.front() > '9') return 0;
  int port = 0;
  for (const char c : digits) {
    if (c < '0' || c > '9') return 0;
    port = port * 10 + (c - '0');
  }
  return port >= 1024 && port <= 65535 ? port : 0;
}
inline bool ReplicaUri(std::string_view value) noexcept {
  constexpr std::string_view prefix = "spiffe://rateguard.local/replica/";
  return value.size() == prefix.size() + 34 && value.substr(0, prefix.size()) == prefix &&
      value[prefix.size()] >= '0' && value[prefix.size()] <= '7' && value[prefix.size() + 1] == '/' &&
      LowerHex(value.substr(prefix.size() + 2), 16);
}
struct RotationEvidence {
  int positive_before{}, positive_after{}, fatal_alert{};
  bool old_chain_valid{}, old_key_matches{}, roots_differ{};
  bool negative_server_chain{}, negative_server_pin{}, old_certificate_sent{}, negative_h2{};
};
inline bool RotationAccepted(const RotationEvidence& e) noexcept {
  const bool certificate_alert = e.fatal_alert == 42 || e.fatal_alert == 46 || e.fatal_alert == 48;
  return e.positive_before == 3 && e.positive_after == 3 && certificate_alert &&
      e.old_chain_valid && e.old_key_matches && e.roots_differ &&
      e.negative_server_chain && e.negative_server_pin && e.old_certificate_sent && e.negative_h2;
}
}  // namespace rateguard::probe
