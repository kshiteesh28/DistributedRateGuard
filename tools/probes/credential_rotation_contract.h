#pragma once
// Test-support classification only. Network errors never prove rejection.
namespace rateguard::probe {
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
