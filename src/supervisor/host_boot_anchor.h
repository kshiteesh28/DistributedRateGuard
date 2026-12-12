#pragma once

#include "supervisor/bootstrap_inventory.h"
#include "supervisor/runtime_owner.h"
#include "supervisor/unix_http_transport.h"

namespace rateguard::supervisor {

inline constexpr char kHostBootAnchorFile[] = "host-boot-anchor.json";
inline constexpr char kHostBootAnchorTemp[] = "host-boot-anchor.tmp";
enum class HostBootAnchorError : std::uint8_t {
  InvalidMode, OwnerLost, Missing, InvalidAnchor, IdentityMismatch,
  ObservationUnavailable, ClockMismatch, SameBoot, HistoricalMismatch,
  IoFailure, DurabilityUncertain, AllocationFailure
};
using HostBootAnchorStatus = std::variant<std::monostate, HostBootAnchorError>;

namespace detail {
// Internal trusted-observation seam, not a runtime configuration surface.
// Native observations always use fixed OS paths and the authenticated transport.
struct HostBootObservation {
  std::string machine_id;
  std::string daemon_id;
  platform::ClockIdentity native_clock{};
  friend bool operator==(const HostBootObservation&, const HostBootObservation&) = default;
};
class IHostBootObservation {
 public:
  virtual ~IHostBootObservation() = default;
  virtual std::variant<HostBootObservation, HostBootAnchorError> Observe(
      platform::IClock&, IUnixHttpTransport&, platform::MonoNanos,
      const std::atomic_bool&) noexcept = 0;
};
struct HostBootAnchorTestAccess;
}

class VerifiedHostBootTransition final {
 public:
  const platform::ClockIdentity& old_clock() const noexcept { return old_; }
  const platform::ClockIdentity& new_clock() const noexcept { return current_; }
  const RuntimeDomainId& domain_id() const noexcept { return domain_; }
  const EpochId& old_epoch_id() const noexcept { return epoch_; }
  const std::array<std::uint8_t,32>& anchor_hash() const noexcept { return hash_; }
 private:
  friend class HostBootAnchor;
  VerifiedHostBootTransition(platform::ClockIdentity old, platform::ClockIdentity current,
      RuntimeDomainId domain, EpochId epoch, std::array<std::uint8_t,32> hash)
      : old_(old), current_(current), domain_(domain), epoch_(epoch), hash_(hash) {}
  platform::ClockIdentity old_, current_;
  RuntimeDomainId domain_;
  EpochId epoch_;
  std::array<std::uint8_t,32> hash_;
};

class HostBootAnchor final {
 public:
  using OpenResult = std::variant<std::unique_ptr<HostBootAnchor>, HostBootAnchorError>;
  ~HostBootAnchor();
  HostBootAnchor(const HostBootAnchor&) = delete;
  HostBootAnchor& operator=(const HostBootAnchor&) = delete;
  // The transport must be the shared pinned local Docker transport configured
  // with root peer and socket owner UIDs. Create after claiming the initial
  // epoch, before any Docker Create. Existing roots are never backfilled.
  static OpenResult CreateNew(RuntimeOwner&, platform::IClock&, IUnixHttpTransport&,
      platform::MonoNanos deadline, const std::atomic_bool&) noexcept;
  static OpenResult OpenExisting(RuntimeOwner&, platform::IClock&, IUnixHttpTransport&,
      platform::MonoNanos deadline, const std::atomic_bool&) noexcept;
  // Structural/durability artifact validation only; no host or boot authority.
  static HostBootAnchorStatus ValidateStored(const RuntimeOwner&) noexcept;
  HostBootAnchorStatus Validate(platform::MonoNanos, const std::atomic_bool&) noexcept;
  // historical must come from the validated durable recovery inventory.
  // This token supplies host-boot evidence only, never process exit evidence.
  std::variant<VerifiedHostBootTransition,HostBootAnchorError> VerifyTransition(
      const BootstrapInventory& historical, platform::MonoNanos,
      const std::atomic_bool&) noexcept;
 private:
  friend struct detail::HostBootAnchorTestAccess;
  struct State;
  explicit HostBootAnchor(std::unique_ptr<State>);
  static OpenResult Open(RuntimeOwner&, platform::IClock&, IUnixHttpTransport&,
      platform::MonoNanos, const std::atomic_bool&, bool,
      detail::IHostBootObservation&) noexcept;
  std::unique_ptr<State> state_;
};

// machine-id + Docker ID is an operational binding in the trusted single-VM,
// no-cloning model. It is not cryptographic protection against VM/disk cloning.
}  // namespace rateguard::supervisor
