#pragma once

#include "supervisor/bootstrap_recovery_reader.h"
#include "supervisor/host_boot_anchor.h"

namespace rateguard::supervisor {
inline constexpr char kRecoveryCloseFile[] = "recovery-close.v1";
inline constexpr char kRecoveryCloseTemp[] = "recovery-close.tmp";
inline constexpr std::size_t kMaxRecoveryCloseBytes = 1U << 20;
enum class RecoveryCloseError : std::uint8_t {
  InvalidOwner, Missing, InvalidArtifact, BindingMismatch, IncompleteFence,
  ClockMismatch, SourceUnavailable, IoFailure, DurabilityUnknown, AlreadyExists,
  AllocationFailure
};
struct RecoveryCloseRecord final {
  // Canonical checksummed JSON. Structural validation is not independent
  // process fencing or a serving/successor capability. The native operator
  // must additionally verify actual exact-CID absence and domain inventory.
  std::string canonical_bytes;
  // SHA-256 of canonical recovery_close payload, matching envelope sha256.
  std::array<std::uint8_t,32> digest{};
};
using RecoveryCloseResult = std::variant<RecoveryCloseRecord,RecoveryCloseError>;
namespace detail { struct RecoveryCloseTestAccess; }
class RecoveryCloseStore final {
 public:
  // Reopens and validates the sidecar against current durable intent,
  // historical manifest and closed launch journal. No state is changed.
  static RecoveryCloseResult Read(const RuntimeOwner&,const EpochId&) noexcept;
 private:
  friend class EpochSupervisor;
  friend struct detail::RecoveryCloseTestAccess;
  enum class IoPoint : std::uint8_t { Write,FileSync,Publish,UnlinkTemp,DirectorySync,FinalDirectorySync,Reopen };
  class TestIo {
   public:
    virtual ~TestIo() = default;
    virtual bool Fail(IoPoint) noexcept = 0;
    virtual std::string SourceRevision() = 0;
    virtual std::array<std::uint8_t,32> ExecutableHash() = 0;
  };
  // Only the coordinator calls this after exact positive fencing and durable
  // journal closure. Removed records attest the source's durable DELETE204 /
  // GET404 transition; no synthetic per-call HTTP transcript is produced.
  static RecoveryCloseResult Publish(RuntimeOwner&,
      const BootstrapRecoverySnapshot& before_fence,const LaunchJournalSnapshot& closed,
      platform::IClock&,const VerifiedHostBootTransition*,HostBootAnchor*,
      platform::MonoNanos,const std::atomic_bool&,TestIo* = nullptr) noexcept;
};
}  // namespace rateguard::supervisor
