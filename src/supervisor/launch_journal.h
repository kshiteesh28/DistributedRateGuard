#pragma once

#include "supervisor/bootstrap_inventory.h"
#include "supervisor/docker_process_controller.h"
#include "supervisor/runtime_owner.h"

#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace rateguard::supervisor {

inline constexpr char kLaunchJournalFile[] = "launch-journal.v1";
inline constexpr char kLaunchJournalTemp[] = "launch-journal.tmp";
inline constexpr std::size_t kMaxLaunchJournalBytes = 4U * 1024U * 1024U;
inline constexpr std::size_t kMaxLaunchHistoryEpochs = 1024;
inline constexpr std::size_t kMaxLaunchHistoryParticipants = 1024;

struct ContainerReadOnlyMount {
  std::string source;
  std::string destination;
  friend bool operator==(const ContainerReadOnlyMount&, const ContainerReadOnlyMount&) = default;
};
struct ContainerLaunchSpec {
  PlannedParticipant participant;  // container_id must initially be empty
  OperationId create_operation_id{};
  std::string image;  // immutable sha256:<64 hex> or repository@sha256:<64 hex>
  std::vector<ContainerReadOnlyMount> read_only_mounts;
  std::string control_directory; // only writable bind: /run/rateguard/control
  std::string history_directory; // only writable bind: /run/rateguard/history
  friend bool operator==(const ContainerLaunchSpec&, const ContainerLaunchSpec&) = default;
};
struct LaunchPlan {
  BootstrapPlan epoch;  // empty participants; specs are the sole planned roster
  std::vector<ContainerLaunchSpec> containers;
};

enum class LaunchRecordPhase : std::uint8_t {
  Registered = 1, CreateDispatched, CreateKnownUnsent, Created,
  StartDispatched, StartReturned, IdentityRecorded, Removed,
};
enum class LaunchEpochPhase : std::uint8_t { Launching = 1, Active, Draining, Closed };
struct LaunchRecord {
  ContainerLaunchSpec spec;
  std::string create_name;
  std::string container_id;
  LaunchRecordPhase phase{LaunchRecordPhase::Registered};
  bool start_uncertain{};
  std::optional<ObservedBootstrapIdentity> observed;
};
struct LaunchEpoch {
  BootstrapPlan metadata;
  std::vector<LaunchRecord> records;
  LaunchEpochPhase phase{LaunchEpochPhase::Launching};
  OperationId close_operation{};
};
struct LaunchJournalSnapshot {
  RuntimeDomainId domain{};
  std::uint64_t revision{};
  std::vector<LaunchEpoch> epochs;
};
enum class LaunchError : std::uint8_t {
  InvalidPlan, InvalidState, Busy, OwnerLost, StorageFailure, StorageUncertain,
  CorruptJournal, RecoveryRequired, CapacityExceeded, CreateFailed,
  CreateUncertain, StartFailed, StartUncertain, IdentityUnavailable,
  ReadinessFailed, ManifestFailed, FenceUnknown, NotFound, AllocationFailure,
};
using LaunchStatus = std::variant<std::monostate, LaunchError>;
using LaunchJournalOpen = std::variant<std::unique_ptr<class LaunchJournal>, LaunchError>;

// One bounded append-history image, atomically replaced and fsynced. Existing
// journals are never serving capabilities; only the coordinator's recovery
// path may drain them. A failed durability operation permanently latches writes.
class LaunchJournal final {
 public:
  struct State;  // opaque; no capability is exposed
  ~LaunchJournal();
  LaunchJournal(const LaunchJournal&) = delete;
  LaunchJournal& operator=(const LaunchJournal&) = delete;
  static LaunchJournalOpen CreateNew(RuntimeOwner& owner) noexcept;
  static LaunchJournalOpen OpenExisting(RuntimeOwner& owner) noexcept;
  LaunchJournalSnapshot Snapshot() const;
  LaunchStatus Validate() noexcept;
  bool recovery_only() const noexcept;

 private:
  friend class ContainerLauncher;
  friend class EpochSupervisor;
  explicit LaunchJournal(std::unique_ptr<State> state);
  LaunchStatus Append(const LaunchPlan& plan) noexcept;
  LaunchStatus UpdateRecord(std::size_t epoch, std::size_t record,
                            const LaunchRecord& next) noexcept;
  LaunchStatus SetPhase(std::size_t epoch, LaunchEpochPhase phase,
                        const OperationId& operation = {}) noexcept;
  LaunchStatus Persist(LaunchJournalSnapshot next) noexcept;
  std::unique_ptr<State> state_;
};

// Pure strict bounded codec; useful to recovery diagnostics without conferring
// launch, serving or successor authority.
using LaunchJournalDecode = std::variant<LaunchJournalSnapshot, LaunchError>;
LaunchJournalDecode DecodeLaunchJournalV1(std::string_view bytes) noexcept;
std::variant<std::string, LaunchError> EncodeLaunchJournalV1(
    const LaunchJournalSnapshot& snapshot) noexcept;
std::string DockerCreateName(const RuntimeDomainId&, const EpochId&, const OperationId&);

}  // namespace rateguard::supervisor
