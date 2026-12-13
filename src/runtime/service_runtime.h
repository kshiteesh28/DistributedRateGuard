#pragma once
#include "runtime/runtime_config.h"
#include "supervisor/witness_server.h"
#include "supervisor/witness_protocol.h"
#include "supervisor/journal_writer.h"
#include <optional>
#include <memory>
namespace rateguard::runtime {
  class SupervisorWitness final {
    public:
    static std::unique_ptr<SupervisorWitness> Create(const supervisor::IWitnessArtifactOwner&,std::shared_ptr<const policy::PolicySnapshot>,platform::IClock&,platform::IRecordedProcessProbe&,supervisor::RegisteredWitnessPeer,std::uint64_t max_journal_bytes=supervisor::witness_v1::kMaxJournalBytes);
    ~SupervisorWitness();
    const supervisor::witness_v1::JournalHeader& header() const noexcept;
    bool healthy() const noexcept;
    std::optional<supervisor::witness_v1::JournalDrainDiagnostic> journal_drain_diagnostic() const noexcept;
    private:
    std::shared_ptr<supervisor::witness_v1::WitnessStateMachine> machine_;
    std::unique_ptr<supervisor::WitnessServer> server_;
    platform::IClock* clock_{
    }
    ;
  }
  ;
  // Native process proof is read-only: role processes never receive Docker access.
  class NativeProcessController final : public supervisor::IProcessController {
    public:
    NativeProcessController(platform::IRecordedProcessProbe& probe,platform::IClock& clock):probe_(probe),clock_(clock){
    }
    std::variant<supervisor::StopAck,supervisor::ControllerError> RequestStop(const supervisor::Participant&,const supervisor::OperationId&) override;
    std::variant<supervisor::ProcessObservation,supervisor::ControllerError> Inspect(const supervisor::Participant&) override;
    private: platform::IRecordedProcessProbe& probe_;
    platform::IClock& clock_;
  }
  ;
  int RunRole(const RuntimeConfig&);
}
