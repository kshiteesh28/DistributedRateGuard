#pragma once
#include "supervisor/epoch_supervisor.h"
#include <nlohmann/json.hpp>
#include <map>
namespace rateguard::runtime {
  struct ControlEndpoint {
    supervisor::ParticipantRole role;
    std::string participant_id;
    std::string socket_path;
    std::string config_path;
  }
  ;
  class RuntimeParticipantReadiness final : public supervisor::IParticipantReadiness {
    public:
    RuntimeParticipantReadiness(supervisor::RuntimeOwner&,platform::IClock&,platform::IRecordedProcessProbe&,std::vector<ControlEndpoint>);
    bool Prepare(const supervisor::EpochCandidate&,const std::string&) noexcept override;
    bool Ready(const supervisor::EpochCandidate&) noexcept override;
    bool EnableAdapters(const supervisor::EpochCandidate&,const std::array<std::uint8_t,32>&) noexcept override;
    void DisableAdapters() noexcept override;
    bool RunAdapters() noexcept;
    bool WorkloadFinished() noexcept;
    private:
    supervisor::RuntimeOwner& owner_;
    platform::IClock& clock_;
    platform::IRecordedProcessProbe& probe_;
    std::vector<ControlEndpoint> endpoints_;
    std::optional<supervisor::EpochCandidate> candidate_;
    std::optional<std::array<std::uint8_t,16>> forwarded_marker_epoch_;
    bool ObserveForwarded(const supervisor::EpochCandidate&,const supervisor::Participant&,
                          const nlohmann::json&) noexcept;
    nlohmann::json Call(const supervisor::Participant&,const nlohmann::json&,bool delegation=false);
  }
  ;
}

