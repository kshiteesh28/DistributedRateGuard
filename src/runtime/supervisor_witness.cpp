#include "runtime/service_runtime.h"
#include "supervisor/journal_writer.h"
#include <stdexcept>
namespace rateguard::runtime {
  std::unique_ptr<SupervisorWitness> SupervisorWitness::Create(const supervisor::IWitnessArtifactOwner& owner,std::shared_ptr<const policy::PolicySnapshot> policy,platform::IClock& clock,platform::IRecordedProcessProbe& probe,supervisor::RegisteredWitnessPeer authority,std::uint64_t max_journal_bytes){
    auto seed_result=supervisor::witness_v1::GenesisSeed::Create(std::move(policy),owner.domain_id(),clock);
    auto* seed=std::get_if<supervisor::witness_v1::GenesisSeed>(&seed_result);
    if(!seed)throw std::runtime_error("witness_genesis");
    auto writer_result=supervisor::witness_v1::JournalWriter::CreateNew(owner,*seed,clock,nullptr,{
      max_journal_bytes,supervisor::witness_v1::kMaxPendingRecords
    }
    );
    auto* writer=std::get_if<std::unique_ptr<supervisor::witness_v1::JournalWriter>>(&writer_result);
    if(!writer)throw std::runtime_error("witness_journal");
    auto state_result=supervisor::witness_v1::WitnessStateMachine::Create(*seed,std::move(*writer));
    auto* machine=std::get_if<std::unique_ptr<supervisor::witness_v1::WitnessStateMachine>>(&state_result);
    if(!machine)throw std::runtime_error("witness_state");
    auto out=std::unique_ptr<SupervisorWitness>(new SupervisorWitness);
    out->machine_=std::move(*machine);
    out->clock_=&clock;
    auto server_result=supervisor::WitnessServer::Create(owner,out->machine_,authority,clock,probe);
    auto* server=std::get_if<std::unique_ptr<supervisor::WitnessServer>>(&server_result);
    if(!server)throw std::runtime_error("witness_server");
    out->server_=std::move(*server);
    if(out->server_->Start()!=supervisor::WitnessServerError::None)throw std::runtime_error("witness_start");
    return out;
  }
  SupervisorWitness::~SupervisorWitness(){
    if(server_&&clock_){
      auto n=clock_->Now();
      if(auto* now=std::get_if<platform::MonoNanos>(&n)){
        std::atomic_bool cancel{
          false
        }
        ;
        (void)server_->Stop({
          now->value+2000000000ULL
        }
        ,cancel);
      }
    }
  }
  const supervisor::witness_v1::JournalHeader& SupervisorWitness::header() const noexcept{
    return machine_->header();
  }
  std::optional<supervisor::witness_v1::JournalDrainDiagnostic> SupervisorWitness::journal_drain_diagnostic() const noexcept{
    return machine_?machine_->journal_drain_diagnostic():std::nullopt;
  }
  bool SupervisorWitness::healthy() const noexcept{
    return server_&&server_->running()&&!machine_->draining()&&clock_->Healthy();
  }
  std::variant<supervisor::StopAck,supervisor::ControllerError> NativeProcessController::RequestStop(const supervisor::Participant&,const supervisor::OperationId&){
    return supervisor::ControllerError::Unavailable;
  }
  std::variant<supervisor::ProcessObservation,supervisor::ControllerError> NativeProcessController::Inspect(const supervisor::Participant& p){
    auto t=clock_.Now();
    auto* now=std::get_if<platform::MonoNanos>(&t);
    if(!now)return supervisor::ControllerError::Unavailable;
    std::atomic_bool cancel{
      false
    }
    ;
    auto v=probe_.Check({
      p.process.pid,p.process.pid_start_ticks,p.clock_identity
    }
    ,{
      now->value+20000000ULL
    }
    ,cancel);
    auto* o=std::get_if<platform::LinuxProcessObservation>(&v);
    if(!o||o->disposition!=platform::LinuxProcessDisposition::LiveIdentityMatched)return supervisor::ControllerError::InvalidEvidence;
    return supervisor::ProcessObservation{
      p,supervisor::ProcessState::Running
    }
    ;
  }
}
